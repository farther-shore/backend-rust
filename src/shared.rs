use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::error::Error;
use crate::http_client::{Api, Clock, PlatformError};
use crate::names;
use crate::nonce::{NonceStore, RefreshLimiter};
use crate::platform::{ConfigCache, Environment, EnvironmentSelector};
use crate::post_stream::{LateUsage, PostStreamEvent};
use crate::signing::Checker;
use crate::usage::{BoxFuture, Measurement, ReportError, Units};
use crate::vocabulary::{ErrorCode, Transport};
use crate::webhooks::Webhooks;
use crate::wire::{self, lock};

const RUNTIME_DEADLINE: Duration = Duration::from_secs(5);
const POST_STREAM_DEADLINE: Duration = Duration::from_secs(10);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(10);

pub(crate) use crate::usage::Warn;

/// Everything one client owns, shared by its clones and by every request it
/// verifies.
pub(crate) struct Shared {
    pub secret_key: String,
    pub api_url: String,
    pub instance_id: Option<String>,
    pub environment: Option<EnvironmentSelector>,
    pub base_path: Option<String>,
    pub signatures: Checker,
    pub api: Api,
    pub nonces: Arc<dyn NonceStore>,
    pub shared_nonces: bool,
    pub warn: Warn,
    pub clock: Clock,
    pub config: Arc<ConfigCache>,
    pub limiter: RefreshLimiter,
    pub retry_delays: Vec<Duration>,
    pub in_flight: Mutex<InFlight>,
    /// Told each time something in flight finishes.
    pub finished: Notify,
    pub runtime: OnceLock<Handle>,
    pub webhooks: Webhooks,
}

/// What `Client::flush` and `Client::shutdown` wait for.
#[derive(Default)]
pub(crate) struct InFlight {
    /// How many sends have started: the number the next one takes.
    started: u64,
    /// The sends still in flight, by number.
    sends: BTreeSet<u64>,
    /// Responses still open, which may yet report stream usage.
    responses: usize,
}

impl InFlight {
    /// The number the next send takes. Every send in flight now has a lower
    /// one.
    pub(crate) fn started(&self) -> u64 {
        self.started
    }

    /// Whether every send numbered below `number` has finished: `flush`
    /// waits for this, and never for a response, so a handler can await it.
    pub(crate) fn sent_before(&self, number: u64) -> bool {
        self.sends.first().is_none_or(|oldest| *oldest >= number)
    }

    /// Whether nothing is in flight, a send or a response: `shutdown` waits
    /// for this.
    pub(crate) fn is_idle(&self) -> bool {
        self.sends.is_empty() && self.responses == 0
    }
}

impl Shared {
    /// Refuses an environment other than the one this client was limited to
    /// in code. The secret key's own scope is checked separately, first.
    /// `known` is every environment in the configuration.
    pub(crate) fn check_serves(
        &self,
        environment: &Environment,
        known: &[Environment],
    ) -> Result<(), Error> {
        let mismatch = |message| Err(Error::new(ErrorCode::EnvironmentMismatch, message));
        let Some(selector) = &self.environment else {
            return Ok(());
        };
        // With a backend named too, the platform looked the environment up and
        // this client is pinned to the id it answered. The name is not compared
        // again: the platform knows names the label does not carry, such as a
        // pull request's.
        if self.config.targeted && selector.matches_kind_of(environment) {
            return Ok(());
        }
        if !selector.matches(environment) {
            return mismatch("the request is for an environment this backend is not set to serve");
        }
        if selector.is_ambiguous(known) {
            return mismatch(
                "the environment this backend is set to serve names more than one preview; use its id",
            );
        }
        Ok(())
    }

    pub(crate) fn warn(&self, message: &str) {
        crate::usage::safe_warn(&self.warn, message);
    }

    /// Runs work that must finish even if whoever started it goes away.
    /// `Client::shutdown` waits for it.
    ///
    /// The work runs on the runtime the client was built on, which outlives
    /// per-connection and per-worker runtimes.
    pub(crate) fn spawn(self: &Arc<Self>, future: BoxFuture<'static, ()>) {
        self.spawn_warning(Box::pin(async move {
            future.await;
            None
        }));
    }

    /// As [`spawn`](Self::spawn), for work that ends in a warning.
    pub(crate) fn spawn_warning(
        self: &Arc<Self>,
        future: BoxFuture<'static, crate::usage::WarningOutcome>,
    ) {
        if !self.start(future) {
            self.warn("background work could not start: no Tokio runtime is running");
        }
    }

    /// Starts work on the client's runtime and says nothing itself. `false`
    /// when there is no runtime to start it on; a runtime that has stopped
    /// drops the work too. Work that must not vanish in silence says so when
    /// it is dropped.
    ///
    /// Publish the outcome and end shutdown accounting before builder logging.
    pub(crate) fn start(
        self: &Arc<Self>,
        future: BoxFuture<'static, crate::usage::WarningOutcome>,
    ) -> bool {
        let Some(handle) = self
            .runtime
            .get()
            .cloned()
            .or_else(|| Handle::try_current().ok())
        else {
            return false;
        };
        let pending = Pending::new(self);
        handle.spawn(async move {
            let warning = future.await;
            drop(pending);
            if let Some((warn, warning)) = warning {
                crate::usage::safe_warn(&warn, &warning);
            }
        });
        true
    }

    /// Posts what this process found out about itself. `Err` says why the
    /// platform did not take it.
    pub(crate) async fn post_runtime(
        &self,
        path: &str,
        payload: &serde_json::Value,
    ) -> Result<(), String> {
        let request = Api::request(
            http::Method::POST,
            &format!("{}{path}", self.api_url),
            Some(&self.secret_key),
            Some(Bytes::from(payload.to_string())),
        )?;
        let response = self.api.exchange(request, RUNTIME_DEADLINE).await?;
        if response.status().is_success() {
            return Ok(());
        }
        Err(format!(
            "the platform returned HTTP {}",
            response.status().as_u16()
        ))
    }

    pub(crate) async fn report_health(&self, status: &str) {
        let mut payload = serde_json::json!({ "status": status });
        if let Some(id) = &self.instance_id {
            payload["instanceId"] = id.as_str().into();
        }
        let _ = self.post_runtime(wire::HEALTH_PATH, &payload).await;
    }

    /// Sends usage reported after the response started, to the address the
    /// gateway signed into the request.
    pub(crate) async fn deliver_post_stream(
        &self,
        request: &LateUsage,
        measurements: Vec<Measurement>,
        units: Option<Units>,
    ) -> Result<(), ReportError> {
        let subscription_id = request.subscription_id.as_deref();
        let Some(subscription_id) = subscription_id.filter(|id| !id.is_empty()) else {
            return Err(ReportError::not_recorded(
                "this request carries no subscription, so usage reported after the response starts cannot be attributed; report before the response starts",
            ));
        };
        let config = self
            .config
            .current()
            .await
            .map_err(|error| ReportError::not_recorded(error.to_string()))?;
        let metering = &config.metering;
        if !metering.enabled {
            return Err(ReportError::not_recorded("metering is not enabled"));
        }
        let event = PostStreamEvent::new(
            &request.request_id,
            subscription_id,
            new_nonce(),
            &measurements,
            units.as_ref(),
        )
        .of(
            request.subscriber_id.as_deref(),
            &request.route_id,
            request.compiled_plan_id.as_deref(),
            (self.clock)(),
        );
        for (meter, quantity) in &event.meters {
            if !metering.allowed_meters.is_empty() && !metering.allowed_meters.contains(meter) {
                return Err(ReportError::not_recorded(format!(
                    "meter {meter:?} is not one this secret key may report"
                )));
            }
            if metering.per_event_max > 0.0 && *quantity as f64 > metering.per_event_max {
                return Err(ReportError::not_recorded(format!(
                    "meter {meter:?} quantity {quantity} exceeds the per-report maximum"
                )));
            }
        }
        let body = serde_json::to_vec(&event)
            .map(Bytes::from)
            .map_err(|error| ReportError::not_recorded(error.to_string()))?;
        self.deliver_usage(
            &request.report_url,
            &metering.credential,
            body,
            |_| Some(()),
        )
        .await
    }

    /// Posts one signed usage report until the platform answers it, and
    /// returns what `read` takes from the accepting answer. An answer it
    /// cannot read is sent again like a broken connection: every try sends the
    /// same bytes, which never count twice.
    pub(crate) async fn deliver_usage<T>(
        &self,
        endpoint: &str,
        credential: &str,
        body: Bytes,
        read: fn(&[u8]) -> Option<T>,
    ) -> Result<T, ReportError> {
        let signature = wire::hmac_base64url(&body, credential);
        let mut attempt = 0;
        loop {
            let mut outcome = self
                .post_usage(endpoint, credential, &signature, body.clone())
                .await;
            if let Ok(response) = &outcome {
                if response.status().is_success() {
                    if let Some(answer) = read(response.body()) {
                        return Ok(answer);
                    }
                    outcome =
                        Err("the platform's answer to the report was not understood".to_owned());
                }
            }
            let retry_after = match &outcome {
                Ok(response)
                    if response.status().as_u16() != 429
                        && !response.status().is_server_error() =>
                {
                    return Err(refused(response));
                }
                Ok(response) => retry_after(response, &self.clock),
                Err(_) => None,
            };
            let Some(delay) = self.retry_delays.get(attempt) else {
                return Err(match outcome {
                    Ok(response) => refused(&response),
                    Err(error) => ReportError::not_recorded(error),
                });
            };
            tokio::time::sleep(retry_after.map_or(*delay, |after| after.min(MAX_RETRY_AFTER)))
                .await;
            attempt += 1;
        }
    }

    async fn post_usage(
        &self,
        endpoint: &str,
        credential: &str,
        signature: &str,
        body: Bytes,
    ) -> Result<http::Response<Bytes>, String> {
        let mut request = Api::request(http::Method::POST, endpoint, Some(credential), Some(body))?;
        request.headers_mut().insert(
            names::HEADER_METERING_SIGNATURE,
            signature.parse().map_err(|_| "invalid signature header")?,
        );
        self.api.exchange(request, POST_STREAM_DEADLINE).await
    }
}

/// Whether the secret key may be sent to this address: it never travels in
/// the clear, except to this machine.
pub(crate) fn is_safe_address(address: &str) -> bool {
    let Ok(uri) = address.parse::<http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host().filter(|host| !host.is_empty()) else {
        return false;
    };
    if uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
        return true;
    }
    uri.scheme() == Some(&http::uri::Scheme::HTTP)
        && matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// One unit of work `Client::shutdown` waits for, until it finishes or its
/// runtime drops it: a send in the background, or a response that is still
/// open and may yet report stream usage. `Client::flush` waits for the sends
/// only.
pub(crate) struct Pending {
    shared: Arc<Shared>,
    /// The number of a send. `None` for an open response.
    send: Option<u64>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pending")
    }
}

impl Pending {
    /// A send in flight.
    pub(crate) fn new(shared: &Arc<Shared>) -> Self {
        let mut in_flight = lock(&shared.in_flight);
        let number = in_flight.started;
        in_flight.started += 1;
        in_flight.sends.insert(number);
        Self {
            shared: Arc::clone(shared),
            send: Some(number),
        }
    }

    /// A response that is still open.
    pub(crate) fn open_response(shared: &Arc<Shared>) -> Self {
        lock(&shared.in_flight).responses += 1;
        Self {
            shared: Arc::clone(shared),
            send: None,
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut in_flight = lock(&self.shared.in_flight);
        match self.send {
            Some(number) => {
                in_flight.sends.remove(&number);
            }
            None => in_flight.responses -= 1,
        }
        drop(in_flight);
        self.shared.finished.notify_waiters();
    }
}

fn refused(response: &http::Response<Bytes>) -> ReportError {
    let status = response.status();
    let platform = PlatformError::parse(response.body()).error;
    let code = (!platform.code.is_empty()).then_some(platform.code);
    ReportError::NotRecorded {
        transport: Transport::PostStream,
        reason: match &code {
            Some(code) => format!("the platform returned HTTP {} {code}", status.as_u16()),
            None => format!("the platform returned HTTP {}", status.as_u16()),
        },
        platform_code: code,
        status: Some(status),
    }
}

fn retry_after(response: &http::Response<Bytes>, clock: &Clock) -> Option<Duration> {
    let raw = response
        .headers()
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?;
    if let Ok(seconds) = raw.trim().parse::<f64>() {
        return Duration::try_from_secs_f64(seconds).ok();
    }
    let at = httpdate::parse_http_date(raw).ok()?;
    Some(at.duration_since(clock()).unwrap_or(Duration::ZERO))
}

fn new_nonce() -> String {
    let mut bytes = [0u8; 16];
    // A failure leaves zeroes; the platform then rejects a repeated nonce,
    // which is the safe outcome.
    let _ = getrandom::fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid { code, message } => write!(f, "farthershore: {code}: {message}"),
            Self::NotRecorded { reason, .. } => {
                write!(f, "farthershore: usage not recorded: {reason}")
            }
        }
    }
}

impl std::error::Error for ReportError {}

/// Usage that could not be recorded becomes a 500 `internal_error`, so a
/// handler can use `?` on [`Context::report`](crate::Context::report). The
/// reason is kept in [`Error::message`] and as the error's source, and is
/// never sent to the caller.
impl From<ReportError> for Error {
    fn from(error: ReportError) -> Self {
        Error::new(ErrorCode::InternalError, error.to_string())
            .caused_by(std::sync::Arc::new(error))
    }
}
