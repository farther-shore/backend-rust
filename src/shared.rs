use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::error::Error;
use crate::http_client::{Api, Clock, PlatformError};
use crate::names;
use crate::nonce::{NonceStore, RefreshLimiter};
use crate::platform::{Config, ConfigCache, Environment, EnvironmentSelector, KeyCache};
use crate::usage::{BoxFuture, Measurement, PostStreamEvent, ReportError, Units};
use crate::vocabulary::{ErrorCode, Transport};
use crate::webhooks::Webhooks;
use crate::wire;

const HEALTH_DEADLINE: Duration = Duration::from_secs(5);
const POST_STREAM_DEADLINE: Duration = Duration::from_secs(10);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(10);

pub(crate) use crate::usage::Warn;

/// Everything one client owns, shared by its clones and by every request it
/// verifies.
pub(crate) struct Shared {
    pub secret_key: String,
    pub api_url: String,
    pub instance_id: Option<String>,
    pub environments: Option<Vec<EnvironmentSelector>>,
    pub api: Api,
    pub nonces: Arc<dyn NonceStore>,
    pub shared_nonces: bool,
    pub warn: Warn,
    pub clock: Clock,
    pub config: ConfigCache,
    pub limiter: RefreshLimiter,
    pub keys: OnceLock<KeyCache>,
    pub retry_delays: Vec<Duration>,
    pub pending: AtomicUsize,
    pub idle: Notify,
    pub runtime: OnceLock<Handle>,
    pub webhooks: Webhooks,
}

impl Shared {
    /// Refuses an environment outside the ones this client was limited to
    /// in code. The secret key's own scope is checked separately, first.
    pub(crate) fn check_serves(&self, environment: &Environment) -> Result<(), Error> {
        let Some(selectors) = &self.environments else {
            return Ok(());
        };
        if selectors
            .iter()
            .any(|selector| selector.matches(environment))
        {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::EnvironmentMismatch,
            "the request is for an environment this backend is not set to serve",
        ))
    }

    pub(crate) fn warn(&self, message: &str) {
        crate::usage::safe_warn(&self.warn, message);
    }

    pub(crate) fn key_cache(&self, config: &Config) -> &KeyCache {
        self.keys.get_or_init(|| {
            KeyCache::new(
                self.api.clone(),
                config.jwks_url.clone(),
                Arc::clone(&self.clock),
            )
        })
    }

    /// Runs work that must finish even if whoever started it goes away.
    /// `Client::shutdown` waits for it.
    ///
    /// The work runs on the runtime the client was built on, which outlives
    /// per-connection and per-worker runtimes.
    pub(crate) fn spawn(self: &Arc<Self>, future: BoxFuture<'static, ()>) {
        let Some(handle) = self
            .runtime
            .get()
            .cloned()
            .or_else(|| Handle::try_current().ok())
        else {
            self.warn("background work could not start: no Tokio runtime is running");
            return;
        };
        let pending = Pending::new(self);
        handle.spawn(async move {
            let _pending = pending;
            future.await;
        });
    }

    /// Publish the outcome and end shutdown accounting before builder logging.
    pub(crate) fn spawn_warning(
        self: &Arc<Self>,
        future: BoxFuture<'static, crate::usage::WarningOutcome>,
    ) {
        let Some(handle) = self
            .runtime
            .get()
            .cloned()
            .or_else(|| Handle::try_current().ok())
        else {
            self.warn("background work could not start: no Tokio runtime is running");
            return;
        };
        let pending = Pending::new(self);
        handle.spawn(async move {
            let warning = future.await;
            drop(pending);
            if let Some((warn, warning)) = warning {
                crate::usage::safe_warn(&warn, &warning);
            }
        });
    }

    pub(crate) async fn report_health(&self, status: &str) {
        let mut payload = serde_json::json!({ "status": status });
        if let Some(id) = &self.instance_id {
            payload["instanceId"] = id.as_str().into();
        }
        let request = Api::request(
            http::Method::POST,
            &format!("{}{}", self.api_url, wire::HEALTH_PATH),
            Some(&self.secret_key),
            Some(Bytes::from(payload.to_string())),
        );
        if let Ok(request) = request {
            let _ = self.api.exchange(request, HEALTH_DEADLINE).await;
        }
    }

    /// Sends usage reported after the response started.
    pub(crate) async fn deliver_post_stream(
        &self,
        request_id: &str,
        subscription_id: Option<&str>,
        measurements: Vec<Measurement>,
        units: Option<Units>,
    ) -> Result<(), ReportError> {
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
            request_id,
            subscription_id,
            new_nonce(),
            &measurements,
            units.as_ref(),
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
        let endpoint = if metering.endpoint.starts_with("http://")
            || metering.endpoint.starts_with("https://")
        {
            metering.endpoint.clone()
        } else {
            format!("{}{}", self.api_url, metering.endpoint)
        };
        self.deliver_usage(&endpoint, &metering.credential, body, |_| Some(()))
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

/// Counts one unit of work `Client::shutdown` waits for, until it finishes
/// or its runtime drops it: a background delivery, or a response that is
/// still open and may yet report stream usage.
pub(crate) struct Pending(Arc<Shared>);

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pending")
    }
}

impl Pending {
    pub(crate) fn new(shared: &Arc<Shared>) -> Self {
        shared.pending.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(shared))
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.0.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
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
