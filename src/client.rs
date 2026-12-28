use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::Method;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::base_path;
use crate::context::Context;
use crate::error::Error;
use crate::events_report::RequestEvents;
use crate::http_client::{Api, Clock, HttpClient};
use crate::names;
use crate::nonce::{MemoryNonceStore, NonceStore, RefreshLimiter};
use crate::platform::{is_exact_name, ConfigCache, EnvironmentSelector};
use crate::post_stream::LateUsage;
use crate::request::{Extracted, Headers, IncomingBody, IncomingRequest};
use crate::shared::{InFlight, Shared, Warn};
use crate::signing::{self, Checker, PlatformRoot, PINNED_PLATFORM_ROOTS};
use crate::usage::{default_warn, Deliver, Reporter};
use crate::verify;
use crate::vocabulary::{ErrorCode, ReplayMode, SECRET_KEY_ENV};
use crate::webhook_receiver;
use crate::webhook_signature::DeliveryHeaders;
use crate::webhooks::{WebhookResponse, Webhooks};
use crate::wire::{self, lock};

/// Proof that the gateway signed a request's headers, from
/// [`Client::check_signature`]. Pass it to
/// [`Client::verify_checked`] with the same
/// request and its body.
pub struct SignatureProof {
    /// The client that proved it.
    pub(crate) client: Arc<Shared>,
    pub(crate) signed: Vec<Option<String>>,
}

impl fmt::Debug for SignatureProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignatureProof")
    }
}

const DEFAULT_API_URL: &str = "https://core.farthershore.com";
const STREAM_WARNING: &str = "this route does not declare post-stream billing, so usage reported after the response starts is not recorded; add postStream: true to the route's metering";

/// Verifies requests and reports usage for one backend.
///
/// Create one at startup and share it: it is cheap to clone and safe for
/// concurrent use. It requires a Tokio runtime.
///
/// ```no_run
/// use farthershore_backend::Client;
///
/// # async fn start() -> Result<(), farthershore_backend::Error> {
/// let fs = Client::from_env()?;
/// fs.ready().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Client {
    pub(crate) shared: Arc<Shared>,
}

impl Client {
    /// A client with every option at its default and the secret key from
    /// the `FS_SECRET_KEY` environment variable ([`SECRET_KEY_ENV`]).
    ///
    /// It makes no network call. The client loads its configuration on the
    /// first request; call [`ready`](Self::ready) at startup to load it
    /// eagerly and fail fast.
    pub fn from_env() -> Result<Self, Error> {
        Self::builder().build()
    }

    /// A builder, for setting the secret key or other options in code.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// Loads the client's configuration and tells the platform this process
    /// is ready to serve. Calling it is optional; it turns a bad secret key
    /// into a startup error instead of a failure on the first request.
    pub async fn ready(&self) -> Result<(), Error> {
        self.shared.config.current().await?;
        self.shared.report_health(wire::HEALTH_READY).await;
        Ok(())
    }

    /// Whether the client has loaded its configuration, and so can verify
    /// requests. Serve it from a readiness endpoint; it makes no network
    /// call.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.shared.config.is_loaded()
    }

    /// What the client has loaded and can do, for a health endpoint.
    #[must_use]
    pub fn health(&self) -> Health {
        let loaded = self.shared.config.loaded();
        Health {
            configuration: loaded.is_some(),
            verification: loaded.is_some(),
            metering: loaded.is_some_and(|config| config.metering.enabled),
        }
    }

    /// How far replay protection reaches: one process with the default
    /// in-memory store, every replica with a shared [`NonceStore`].
    #[must_use]
    pub fn replay_protection(&self) -> ReplayMode {
        if self.shared.shared_nonces {
            ReplayMode::Shared
        } else {
            ReplayMode::SingleInstance
        }
    }

    /// Waits for responses still open and for usage and analytics events
    /// still being delivered, then tells the platform this process is
    /// stopping. Call it after the HTTP server has shut down, and bound it
    /// with a timeout if the process must exit by a deadline.
    pub async fn shutdown(&self) {
        self.wait(InFlight::is_idle).await;
        self.shared.report_health(wire::HEALTH_STOPPING).await;
    }

    /// Refuses, from its headers alone, a request that cannot verify: no
    /// signature, or a required header missing or malformed. It makes no call and reads no body. A framework integration
    /// runs it before buffering the request body; [`Client::verify_request`]
    /// runs it too.
    pub fn preflight(&self, headers: &dyn Headers) -> Result<(), Error> {
        verify::preflight(headers)
    }

    /// The path your customer called, for a path your app received: the same
    /// path without the prefix [`ClientBuilder::base_path`] names. An
    /// integration compares it with [`WEBHOOK_PATH`](crate::WEBHOOK_PATH).
    /// Pass [`verify_request`](Self::verify_request) the path as received; it
    /// does this itself.
    #[must_use]
    pub fn public_path<'a>(&self, path: &'a str) -> &'a str {
        base_path::without(self.shared.base_path.as_deref(), path)
    }

    /// Verifies that a request was signed by the gateway and has not been
    /// changed or replayed. Every failure is an [`Error`]; there is no way
    /// for an unverified request to produce a [`Context`].
    ///
    /// Most backends use a framework integration, which calls this for you.
    /// Everything is read from `request` before this returns, so the future
    /// borrows nothing from it.
    pub fn verify_request(
        &self,
        request: IncomingRequest<'_>,
    ) -> impl Future<Output = Result<Context, Error>> + Send + 'static {
        self.verify(None, request)
    }

    /// Proves, from the headers alone, that the gateway signed this request
    /// for this client's key and business and that the signature has not
    /// expired. It reads no body (`request.body` is not looked at), so an
    /// integration runs it before buffering one: a sender with no valid
    /// signature then costs nothing but its headers.
    ///
    /// It is the first half of verification. Pass the proof to
    /// [`verify_checked`](Self::verify_checked) with the same request and its
    /// body, which does not repeat the work done here.
    pub fn check_signature(
        &self,
        request: IncomingRequest<'_>,
    ) -> impl Future<Output = Result<SignatureProof, Error>> + Send + 'static {
        let preflight = verify::preflight(request.headers);
        let path = self.public_path(request.path);
        let extracted = Extracted::read(IncomingRequest {
            path,
            body: IncomingBody::Exempt,
            ..request
        });
        let shared = Arc::clone(&self.shared);
        async move {
            shared.runtime.get_or_init(Handle::current);
            preflight?;
            let config = shared.config.current().await?;
            verify::prove(&shared, &config, &extracted)?;
            Ok(SignatureProof {
                signed: extracted.signed(),
                client: shared,
            })
        }
    }

    /// [`verify_request`](Self::verify_request) for a request whose signature
    /// [`check_signature`](Self::check_signature) already proved. A proof for
    /// another request or from another client is ignored, and the request is
    /// verified from scratch.
    pub fn verify_checked(
        &self,
        proof: SignatureProof,
        request: IncomingRequest<'_>,
    ) -> impl Future<Output = Result<Context, Error>> + Send + 'static {
        self.verify(Some(proof), request)
    }

    /// Waits for the usage and analytics events being delivered when it is
    /// called, and leaves the client open, so it can be called after every
    /// request. On a host that freezes your code once it has answered, do the
    /// work in a function of its own, then await this on its result before the
    /// handler returns, so what a handler that fails has sent is delivered
    /// too.
    ///
    /// It waits for nothing that starts later, such as another request's
    /// events, and not for a response to finish, so a handler can await it.
    /// Returns `false` if those deliveries were still in flight after
    /// `timeout`; they carry on regardless.
    pub async fn flush(&self, timeout: Duration) -> bool {
        let started = lock(&self.shared.in_flight).started();
        let delivered = self.wait(|in_flight| in_flight.sent_before(started));
        tokio::time::timeout(timeout, delivered).await.is_ok()
    }

    /// Waits until what is in flight is `done`.
    async fn wait(&self, done: impl Fn(&InFlight) -> bool) {
        loop {
            let finished = self.shared.finished.notified();
            tokio::pin!(finished);
            finished.as_mut().enable();
            if done(&lock(&self.shared.in_flight)) {
                break;
            }
            finished.await;
        }
    }

    fn verify(
        &self,
        proof: Option<SignatureProof>,
        request: IncomingRequest<'_>,
    ) -> impl Future<Output = Result<Context, Error>> + Send + 'static {
        // Traffic that cannot verify is refused before anything is loaded,
        // so it can never cause a call to the platform.
        let preflight = verify::preflight(request.headers);
        let path = self.public_path(request.path);
        let mut extracted = Extracted::read(IncomingRequest { path, ..request });
        let shared = Arc::clone(&self.shared);
        let signed = extracted.signed();
        extracted.proven = proof
            .is_some_and(|proof| Arc::ptr_eq(&proof.client, &shared) && proof.signed == signed);
        async move {
            shared.runtime.get_or_init(Handle::current);
            preflight?;
            let config = shared.config.current().await?;
            let method = extracted.method.clone();
            let path = extracted.path.clone();
            let lane = extracted.response.clone();
            let verified = verify::verify(&shared, &config, extracted).await?;

            let claims = verified.signed_context.as_ref();
            let subscriber_id = claims.and_then(|context| context.subscriber_id.clone());
            let late = Arc::new(LateUsage {
                report_url: verified.report_url.clone(),
                request_id: verified.request_id.clone(),
                route_id: verified.route_id.clone(),
                subscription_id: claims.and_then(|context| context.subscription_id.clone()),
                subscriber_id: subscriber_id.clone(),
                compiled_plan_id: claims.and_then(|context| context.compiled_plan_id.clone()),
            });
            let delivering = Arc::clone(&shared);
            let deliver: Deliver = Box::new(move |measurements, units| {
                let (shared, late) = (Arc::clone(&delivering), Arc::clone(&late));
                Box::pin(
                    async move { shared.deliver_post_stream(&late, measurements, units).await },
                )
            });
            let events = RequestEvents {
                report_url: verified.report_url.clone(),
                subscriber_id,
                request_id: verified.request_id.clone(),
            };
            // A request that names no customer keys its events under none.
            let customer = events.subscriber_id.clone().unwrap_or_default();
            let secret_key = shared.secret_key.clone();
            let events = events.channel(&shared);
            let mut reporter = Reporter::new(secret_key, method, path, lane, deliver, events);
            reporter.warn = Arc::clone(&shared.warn);
            reporter.customer = customer;
            let spawning = Arc::clone(&shared);
            reporter.spawn = Arc::new(move |future| spawning.spawn_warning(future));
            let reporter = Arc::new(reporter);
            let undeclared = config
                .metering
                .post_stream_route_ids
                .as_ref()
                .is_some_and(|routes| !routes.contains(&verified.route_id));
            let warning = if undeclared {
                Some(STREAM_WARNING)
            } else {
                None
            };
            Ok(Context::new(verified, shared, reporter, warning))
        }
    }

    /// Answers a request for [`WEBHOOK_PATH`](crate::WEBHOOK_PATH). The
    /// framework integrations call it; an application never needs to.
    pub fn handle_webhook(
        &self,
        method: &Method,
        headers: &dyn Headers,
        body: Bytes,
    ) -> impl Future<Output = WebhookResponse> + Send + 'static {
        let delivery = if method == Method::POST {
            Some(DeliveryHeaders::read(headers))
        } else {
            None
        };
        let shared = Arc::clone(&self.shared);
        async move {
            let Some(delivery) = delivery else {
                return WebhookResponse::method_not_allowed();
            };
            // Its own task: a sender that gives up waiting must not cut a
            // handler off part-way or leave a claimed delivery unsettled.
            let (done, outcome) = tokio::sync::oneshot::channel();
            let receiving = Arc::clone(&shared);
            shared.spawn(Box::pin(async move {
                let response = webhook_receiver::receive(&receiving, delivery, body).await;
                let _ = done.send(response);
            }));
            outcome
                .await
                .unwrap_or_else(|_| WebhookResponse::handler_failed())
        }
    }

    /// The largest webhook body the receiver accepts.
    #[must_use]
    pub fn webhook_max_body_bytes(&self) -> usize {
        self.shared.webhooks.max_body_bytes
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("api_url", &self.shared.api_url)
            .finish_non_exhaustive()
    }
}

/// What a [`Client`] has loaded, from [`Client::health`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Health {
    /// The configuration has been loaded from the platform.
    pub configuration: bool,
    /// Requests can be verified.
    pub verification: bool,
    /// Usage reported after a response starts can be delivered.
    pub metering: bool,
}

impl ReplayMode {
    /// Whether replay is refused across every replica, not just this process.
    #[must_use]
    pub fn cross_replica(self) -> bool {
        self == Self::Shared
    }
}

/// Configures a [`Client`]. Create one with [`Client::builder`].
#[derive(Default)]
#[must_use]
pub struct ClientBuilder {
    secret_key: Option<String>,
    api_url: Option<String>,
    instance_id: Option<String>,
    http: Option<Arc<dyn HttpClient>>,
    nonces: Option<Arc<dyn NonceStore>>,
    warn: Option<Warn>,
    webhooks: Option<Webhooks>,
    backend: Option<String>,
    environment: Option<EnvironmentSelector>,
    base_path: Option<String>,
    roots: Option<Vec<PlatformRoot>>,
    pub(crate) clock: Option<Clock>,
    pub(crate) retry_delays: Option<Vec<Duration>>,
}

impl ClientBuilder {
    /// Sets the secret key. Without it, [`build`](Self::build) reads the
    /// `FS_SECRET_KEY` environment variable: the only option the SDK ever
    /// reads from the environment.
    pub fn secret_key(mut self, key: impl Into<String>) -> Self {
        self.secret_key = Some(key.into());
        self
    }

    /// Sets the Farther Shore API base URL. The default is the production
    /// API. It is never read from the environment.
    pub fn api_url(mut self, url: impl Into<String>) -> Self {
        self.api_url = Some(url.into());
        self
    }

    /// Sets the HTTP client used to call the Farther Shore API. The default,
    /// with the `reqwest` feature, is a new `reqwest::Client`.
    pub fn http_client(mut self, client: impl HttpClient) -> Self {
        self.http = Some(Arc::new(client));
        self
    }

    /// Sets where accepted request ids are remembered. The default is in
    /// memory, which protects a single process from replays. Use a shared
    /// store when running several replicas.
    pub fn nonce_store(mut self, store: impl NonceStore) -> Self {
        self.nonces = Some(Arc::new(store));
        self
    }

    /// Sets where the client writes warnings, such as a signed request for a
    /// route this backend does not serve or a webhook handler that failed. The
    /// default logs them at `warn`
    /// through the [`log`](https://docs.rs/log) facade, target `farthershore`.
    ///
    /// The function must not block: it runs on the task that delivers usage,
    /// after the delivery outcome has been published to every waiting report.
    pub fn on_warning(mut self, warn: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.warn = Some(Arc::new(warn));
        self
    }

    /// Names this process in the health status it reports.
    pub fn instance_id(mut self, id: impl Into<String>) -> Self {
        self.instance_id = Some(id.into());
        self
    }

    /// Sets the handlers for platform webhooks, which the framework
    /// integrations receive on [`WEBHOOK_PATH`](crate::WEBHOOK_PATH).
    pub fn webhooks(mut self, webhooks: Webhooks) -> Self {
        self.webhooks = Some(webhooks);
        self
    }

    /// Binds this client to one backend, by the name it has in your
    /// business. Set [`environment`](Self::environment) beside it: together
    /// they say exactly which deployment this process is, and a request or a
    /// configuration for any other is refused.
    ///
    /// ```
    /// use farthershore_backend::{Client, EnvironmentSelector};
    ///
    /// let production = Client::builder()
    ///     .backend("api")
    ///     .environment(EnvironmentSelector::production());
    /// let preview = Client::builder()
    ///     .backend("api")
    ///     .environment(EnvironmentSelector::preview("pr-42"));
    /// # let _ = (production, preview);
    /// ```
    ///
    /// The first configuration loaded fixes the business, backend,
    /// environment and the environment's version for as long as the client
    /// lives.
    pub fn backend(mut self, backend: impl Into<String>) -> Self {
        self.backend = Some(backend.into());
        self
    }

    /// Limits this client to one environment. A request or webhook for any
    /// other is refused with `environment_mismatch`.
    ///
    /// On its own, without [`backend`](Self::backend), it only narrows what
    /// the secret key already serves: an environment the key does not serve
    /// stays refused, a preview that does not exist matches nothing, and so
    /// does a name that fits more than one preview.
    /// Without it, the client serves every environment the key serves.
    pub fn environment(mut self, environment: EnvironmentSelector) -> Self {
        self.environment = Some(environment);
        self
    }

    /// Sets the path of this backend's origin, when it has one and your host
    /// passes it on: `/api` for a backend bound at `https://example.com/api`.
    ///
    /// The gateway signs the path your customer called, `/v1/widgets`. The
    /// client removes the prefix from the path your app receives,
    /// `/api/v1/widgets`, before it checks the signature, recognises a webhook
    /// or compares routes. Your router still sees the path as it was received.
    /// Leave the option out when your host already removes the prefix.
    ///
    /// Write it as it appears in the URL, percent-encoded: `/caf%C3%A9`, not
    /// `/café`. A character outside printable ASCII makes
    /// [`build`](Self::build) fail.
    pub fn base_path(mut self, path: impl Into<String>) -> Self {
        self.base_path = Some(path.into());
        self
    }

    /// Replaces the platform roots this client trusts, for tests only. The
    /// default is [`PINNED_PLATFORM_ROOTS`]. The
    /// [`testing`](crate::testing) platform sets its own.
    pub fn trusted_roots(mut self, roots: impl IntoIterator<Item = PlatformRoot>) -> Self {
        self.roots = Some(roots.into_iter().collect());
        self
    }

    /// Builds the client. Fails with `missing_token` when no secret key is
    /// set, with `invalid_token` when it is not a Farther Shore secret key,
    /// and with `invalid_configuration` for an option it cannot honour.
    pub fn build(self) -> Result<Client, Error> {
        let secret_key = self
            .secret_key
            .or_else(|| std::env::var(SECRET_KEY_ENV).ok())
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::MissingToken,
                    format!("{SECRET_KEY_ENV} is required"),
                )
            })?;
        if !wire::secret_key_is_valid(&secret_key) {
            return Err(Error::new(
                ErrorCode::InvalidToken,
                format!(
                    "{SECRET_KEY_ENV} must start with {}",
                    wire::secret_key_prefixes()
                ),
            ));
        }
        let api_url = self
            .api_url
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| DEFAULT_API_URL.to_owned())
            .trim_end_matches('/')
            .to_owned();
        let http = match self.http {
            Some(http) => http,
            None => default_http_client()?,
        };
        let api = Api { http };
        let clock: Clock = self.clock.unwrap_or_else(|| Arc::new(SystemTime::now));
        let warn = self.warn.unwrap_or_else(default_warn);
        let mut webhooks = self.webhooks.unwrap_or_default();
        webhooks.warn = Arc::clone(&warn);
        let roots = self.roots.as_deref().unwrap_or(PINNED_PLATFORM_ROOTS);
        let signatures = Checker::new(roots, signing::key_id(&secret_key))?;
        self.base_path
            .as_deref()
            .map_or(Ok(()), base_path::validate)?;
        let target = target(self.backend.as_deref(), self.environment.as_ref())?;

        let mut request = serde_json::json!({
            "sdkVersion": crate::VERSION,
            "sdkLanguage": wire::SDK_LANGUAGE,
        });
        if let Some(id) = &self.instance_id {
            request["instanceId"] = id.as_str().into();
        }
        let targeted = target.is_some();
        if let Some(target) = target {
            request["target"] = target;
        }
        let config = Arc::new(ConfigCache::new(
            api.clone(),
            secret_key.clone(),
            &api_url,
            Bytes::from(request.to_string()),
            targeted,
            Arc::clone(&clock),
        ));
        Ok(Client {
            shared: Arc::new(Shared {
                secret_key,
                api_url,
                instance_id: self.instance_id,
                environment: self.environment,
                base_path: self.base_path,
                signatures,
                api,
                shared_nonces: self.nonces.is_some(),
                nonces: self.nonces.unwrap_or_else(|| {
                    Arc::new(MemoryNonceStore::with(1_000_000, Arc::clone(&clock)))
                }),
                warn,
                limiter: RefreshLimiter::new(Arc::clone(&clock)),
                clock,
                config,
                retry_delays: self
                    .retry_delays
                    .unwrap_or_else(|| [100, 250, 500].map(Duration::from_millis).to_vec()),
                in_flight: Mutex::default(),
                finished: Notify::new(),
                runtime: Handle::try_current()
                    .ok()
                    .map(OnceLock::from)
                    .unwrap_or_default(),
                webhooks,
            }),
        })
    }
}

/// The deployment to ask the platform for, when the client names one
/// exactly. An environment alone only narrows, so it is not asked for.
fn target(
    backend: Option<&str>,
    environment: Option<&EnvironmentSelector>,
) -> Result<Option<serde_json::Value>, Error> {
    let invalid = |message: String| Error::new(ErrorCode::InvalidConfiguration, message);
    environment.map_or(Ok(()), EnvironmentSelector::validate)?;
    let Some(backend) = backend else {
        return Ok(None);
    };
    if !is_exact_name(backend, &[names::WILDCARD, names::SCOPE_ALL]) {
        return Err(invalid(format!("{backend:?} does not name one backend")));
    }
    let Some(environment) = environment else {
        return Err(invalid(
            "ClientBuilder::backend needs ClientBuilder::environment beside it".to_owned(),
        ));
    };
    Ok(Some(serde_json::json!({
        "backend": backend,
        "environment": environment.name(),
    })))
}

#[cfg(feature = "reqwest")]
fn default_http_client() -> Result<Arc<dyn HttpClient>, Error> {
    Ok(Arc::new(reqwest::Client::new()))
}

#[cfg(not(feature = "reqwest"))]
fn default_http_client() -> Result<Arc<dyn HttpClient>, Error> {
    Err(Error::new(
        ErrorCode::InvalidConfiguration,
        "no HTTP client: enable the `reqwest` feature or pass one to ClientBuilder::http_client",
    ))
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder").finish_non_exhaustive()
    }
}
