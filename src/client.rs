use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::context::Context;
use crate::error::{Error, ErrorCode};
use crate::http_client::{Api, Clock, HttpClient};
use crate::nonce::{MemoryNonceStore, NonceStore, RefreshLimiter};
use crate::platform::{ConfigCache, EnvironmentSelector};
use crate::request::{Extracted, Headers, IncomingRequest};
use crate::shared::{Shared, Warn};
use crate::usage::{Deliver, ReportError, Reporter};
use crate::verify;
use crate::webhook_receiver::{self, SecretCache};
use crate::webhooks::{DeliveryHeaders, WebhookResponse, Webhooks};
use crate::wire;

/// The environment variable [`Client::from_env`] reads the secret key from.
pub const SECRET_KEY_ENV: &str = "FS_SECRET_KEY";

const API_URL_ENV: &str = "FS_CORE_URL";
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
    webhook_secrets: Arc<SecretCache>,
}

impl Client {
    /// A client configured from the environment: the secret key from
    /// `FS_SECRET_KEY`.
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
        self.shared.report_health("ready").await;
        Ok(())
    }

    /// Whether the client has loaded its configuration, and so can verify
    /// requests. Serve it from a readiness endpoint; it makes no network
    /// call.
    pub fn is_ready(&self) -> bool {
        self.shared.config.is_loaded()
    }

    /// What the client has loaded and can do, for a health endpoint.
    pub fn health(&self) -> Health {
        let loaded = self.shared.config.loaded();
        Health {
            secret_key: true,
            configuration: loaded.is_some(),
            verification: loaded.is_some(),
            metering: loaded.is_some_and(|config| config.metering.enabled),
        }
    }

    /// How far replay protection reaches: one process with the default
    /// in-memory store, every replica with a shared [`NonceStore`].
    pub fn replay_protection(&self) -> ReplayProtection {
        match self.shared.shared_nonces {
            true => ReplayProtection::Shared,
            false => ReplayProtection::SingleInstance,
        }
    }

    /// Waits for responses still open and usage still being delivered, then
    /// tells the platform this process is stopping. Call it after the HTTP server has shut down, and
    /// bound it with a timeout if the process must exit by a deadline.
    pub async fn shutdown(&self) {
        loop {
            let idle = self.shared.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if self.shared.pending.load(Ordering::SeqCst) == 0 {
                break;
            }
            idle.await;
        }
        self.shared.report_health("stopping").await;
    }

    /// Refuses, from its headers alone, a request that cannot verify: no
    /// signature, a required header missing, or a timestamp outside the
    /// window. It makes no call and reads no body. A framework integration
    /// runs it before buffering the request body; [`Client::verify_request`]
    /// runs it too.
    pub fn preflight(&self, headers: &dyn Headers) -> Result<(), Error> {
        verify::preflight(&self.shared, headers)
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
        // Traffic that cannot verify is refused before anything is loaded,
        // so it can never cause a call to the platform.
        let preflight = verify::preflight(&self.shared, request.headers);
        let extracted = Extracted::read(request);
        let shared = Arc::clone(&self.shared);
        async move {
            shared.runtime.get_or_init(Handle::current);
            preflight?;
            let config = shared.config.current().await?;
            let method = extracted.method.clone();
            let path = extracted.path.clone();
            let lane = extracted.response.clone();
            let verified = verify::verify(&shared, &config, extracted).await?;

            let request_id = verified.request_id.clone();
            let subscription_id = verified
                .signed_context
                .as_ref()
                .and_then(|context| context.subscription_id.clone());
            let delivering = Arc::clone(&shared);
            let deliver: Deliver = Box::new(move |measurements, units| {
                let shared = Arc::clone(&delivering);
                let request_id = request_id.clone();
                let subscription_id = subscription_id.clone();
                let (done, outcome) = tokio::sync::oneshot::channel();
                // Its own task: a caller that disconnects is still billed.
                delivering.spawn(Box::pin(async move {
                    let result = shared
                        .deliver_post_stream(
                            &request_id,
                            subscription_id.as_deref(),
                            measurements,
                            units,
                        )
                        .await;
                    let _ = done.send(result);
                }));
                Box::pin(async move {
                    outcome.await.unwrap_or_else(|_| {
                        Err(ReportError::not_recorded(
                            "the runtime shut down before the usage was delivered",
                        ))
                    })
                })
            });
            let reporter = Arc::new(Reporter::new(
                shared.secret_key.clone(),
                method,
                path,
                lane,
                deliver,
            ));
            let undeclared = config
                .metering
                .post_stream_route_ids
                .as_ref()
                .is_some_and(|routes| !routes.contains(&verified.route_id));
            Ok(Context::new(
                verified,
                shared,
                reporter,
                undeclared.then_some(STREAM_WARNING),
            ))
        }
    }

    /// Answers a request for [`WEBHOOK_PATH`](crate::WEBHOOK_PATH). The
    /// framework integrations call it; an application never needs to.
    pub fn handle_webhook(
        &self,
        method: &str,
        headers: &dyn Headers,
        body: Bytes,
    ) -> impl Future<Output = WebhookResponse> + Send + 'static {
        let delivery = (method == "POST").then(|| DeliveryHeaders::read(headers));
        let shared = Arc::clone(&self.shared);
        let secrets = Arc::clone(&self.webhook_secrets);
        async move {
            let Some(delivery) = delivery else {
                return WebhookResponse::method_not_allowed();
            };
            // Its own task: a sender that gives up waiting must not cut a
            // handler off part-way or leave a claimed delivery unsettled.
            let (done, outcome) = tokio::sync::oneshot::channel();
            let receiving = Arc::clone(&shared);
            shared.spawn(Box::pin(async move {
                let response =
                    webhook_receiver::receive(&receiving, &secrets, delivery, body).await;
                let _ = done.send(response);
            }));
            outcome
                .await
                .unwrap_or_else(|_| WebhookResponse::handler_failed())
        }
    }

    /// The largest webhook body the receiver accepts.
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
    /// A secret key is configured.
    pub secret_key: bool,
    /// The configuration has been loaded from the platform.
    pub configuration: bool,
    /// Requests can be verified.
    pub verification: bool,
    /// Usage reported after a response starts can be delivered.
    pub metering: bool,
}

/// How far one-time-use enforcement reaches, from
/// [`Client::replay_protection`].
///
/// A request older than the replay window is refused in every deployment.
/// Inside the window, remembering request ids stops a captured request from
/// being used again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayProtection {
    /// The default in-memory store: a captured request could be replayed
    /// once against each other replica, within the window.
    SingleInstance,
    /// A store passed to
    /// [`ClientBuilder::nonce_store`]: enforced across every replica that
    /// shares it.
    Shared,
}

impl ReplayProtection {
    /// Whether replay is refused across every replica, not just this process.
    pub fn cross_replica(self) -> bool {
        self == Self::Shared
    }
}

/// Configures a [`Client`]. Create one with [`Client::builder`].
#[derive(Default)]
pub struct ClientBuilder {
    secret_key: Option<String>,
    api_url: Option<String>,
    instance_id: Option<String>,
    http: Option<Arc<dyn HttpClient>>,
    nonces: Option<Arc<dyn NonceStore>>,
    warn: Option<Warn>,
    webhooks: Option<Webhooks>,
    environments: Option<Vec<EnvironmentSelector>>,
    pub(crate) clock: Option<Clock>,
    pub(crate) retry_delays: Option<Vec<Duration>>,
}

impl ClientBuilder {
    /// Sets the secret key. The default is the `FS_SECRET_KEY` environment
    /// variable.
    pub fn secret_key(mut self, key: impl Into<String>) -> Self {
        self.secret_key = Some(key.into());
        self
    }

    /// Sets the Farther Shore API base URL. The default is the `FS_CORE_URL`
    /// environment variable, then the production API.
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
    /// route this backend does not serve. The default logs them at `warn`
    /// through the [`log`](https://docs.rs/log) facade, target `farthershore`.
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

    /// Limits this client to some of the environments its secret key serves.
    /// A request or webhook for an environment no selector matches is
    /// refused with `environment_mismatch`.
    ///
    /// ```
    /// use farthershore_backend::{Client, EnvironmentSelector};
    ///
    /// let only_production = Client::builder().environments([EnvironmentSelector::Production]);
    /// let one_preview =
    ///     Client::builder().environments([EnvironmentSelector::Preview("pr-42".into())]);
    /// # let _ = (only_production, one_preview);
    /// ```
    ///
    /// Not calling this serves every environment the key serves. It can only
    /// narrow: an environment the key does not serve stays refused. A preview
    /// name that matches no current environment is allowed and never
    /// matches. An empty list, or a preview with an empty name, makes
    /// [`build`](Self::build) fail.
    pub fn environments(
        mut self,
        selectors: impl IntoIterator<Item = EnvironmentSelector>,
    ) -> Self {
        self.environments = Some(selectors.into_iter().collect());
        self
    }

    /// Builds the client. Fails with `missing_token` when no secret key is
    /// set and with `invalid_token` when it is not a Farther Shore secret
    /// key.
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
                format!("{SECRET_KEY_ENV} must start with fsrt_live_ or fsrt_test_"),
            ));
        }
        let api_url = self
            .api_url
            .or_else(|| std::env::var(API_URL_ENV).ok())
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
        let webhooks = self.webhooks.unwrap_or_default();
        webhooks.validate()?;
        if self
            .environments
            .as_ref()
            .is_some_and(|selectors| {
                selectors.is_empty()
                    || selectors
                        .iter()
                        .any(|selector| matches!(selector, EnvironmentSelector::Preview(name) if name.is_empty()))
            })
        {
            return Err(Error::with_status(
                ErrorCode::Internal,
                500,
                "environments must hold at least one selector, and a preview must be named by its slug or id",
            ));
        }

        let mut request = serde_json::json!({
            "sdkVersion": crate::VERSION,
            "sdkLanguage": "rust",
        });
        if let Some(id) = &self.instance_id {
            request["instanceId"] = id.as_str().into();
        }
        let config = ConfigCache::new(
            api.clone(),
            secret_key.clone(),
            &api_url,
            Bytes::from(request.to_string()),
            Arc::clone(&clock),
        );
        Ok(Client {
            shared: Arc::new(Shared {
                secret_key,
                api_url,
                instance_id: self.instance_id,
                environments: self.environments,
                api,
                shared_nonces: self.nonces.is_some(),
                nonces: self.nonces.unwrap_or_else(|| {
                    Arc::new(MemoryNonceStore::with(1_000_000, Arc::clone(&clock)))
                }),
                warn: self.warn.unwrap_or_else(|| {
                    Arc::new(|message| log::warn!(target: "farthershore", "{message}"))
                }),
                limiter: RefreshLimiter::new(Arc::clone(&clock)),
                clock,
                config,
                keys: OnceLock::new(),
                retry_delays: self
                    .retry_delays
                    .unwrap_or_else(|| [100, 250, 500].map(Duration::from_millis).to_vec()),
                pending: AtomicUsize::new(0),
                idle: Notify::new(),
                runtime: Handle::try_current()
                    .ok()
                    .map(OnceLock::from)
                    .unwrap_or_default(),
                webhooks,
            }),
            webhook_secrets: Arc::default(),
        })
    }
}

#[cfg(feature = "reqwest")]
fn default_http_client() -> Result<Arc<dyn HttpClient>, Error> {
    Ok(Arc::new(reqwest::Client::new()))
}

#[cfg(not(feature = "reqwest"))]
fn default_http_client() -> Result<Arc<dyn HttpClient>, Error> {
    Err(Error::new(
        ErrorCode::JwksUnavailable,
        "no HTTP client: enable the `reqwest` feature or pass one to ClientBuilder::http_client",
    ))
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder").finish_non_exhaustive()
    }
}
