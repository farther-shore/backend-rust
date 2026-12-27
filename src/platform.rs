//! What the SDK loads from the Farther Shore API: its configuration. Request
//! verification makes no network call once it is cached.

use std::collections::HashSet;

use arc_swap::ArcSwapOption;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use serde::Deserialize;
use tokio::time::Instant;

use http::StatusCode;

use crate::error::Error;
use crate::http_client::{age, Api, Clock, PlatformError};
use crate::names;
use crate::vocabulary::{EnvironmentKind, ErrorCode, SECRET_KEY_ENV};
use crate::wire;
use crate::wire::lock;

/// How long one load may take, and how long a request that needs its answer
/// waits.
const BOOTSTRAP_DEADLINE: Duration = Duration::from_secs(10);
/// How long a request waits for a refresh while the cached configuration can
/// still serve it.
const BOOTSTRAP_REFRESH_WAIT: Duration = Duration::from_secs(2);
/// How long the cached configuration is served without another attempt after a
/// due refresh failed.
const BOOTSTRAP_RETRY_PAUSE: Duration = Duration::from_secs(30);
const BOOTSTRAP_MIN_REFRESH: Duration = Duration::from_secs(30);
/// How long past its due refresh a configuration may be used while refreshing
/// keeps failing.
const BOOTSTRAP_MAX_STALE: Duration = Duration::from_secs(300);

/// The codes the platform itself may return when the SDK loads its
/// configuration.
const PLATFORM_CODES: [ErrorCode; 19] = [
    ErrorCode::MissingSignature,
    ErrorCode::MalformedSignature,
    ErrorCode::UnknownKeyId,
    ErrorCode::JwksUnavailable,
    ErrorCode::BadSignature,
    ErrorCode::BodyHashMismatch,
    ErrorCode::RouteMismatch,
    ErrorCode::ClockSkew,
    ErrorCode::ExpiredSignature,
    ErrorCode::ReplayedNonce,
    ErrorCode::BodyTooLarge,
    ErrorCode::EnvironmentMismatch,
    ErrorCode::EnvironmentUnknown,
    ErrorCode::MissingToken,
    ErrorCode::InvalidToken,
    ErrorCode::ContextUnverified,
    ErrorCode::MemberSubjectRequired,
    ErrorCode::ServiceSubjectRequired,
    ErrorCode::SurfaceNotAllowed,
];

fn platform_code(code: &str) -> Option<ErrorCode> {
    ErrorCode::parse(code).filter(|known| PLATFORM_CODES.contains(known))
}

impl<'de> Deserialize<'de> for EnvironmentKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown environment kind {value:?}")))
    }
}

/// One of the business's environments.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct Environment {
    /// The environment id; `None` for production.
    pub id: Option<String>,
    /// The environment's slug.
    pub slug: String,
    /// The environment's display name.
    pub name: String,
    /// Production or preview.
    pub kind: EnvironmentKind,
    /// The branch a preview environment follows.
    pub branch: Option<String>,
}

impl Environment {
    /// Whether this is the production environment.
    #[must_use]
    pub fn is_production(&self) -> bool {
        self.id.is_none()
    }
}

/// The one environment a [`Client`](crate::Client) serves, for
/// [`ClientBuilder::environment`](crate::ClientBuilder::environment).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvironmentSelector(Selected);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Selected {
    Production,
    Preview(String),
}

impl EnvironmentSelector {
    /// The production environment.
    #[must_use]
    pub const fn production() -> Self {
        Self(Selected::Production)
    }

    /// One preview, by its name, slug or id. It never matches
    /// production.
    ///
    /// An empty name, a name with space around it, or one that means more
    /// than one environment (`all`, `*`, `non-production`) or production
    /// makes [`ClientBuilder::build`](crate::ClientBuilder::build) fail. A
    /// name that fits several previews, one's name and another's slug, selects
    /// none of them: use the id.
    #[must_use]
    pub fn preview(name: impl Into<String>) -> Self {
        Self(Selected::Preview(name.into()))
    }

    /// Whether `environment` is the one this selector names.
    #[must_use]
    pub fn matches(&self, environment: &Environment) -> bool {
        match (&self.0, &environment.id) {
            (Selected::Production, None) => true,
            (Selected::Preview(name), Some(id)) => {
                [id, &environment.slug, &environment.name].contains(&name)
            }
            _ => false,
        }
    }

    /// Whether this selects more than one of `environments`, and so none.
    pub(crate) fn is_ambiguous(&self, environments: &[Environment]) -> bool {
        environments
            .iter()
            .filter(|environment| self.matches(environment))
            .nth(1)
            .is_some()
    }

    /// Whether both are production, or both are previews.
    pub(crate) fn matches_kind_of(&self, environment: &Environment) -> bool {
        (self.0 == Selected::Production) == environment.is_production()
    }

    /// The name the platform knows this environment by.
    pub(crate) fn name(&self) -> &str {
        match &self.0 {
            Selected::Production => EnvironmentKind::Production.as_str(),
            Selected::Preview(name) => name,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        let Selected::Preview(name) = &self.0 else {
            return Ok(());
        };
        if is_exact_name(name, &names::RESERVED_PREVIEW_NAMES) {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::InvalidConfiguration,
            format!("{name:?} does not name one preview: use its name, slug or id"),
        ))
    }
}

/// Whether a name can stand for exactly one thing: not empty, no space
/// around it, and none of the names that mean several.
pub(crate) fn is_exact_name(name: &str, reserved: &[&str]) -> bool {
    !name.is_empty()
        && name.trim() == name
        && !reserved.iter().any(|word| name.eq_ignore_ascii_case(word))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Accepts {
    pub production: bool,
    pub all_non_production: bool,
    pub non_production: Vec<String>,
}

impl<'de> Deserialize<'de> for Accepts {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum NonProduction {
            All(String),
            Ids(Vec<String>),
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire {
            #[serde(default)]
            production: bool,
            non_production: NonProduction,
        }
        let wire = Wire::deserialize(deserializer)?;
        match wire.non_production {
            NonProduction::All(all) if all == names::SCOPE_ALL => Ok(Self {
                production: wire.production,
                all_non_production: true,
                non_production: Vec::new(),
            }),
            NonProduction::All(other) => Err(serde::de::Error::custom(format!(
                "unknown nonProduction value {other:?}"
            ))),
            NonProduction::Ids(ids) => Ok(Self {
                production: wire.production,
                all_non_production: false,
                non_production: ids,
            }),
        }
    }
}

impl Accepts {
    pub(crate) fn check(&self, environment_id: Option<&str>) -> Result<(), Error> {
        let accepted = match environment_id {
            None => self.production,
            Some(id) => self.all_non_production || self.non_production.iter().any(|n| n == id),
        };
        if accepted {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::EnvironmentMismatch,
            match environment_id {
                None => "the request is for production, which this secret key does not serve",
                Some(_) => "the request is for an environment this secret key does not serve",
            },
        ))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Metering {
    pub enabled: bool,
    pub credential: String,
    pub allowed_meters: Vec<String>,
    pub per_event_max: f64,
    /// `None` when the platform did not say which routes declare post-stream
    /// billing.
    pub post_stream_route_ids: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Identified {
    id: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct EnvironmentScope {
    // Missing and `null` differ: `null` is production.
    #[serde(deserialize_with = "present")]
    id: Option<Option<String>>,
    epoch: Option<i64>,
    scope: Option<String>,
    accepts: Option<Accepts>,
}

fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

/// The routes the business declares, as one hash and the version it was
/// taken at.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Lock {
    pub surface_hash: String,
    #[serde(deserialize_with = "Option::deserialize")]
    lock_version: Option<i64>,
}

impl Lock {
    pub(crate) fn version(&self) -> i64 {
        self.lock_version.unwrap_or_default()
    }
}

/// One declared route.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Route {
    pub id: String,
    pub method: String,
    pub path: String,
    /// Declared but not yet confirmed as served.
    pub pending: bool,
}

/// Which deployment a configuration is for. The first one loaded fixes it
/// for the life of the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub business_id: String,
    pub backend_id: String,
    /// The one environment served (`Some(None)` is production), or `None`
    /// for a secret key that serves several.
    pub environment: Option<Option<String>>,
    /// The environment's version, when the platform names one.
    pub epoch: Option<i64>,
}

impl Identity {
    /// Whether a later configuration is still for this deployment.
    fn admits(&self, later: &Self) -> bool {
        self.business_id == later.business_id
            && self.backend_id == later.backend_id
            && (self.environment.is_none() || self.environment == later.environment)
            && (self.epoch.is_none() || self.epoch == later.epoch)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapWire {
    environments: Option<Vec<Environment>>,
    #[serde(default)]
    business: Identified,
    #[serde(default)]
    backend: Identified,
    #[serde(default)]
    environment: EnvironmentScope,
    #[serde(default)]
    metering: Metering,
    #[serde(default)]
    routes: Vec<Route>,
    lock: Option<Lock>,
    #[serde(default)]
    policy_version: String,
    #[serde(default)]
    refresh_after_seconds: f64,
}

/// The configuration the platform returns for one secret key.
#[derive(Debug)]
pub(crate) struct Config {
    pub environments: Vec<Environment>,
    pub identity: Identity,
    pub scope: Option<String>,
    pub accepts: Accepts,
    pub metering: Metering,
    pub routes: Vec<Route>,
    pub route_ids: HashSet<String>,
    pub lock: Lock,
    pub policy_version: String,
    refresh_after: Duration,
}

impl Config {
    /// `targeted` is whether the client asked for one backend and one
    /// environment, so the answer is for exactly those.
    fn parse(body: &[u8], targeted: bool) -> Result<Self, String> {
        let wire: BootstrapWire = serde_json::from_slice(body)
            .map_err(|error| format!("bootstrap response is not valid: {error}"))?;
        if wire.business.id.is_empty() || wire.backend.id.is_empty() {
            return Err("bootstrap response must include business.id and backend.id".into());
        }
        let lock = wire
            .lock
            .filter(|lock| {
                !lock.surface_hash.is_empty() && lock.lock_version.is_some_and(|v| v >= 0)
            })
            .ok_or("bootstrap response must include the route-surface lock")?;
        let invalid = || "bootstrap response must include valid environments".to_owned();
        let environments = wire.environments.ok_or_else(invalid)?;
        let mut seen = HashSet::new();
        for label in &environments {
            if label.id.as_deref() == Some("")
                || label.slug.is_empty()
                || label.name.is_empty()
                || (label.kind == EnvironmentKind::Production) != label.id.is_none()
                || !seen.insert(label.id.clone())
            {
                return Err(invalid());
            }
        }
        // The platform sends `accepts` with every bootstrap. Without it the
        // SDK fails closed: only a key whose scope is explicitly "all" accepts
        // every environment; any other accepts none.
        let accepts = wire.environment.accepts.unwrap_or_else(|| Accepts {
            production: wire.environment.scope.as_deref() == Some(names::SCOPE_ALL),
            all_non_production: wire.environment.scope.as_deref() == Some(names::SCOPE_ALL),
            non_production: Vec::new(),
        });
        let scope = wire.environment.scope;
        // A key can serve one environment because the client asked for it or
        // because of the key's own scope. Any other key serves several.
        let exact = targeted
            || wire.environment.epoch.is_some()
            || scope
                .as_deref()
                .is_some_and(|scope| scope.starts_with(names::SCOPE_ENVIRONMENT_PREFIX));
        let environment = if exact {
            wire.environment.id
        } else {
            (scope.as_deref() == Some(names::SCOPE_PRODUCTION)).then_some(None)
        };
        let refresh_after = Duration::try_from_secs_f64(wire.refresh_after_seconds)
            .unwrap_or(Duration::ZERO)
            .max(BOOTSTRAP_MIN_REFRESH);
        Ok(Self {
            environments,
            identity: Identity {
                business_id: wire.business.id,
                backend_id: wire.backend.id,
                environment,
                epoch: wire.environment.epoch,
            },
            scope,
            accepts,
            metering: wire.metering,
            route_ids: wire.routes.iter().map(|route| route.id.clone()).collect(),
            routes: wire.routes,
            lock,
            policy_version: wire.policy_version,
            refresh_after,
        })
    }

    pub(crate) fn environment(&self, id: Option<&str>) -> Option<&Environment> {
        self.environments
            .iter()
            .find(|label| label.id.as_deref() == id)
    }
}

/// Shares one in-progress call between concurrent callers: a caller that
/// waited for another's call takes its result instead of calling again.
struct Flight<T> {
    gate: tokio::sync::Mutex<()>,
    last: Mutex<(u64, Option<T>)>,
}

impl<T: Clone> Flight<T> {
    fn new() -> Self {
        Self {
            gate: tokio::sync::Mutex::new(()),
            last: Mutex::new((0, None)),
        }
    }

    /// How many calls have finished. A caller reads it before it decides that
    /// it needs one, so a call finishing in between is shared, not repeated.
    fn finished(&self) -> u64 {
        lock(&self.last).0
    }

    async fn run<F: std::future::Future<Output = T>>(
        &self,
        before: u64,
        call: impl FnOnce() -> F,
    ) -> T {
        let _gate = self.gate.lock().await;
        {
            let last = lock(&self.last);
            if last.0 != before {
                if let Some(result) = &last.1 {
                    return result.clone();
                }
            }
        }
        let result = call().await;
        let mut last = lock(&self.last);
        last.0 += 1;
        last.1 = Some(result.clone());
        result
    }
}

struct CachedConfig {
    config: Arc<Config>,
    fetched_at: SystemTime,
}

/// Why a load brought no configuration.
#[derive(Clone)]
enum LoadError {
    /// The platform gave no usable answer, so the cached configuration still
    /// stands.
    Failed(Error),
    /// The same, because its time ran out. A caller that joined it late may
    /// have time left.
    TimedOut(Error),
    /// The platform decided against this client. Nothing cached overrides it.
    Refused(Error),
}

type Load = Result<Arc<Config>, LoadError>;

fn unavailable(message: impl Into<String>) -> LoadError {
    LoadError::Failed(Error::new(ErrorCode::JwksUnavailable, message))
}

/// The task that loads panicked, or its runtime stopped.
fn unfinished() -> LoadError {
    unavailable("the configuration refresh did not finish")
}

pub(crate) struct ConfigCache {
    api: Api,
    secret_key: String,
    endpoint: String,
    request: Bytes,
    pub(crate) targeted: bool,
    identity: OnceLock<Identity>,
    clock: Clock,
    // Read on every request, written only by a refresh: a snapshot swap, so
    // requests on different cores never wait for each other.
    cached: ArcSwapOption<CachedConfig>,
    /// When a due refresh last failed. It only saves waiting: without it the
    /// next request would try again.
    failed_at: ArcSwapOption<SystemTime>,
    /// The platform rejected the key, or answered for another deployment,
    /// since the last load that succeeded.
    refused: AtomicBool,
    flight: Flight<Load>,
}

impl ConfigCache {
    pub(crate) fn new(
        api: Api,
        secret_key: String,
        api_url: &str,
        request: Bytes,
        targeted: bool,
        clock: Clock,
    ) -> Self {
        Self {
            api,
            secret_key,
            endpoint: format!("{api_url}{}", wire::BOOTSTRAP_PATH),
            request,
            targeted,
            identity: OnceLock::new(),
            clock,
            cached: ArcSwapOption::empty(),
            failed_at: ArcSwapOption::empty(),
            refused: AtomicBool::new(false),
            flight: Flight::new(),
        }
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.cached.load().is_some()
    }

    pub(crate) fn loaded(&self) -> Option<Arc<Config>> {
        self.cached
            .load()
            .as_ref()
            .map(|cached| Arc::clone(&cached.config))
    }

    /// The configuration to serve a request with, refreshed when it is due.
    pub(crate) async fn current(self: &Arc<Self>) -> Result<Arc<Config>, Error> {
        if let Some(config) = self.fresh() {
            return Ok(config);
        }
        let finished = self.flight.finished();
        // Another caller's load may have finished since the first look.
        if let Some(config) = self.fresh() {
            return Ok(config);
        }
        self.briefly(finished).await
    }

    /// Asks for a newer configuration on behalf of a request the cached one
    /// can serve too.
    pub(crate) async fn refresh_briefly(self: &Arc<Self>) -> Result<Arc<Config>, Error> {
        self.briefly(self.flight.finished()).await
    }

    /// Forces one load for a request the cached configuration cannot serve,
    /// shared by concurrent callers.
    pub(crate) async fn refresh(self: &Arc<Self>) -> Result<Arc<Config>, Error> {
        self.settle(self.load_fully(self.flight.finished()).await)
    }

    /// Refreshes with a short wait while the cached configuration is usable. A
    /// failure pauses further attempts.
    ///
    /// The wait is its own task, so that a caller which goes away first still
    /// starts the pause. The load itself runs on after the wait, and a late
    /// answer is used by later requests.
    async fn briefly(self: &Arc<Self>, finished: u64) -> Result<Arc<Config>, Error> {
        let Some(usable) = self.usable() else {
            return self.settle(self.load_fully(finished).await);
        };
        let paused = self
            .failed_at
            .load()
            .as_ref()
            .is_some_and(|at| age(&self.clock, **at) < BOOTSTRAP_RETRY_PAUSE);
        if paused {
            return Ok(usable);
        }
        let cache = Arc::clone(self);
        let waiting = tokio::spawn(async move {
            let loaded = tokio::time::timeout(BOOTSTRAP_REFRESH_WAIT, cache.load(finished))
                .await
                .unwrap_or_else(|_| Err(unavailable("the platform is slow to answer")));
            if matches!(loaded, Err(LoadError::Failed(_) | LoadError::TimedOut(_))) {
                cache.failed_at.store(Some(Arc::new((cache.clock)())));
            }
            loaded
        });
        self.settle(waiting.await.unwrap_or_else(|_| Err(unfinished())))
    }

    /// One load, waited for in full. A caller that joined one begun earlier
    /// spends what is left of its own time on another.
    async fn load_fully(self: &Arc<Self>, finished: u64) -> Load {
        let deadline = Instant::now() + BOOTSTRAP_DEADLINE;
        let joined = self.load(finished).await;
        if !matches!(joined, Err(LoadError::TimedOut(_))) || Instant::now() >= deadline {
            return joined;
        }
        tokio::time::timeout_at(deadline, self.load(self.flight.finished()))
            .await
            .unwrap_or(joined)
    }

    /// One load, shared by concurrent callers.
    ///
    /// It runs in its own task: a caller that goes away must not abandon a
    /// load others wait for, or callers less patient than the platform is slow
    /// would never let one finish.
    async fn load(self: &Arc<Self>, finished: u64) -> Load {
        let cache = Arc::clone(self);
        tokio::spawn(async move { cache.flight.run(finished, || cache.fetch()).await })
            .await
            .unwrap_or_else(|_| Err(unfinished()))
    }

    /// Falls back to the cached configuration after a failure, while it is
    /// still safe to serve.
    fn settle(&self, loaded: Load) -> Result<Arc<Config>, Error> {
        match loaded {
            Ok(config) => Ok(config),
            Err(LoadError::Refused(error)) => Err(error),
            Err(LoadError::Failed(error) | LoadError::TimedOut(error)) => match self.usable() {
                Some(config) => Ok(config),
                None if self.is_loaded() => Err(Error::new(
                    ErrorCode::JwksUnavailable,
                    format!(
                        "bootstrap refresh failed with stale cached authorization metadata: {}",
                        error.message()
                    ),
                )),
                None => Err(error),
            },
        }
    }

    /// The cached configuration, until a refresh is due.
    fn fresh(&self) -> Option<Arc<Config>> {
        self.within(Duration::ZERO)
    }

    /// The cached configuration, until its grace after a due refresh ends.
    fn usable(&self) -> Option<Arc<Config>> {
        self.within(BOOTSTRAP_MAX_STALE)
    }

    /// The cached configuration, until `grace` after its refresh is due. Once
    /// the platform has decided against this client there is none, and an
    /// outage does not undo that.
    fn within(&self, grace: Duration) -> Option<Arc<Config>> {
        if self.refused.load(Ordering::Acquire) {
            return None;
        }
        let cached = self.cached.load();
        let cached = cached.as_ref()?;
        (age(&self.clock, cached.fetched_at) < cached.config.refresh_after + grace)
            .then(|| Arc::clone(&cached.config))
    }

    pub(crate) fn age_seconds(&self) -> Option<u64> {
        self.cached
            .load()
            .as_ref()
            .map(|cached| age(&self.clock, cached.fetched_at).as_secs())
    }

    async fn fetch(&self) -> Load {
        let loaded = tokio::time::timeout(BOOTSTRAP_DEADLINE, self.request_config())
            .await
            .unwrap_or_else(|_| {
                Err(LoadError::TimedOut(Error::new(
                    ErrorCode::JwksUnavailable,
                    format!(
                        "bootstrap request failed: no response within {}s",
                        BOOTSTRAP_DEADLINE.as_secs()
                    ),
                )))
            });
        match &loaded {
            Ok(_) => {
                self.failed_at.store(None);
                self.refused.store(false, Ordering::Release);
            }
            Err(LoadError::Refused(_)) => self.refused.store(true, Ordering::Release),
            Err(LoadError::Failed(_) | LoadError::TimedOut(_)) => {}
        }
        loaded
    }

    async fn request_config(&self) -> Load {
        let request = Api::request(
            http::Method::POST,
            &self.endpoint,
            Some(&self.secret_key),
            Some(self.request.clone()),
        )
        .map_err(|error| unavailable(format!("bootstrap request failed: {error}")))?;
        let response = self
            .api
            .send(request)
            .await
            .map_err(|error| unavailable(format!("bootstrap request failed: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let platform = PlatformError::parse(response.body()).error;
            let message = platform.message.trim();
            let known = platform_code(&platform.code);
            let detail = match (known, platform.code.is_empty(), message.is_empty()) {
                (Some(_), _, false) | (None, true, false) => message.to_owned(),
                (Some(_), _, true) => platform.code.clone(),
                (None, false, true) => format!("request failed (platform code: {})", platform.code),
                (None, false, false) => format!("{message} (platform code: {})", platform.code),
                (None, true, true) => "no error body".to_owned(),
            };
            let code = status.as_u16();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(LoadError::Refused(Error::new(
                    ErrorCode::InvalidToken,
                    format!(
                        "{SECRET_KEY_ENV} was rejected by the platform (HTTP {code}): {detail}"
                    ),
                )));
            }
            return Err(LoadError::Failed(Error::new(
                known.unwrap_or(ErrorCode::JwksUnavailable),
                format!("bootstrap returned HTTP {code}: {detail}"),
            )));
        }
        let mut config = Config::parse(response.body(), self.targeted).map_err(unavailable)?;
        // Checked before the good configuration is replaced: a refresh may
        // add routes, and never turns this process into another deployment.
        let identity = self.identity.get_or_init(|| config.identity.clone());
        if !identity.admits(&config.identity) {
            return Err(LoadError::Refused(Error::new(
                ErrorCode::EnvironmentMismatch,
                "a configuration refresh tried to change which business, backend or environment this client serves; restart the process if that was intended",
            )));
        }
        config.identity = identity.clone();
        let config = Arc::new(config);
        self.cached.store(Some(Arc::new(CachedConfig {
            config: Arc::clone(&config),
            fetched_at: (self.clock)(),
        })));
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_call_that_finished_after_the_caller_looked_is_shared() {
        let flight = Flight::new();
        let looked = flight.finished();
        assert_eq!(flight.run(looked, || async { 1 }).await, 1);
        assert_eq!(flight.run(looked, || async { 2 }).await, 1);
        assert_eq!(flight.run(flight.finished(), || async { 3 }).await, 3);
    }
}
