//! What the SDK loads from the Farther Shore API: its configuration and the
//! gateway's public keys. Request verification makes no network call once
//! these are cached.

use std::collections::{HashMap, HashSet};

use arc_swap::ArcSwapOption;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use serde::Deserialize;

use http::StatusCode;

use crate::error::Error;
use crate::http_client::{age, Api, Clock, PlatformError};
use crate::names;
use crate::vocabulary::{EnvironmentKind, ErrorCode, SECRET_KEY_ENV};
use crate::wire::lock;
use crate::wire::{self, Jwk};

const BOOTSTRAP_DEADLINE: Duration = Duration::from_secs(10);
const BOOTSTRAP_MIN_REFRESH: Duration = Duration::from_secs(30);
const BOOTSTRAP_MAX_STALE: Duration = Duration::from_secs(300);

const JWKS_DEADLINE: Duration = Duration::from_secs(5);
const JWKS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const JWKS_HARD_STALE: Duration = Duration::from_secs(15 * 60);
const JWKS_MIN_FETCH_INTERVAL: Duration = Duration::from_secs(10);
const JWKS_COLD_RETRY_INTERVAL: Duration = Duration::from_secs(1);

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

/// One kind of environment a [`Client`](crate::Client) can be limited to,
/// with [`ClientBuilder::environments`](crate::ClientBuilder::environments).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnvironmentSelector {
    /// The production environment.
    Production,
    /// One preview, named by its slug or its id. It never matches
    /// production, whatever the name.
    Preview(String),
    /// Every preview, and not production.
    AllPreviews,
}

impl EnvironmentSelector {
    /// Whether `environment` is one this selector names.
    #[must_use]
    pub fn matches(&self, environment: &Environment) -> bool {
        match (self, &environment.id) {
            (Self::Production, None) => true,
            (Self::AllPreviews, Some(_)) => true,
            (Self::Preview(name), Some(id)) => name == id || *name == environment.slug,
            _ => false,
        }
    }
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
    pub endpoint: String,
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
    scope: Option<String>,
    accepts: Option<Accepts>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Verification {
    jwks_url: String,
    clock_skew_seconds: i64,
    replay_window_seconds: i64,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Lock {
    surface_hash: String,
    lock_version: Option<i64>,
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
    backend_ids: Vec<String>,
    #[serde(default)]
    environment: EnvironmentScope,
    #[serde(default)]
    verification: Verification,
    #[serde(default)]
    metering: Metering,
    #[serde(default)]
    routes: Vec<Identified>,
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
    pub business_id: String,
    pub backend_ids: HashSet<String>,
    pub scope: Option<String>,
    pub accepts: Accepts,
    pub jwks_url: String,
    pub clock_skew: i64,
    pub replay_window: i64,
    pub metering: Metering,
    pub route_ids: HashSet<String>,
    pub policy_version: String,
    refresh_after: Duration,
}

impl Config {
    fn parse(body: &[u8]) -> Result<Self, String> {
        let wire: BootstrapWire = serde_json::from_slice(body)
            .map_err(|error| format!("bootstrap response is not valid: {error}"))?;
        if wire.backend_ids.is_empty()
            || wire.backend_ids.iter().any(String::is_empty)
            || !wire.backend_ids.contains(&wire.backend.id)
        {
            return Err("bootstrap response must include backendIds containing backend.id".into());
        }
        if !wire.lock.is_some_and(|lock| {
            !lock.surface_hash.is_empty() && lock.lock_version.is_some_and(|v| v >= 0)
        }) {
            return Err("bootstrap response must include the route-surface lock".into());
        }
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
        let positive_or = |value: i64, fallback: i64| if value > 0 { value } else { fallback };
        let refresh_after = Duration::try_from_secs_f64(wire.refresh_after_seconds)
            .unwrap_or(Duration::ZERO)
            .max(BOOTSTRAP_MIN_REFRESH);
        Ok(Self {
            environments,
            business_id: wire.business.id,
            backend_ids: wire.backend_ids.into_iter().collect(),
            scope: wire.environment.scope,
            accepts,
            jwks_url: wire.verification.jwks_url,
            // The platform may shorten these, never lengthen them: replay
            // stores remember ids for a time derived from the defaults.
            clock_skew: positive_or(
                wire.verification.clock_skew_seconds,
                wire::CLOCK_SKEW_SECONDS,
            )
            .min(wire::CLOCK_SKEW_SECONDS),
            replay_window: positive_or(
                wire.verification.replay_window_seconds,
                wire::REPLAY_WINDOW_SECONDS,
            )
            .min(wire::REPLAY_WINDOW_SECONDS),
            metering: wire.metering,
            route_ids: wire.routes.into_iter().map(|route| route.id).collect(),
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

    async fn run<F: std::future::Future<Output = T>>(&self, call: impl FnOnce() -> F) -> T {
        let before = lock(&self.last).0;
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

pub(crate) struct ConfigCache {
    api: Api,
    secret_key: String,
    endpoint: String,
    request: Bytes,
    clock: Clock,
    // Read on every request, written only by a refresh: a snapshot swap, so
    // requests on different cores never wait for each other.
    cached: ArcSwapOption<CachedConfig>,
    flight: Flight<Result<Arc<Config>, Error>>,
}

impl ConfigCache {
    pub(crate) fn new(
        api: Api,
        secret_key: String,
        api_url: &str,
        request: Bytes,
        clock: Clock,
    ) -> Self {
        Self {
            api,
            secret_key,
            endpoint: format!("{api_url}{}", wire::BOOTSTRAP_PATH),
            request,
            clock,
            cached: ArcSwapOption::empty(),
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

    pub(crate) async fn current(&self) -> Result<Arc<Config>, Error> {
        if let Some(cached) = &*self.cached.load() {
            if age(&self.clock, cached.fetched_at) < cached.config.refresh_after {
                return Ok(Arc::clone(&cached.config));
            }
        }
        self.refresh().await
    }

    /// Forces one fetch, shared by concurrent callers.
    pub(crate) async fn refresh(&self) -> Result<Arc<Config>, Error> {
        self.flight.run(|| self.fetch()).await
    }

    pub(crate) fn age_seconds(&self) -> Option<u64> {
        self.cached
            .load()
            .as_ref()
            .map(|cached| age(&self.clock, cached.fetched_at).as_secs())
    }

    /// The cached configuration while it is still safe to serve after a
    /// failed refresh. `None` on a cold cache.
    fn stale(&self, reason: &str) -> Option<Result<Arc<Config>, Error>> {
        let cached = self.cached.load();
        let cached = cached.as_ref()?;
        Some(
            if age(&self.clock, cached.fetched_at) < BOOTSTRAP_MAX_STALE {
                Ok(Arc::clone(&cached.config))
            } else {
                Err(Error::new(
                ErrorCode::JwksUnavailable,
                format!("bootstrap refresh failed with stale cached authorization metadata: {reason}"),
            ))
            },
        )
    }

    async fn fetch(&self) -> Result<Arc<Config>, Error> {
        let unavailable = |message: String| Error::new(ErrorCode::JwksUnavailable, message);
        let request = Api::request(
            http::Method::POST,
            &self.endpoint,
            Some(&self.secret_key),
            Some(self.request.clone()),
        )
        .map_err(|error| unavailable(format!("bootstrap request failed: {error}")))?;
        let response = match self.api.exchange(request, BOOTSTRAP_DEADLINE).await {
            Ok(response) => response,
            Err(error) => {
                return self.stale(&error).unwrap_or_else(|| {
                    Err(unavailable(format!("bootstrap request failed: {error}")))
                });
            }
        };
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
                return Err(Error::new(
                    ErrorCode::InvalidToken,
                    format!(
                        "{SECRET_KEY_ENV} was rejected by the platform (HTTP {code}): {detail}"
                    ),
                ));
            }
            return self
                .stale(&format!("HTTP {code}: {detail}"))
                .unwrap_or_else(|| {
                    Err(Error::new(
                        known.unwrap_or(ErrorCode::JwksUnavailable),
                        format!("bootstrap returned HTTP {code}: {detail}"),
                    ))
                });
        }
        let config = Arc::new(Config::parse(response.body()).map_err(unavailable)?);
        self.cached.store(Some(Arc::new(CachedConfig {
            config: Arc::clone(&config),
            fetched_at: (self.clock)(),
        })));
        Ok(config)
    }
}

struct KeySet {
    keys: HashMap<String, Arc<Jwk>>,
    fetched_at: SystemTime,
}

/// The gateway's public keys. A warm cache is used for five minutes. After
/// that it is refreshed; if the refresh fails, the cached keys keep working
/// until they are fifteen minutes old, and then every request is refused
/// rather than trusting keys that may have been revoked.
///
/// A key id is looked up before its signature can be checked, so traffic
/// that names unknown key ids must not be able to make the SDK call the
/// platform at will: fetches are at least ten seconds apart.
pub(crate) struct KeyCache {
    api: Api,
    url: String,
    clock: Clock,
    // The warm path reads this snapshot and takes no lock.
    keys: ArcSwapOption<KeySet>,
    last_fetch: Mutex<Option<SystemTime>>,
    flight: Flight<Result<(), Error>>,
}

impl KeyCache {
    pub(crate) fn new(api: Api, url: String, clock: Clock) -> Self {
        Self {
            api,
            url,
            clock,
            keys: ArcSwapOption::empty(),
            last_fetch: Mutex::new(None),
            flight: Flight::new(),
        }
    }

    fn unknown(kid: &str) -> Error {
        Error::new(
            ErrorCode::UnknownKeyId,
            format!("signing key '{kid}' is not present in the JWKS"),
        )
    }

    fn hard_stale(&self, fetched_at: SystemTime, reason: &str) -> Error {
        Error::new(
            ErrorCode::JwksUnavailable,
            format!(
                "the gateway's key set is {}s old, past the {}s limit, and {reason}",
                age(&self.clock, fetched_at).as_secs(),
                JWKS_HARD_STALE.as_secs()
            ),
        )
    }

    /// The cached key for `kid`, unless the whole set is too old to trust.
    fn cached(&self, kid: &str) -> Result<Option<Arc<Jwk>>, Error> {
        let set = self.keys.load();
        let Some(set) = set.as_ref() else {
            return Err(Error::new(
                ErrorCode::JwksUnavailable,
                "the gateway's keys have not been loaded yet",
            ));
        };
        if age(&self.clock, set.fetched_at) >= JWKS_HARD_STALE {
            return Err(self.hard_stale(set.fetched_at, "cannot be refreshed yet"));
        }
        Ok(set.keys.get(kid).cloned())
    }

    /// The key for `kid` from a cache that is still fresh, with no lock and
    /// no call to the platform.
    pub(crate) fn fresh(&self, kid: &str) -> Option<Arc<Jwk>> {
        let set = self.keys.load();
        let set = set.as_ref()?;
        (age(&self.clock, set.fetched_at) < JWKS_CACHE_TTL)
            .then(|| set.keys.get(kid).cloned())
            .flatten()
    }

    /// The key for `kid`, fetching the key set when it is due.
    pub(crate) async fn find(&self, kid: &str) -> Result<Arc<Jwk>, Error> {
        if let Some(key) = self.fresh(kid) {
            return Ok(key);
        }
        // With no keys at all nothing can be verified, so a failed first
        // fetch is retried sooner.
        let interval = match self.keys.load().is_some() {
            true => JWKS_MIN_FETCH_INTERVAL,
            false => JWKS_COLD_RETRY_INTERVAL,
        };
        let fetched_recently =
            lock(&self.last_fetch).is_some_and(|at| age(&self.clock, at) < interval);
        if !fetched_recently {
            self.flight.run(|| self.fetch()).await?;
        }
        self.cached(kid)?.ok_or_else(|| Self::unknown(kid))
    }

    async fn fetch(&self) -> Result<(), Error> {
        let downloaded = self.download().await;
        let downloaded = downloaded.map(|keys| {
            self.keys.store(Some(Arc::new(KeySet {
                keys,
                fetched_at: (self.clock)(),
            })));
        });
        // Recorded when the attempt ends, so a caller that goes away
        // mid-fetch does not use up the interval, and after the keys are
        // stored, so a caller that sees a recent fetch also sees its keys.
        *lock(&self.last_fetch) = Some((self.clock)());
        match downloaded {
            Ok(()) => Ok(()),
            Err(error) => match self.keys.load().as_ref().map(|set| set.fetched_at) {
                None => Err(Error::new(
                    ErrorCode::JwksUnavailable,
                    format!("the gateway's keys are unavailable on a cold cache: {error}"),
                )),
                Some(at) if age(&self.clock, at) >= JWKS_HARD_STALE => {
                    Err(self.hard_stale(at, &format!("the refresh failed: {error}")))
                }
                Some(_) => Ok(()),
            },
        }
    }

    async fn download(&self) -> Result<HashMap<String, Arc<Jwk>>, String> {
        #[derive(Deserialize)]
        struct Document {
            #[serde(default)]
            keys: Vec<Jwk>,
        }
        let request = Api::request(http::Method::GET, &self.url, None, None)?;
        let response = self.api.exchange(request, JWKS_DEADLINE).await?;
        if !response.status().is_success() {
            return Err(format!(
                "key endpoint returned HTTP {}",
                response.status().as_u16()
            ));
        }
        let document: Document =
            serde_json::from_slice(response.body()).map_err(|error| error.to_string())?;
        Ok(document
            .keys
            .into_iter()
            .filter(|key| !key.kid.is_empty())
            .map(|key| (key.kid.clone(), Arc::new(key)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Weak;

    use super::*;
    use crate::testing::Platform;

    /// A request that sees a recent fetch makes no call of its own, so it must
    /// find the keys that fetch brought back. The clock is read between the
    /// two writes, which makes it the place to look.
    #[tokio::test]
    async fn a_first_fetch_is_recent_only_once_its_keys_are_stored() {
        let gap = Arc::new(AtomicBool::new(false));
        let cache = Arc::new_cyclic(|cache: &Weak<KeyCache>| {
            let (cache, gap) = (cache.clone(), Arc::clone(&gap));
            KeyCache::new(
                Api {
                    http: Arc::new(Platform::new()),
                },
                "https://platform.test/.well-known/jwks.json".to_owned(),
                Arc::new(move || {
                    if let Some(cache) = cache.upgrade() {
                        if lock(&cache.last_fetch).is_some() && cache.keys.load().is_none() {
                            gap.store(true, Ordering::SeqCst);
                        }
                    }
                    SystemTime::now()
                }),
            )
        });
        assert!(cache.fetch().await.is_ok());
        assert!(cache.keys.load().is_some());
        assert!(!gap.load(Ordering::SeqCst));
    }
}
