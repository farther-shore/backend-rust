use std::sync::Arc;
use std::time::UNIX_EPOCH;

use crate::claims::SignedContext;
use crate::context::Verified;
use crate::error::Error;
use crate::names;
use crate::platform::{Config, Environment};
use crate::request::{Extracted, Headers};
use crate::shared::Shared;
use crate::vocabulary::{EnvironmentKind, ErrorCode};
use crate::wire;

/// One configuration refresh shared by the environment and route checks. It
/// runs only after the signature has verified, so a request that does not
/// verify can never cause it.
struct Refresh<'a> {
    shared: &'a Arc<Shared>,
    result: Option<Result<Arc<Config>, Error>>,
}

impl Refresh<'_> {
    /// Once this request has refreshed, a later gate reads that result
    /// without asking the limiter again: the fetch already happened.
    fn acquire(&self, key: &str) -> bool {
        self.result.is_some() || self.shared.limiter.try_acquire(key)
    }

    async fn get(&mut self) -> &Result<Arc<Config>, Error> {
        match &mut self.result {
            Some(result) => result,
            empty => {
                // Its own task: the refresh is shared by every request
                // waiting on it and has used a rate-limit slot, so one caller
                // going away must not abandon it.
                let shared = Arc::clone(self.shared);
                let refresh = tokio::spawn(async move { shared.config.refresh().await });
                empty.insert(refresh.await.unwrap_or_else(|_| {
                    Err(Error::new(
                        ErrorCode::JwksUnavailable,
                        "the configuration refresh did not finish",
                    ))
                }))
            }
        }
    }
}

/// Refuses a request that cannot verify, from its headers alone: no
/// signature, a required header missing, or a timestamp outside the window.
/// It runs before the body is read and before configuration is loaded, so
/// such a request costs no memory and no call to the platform.
pub(crate) fn preflight(shared: &Shared, headers: &dyn Headers) -> Result<(), Error> {
    let malformed = |message: &str| Error::new(ErrorCode::MalformedSignature, message);
    let value = |name: &str| headers.get(name).unwrap_or_default();
    if value(names::HEADER_SIGNATURE).is_empty() {
        return Err(Error::new(
            ErrorCode::MissingSignature,
            "request is missing the x-fs-signature header",
        ));
    }
    let optional = [names::HEADER_ENVIRONMENT_ID, names::HEADER_POLICY_VERSION];
    let required = [
        names::HEADER_KEY_ID,
        names::HEADER_REQUEST_ID,
        names::HEADER_TIMESTAMP,
        names::HEADER_BUSINESS_ID,
        names::HEADER_BACKEND_ID,
        names::HEADER_BODY_HASH,
    ];
    if optional.iter().any(|name| headers.get(name).is_none())
        || required.iter().any(|name| value(name).is_empty())
    {
        return Err(malformed(
            "request is missing one or more required x-fs-* headers",
        ));
    }
    let timestamp: i64 = value(names::HEADER_TIMESTAMP)
        .parse()
        .map_err(|_| malformed("x-fs-timestamp is not an integer"))?;
    let (window, skew) = shared.config.loaded().map_or(
        (wire::REPLAY_WINDOW_SECONDS, wire::CLOCK_SKEW_SECONDS),
        |config| (config.replay_window, config.clock_skew),
    );
    check_timestamp(shared, window, skew, timestamp)
}

pub(crate) async fn verify(
    shared: &Arc<Shared>,
    config: &Config,
    request: Extracted,
) -> Result<Verified, Error> {
    let malformed = |message: &str| Error::new(ErrorCode::MalformedSignature, message);

    if request.signature.is_empty() {
        return Err(Error::new(
            ErrorCode::MissingSignature,
            "request is missing the x-fs-signature header",
        ));
    }
    let (Some(environment), Some(policy_version)) = (request.environment, request.policy_version)
    else {
        return Err(malformed(
            "request is missing one or more required x-fs-* headers",
        ));
    };
    if [
        &request.kid,
        &request.request_id,
        &request.timestamp,
        &request.business_id,
        &request.backend_id,
        &request.signed_body_hash,
    ]
    .iter()
    .any(|value| value.is_empty())
    {
        return Err(malformed(
            "request is missing one or more required x-fs-* headers",
        ));
    }
    let timestamp: i64 = request
        .timestamp
        .parse()
        .map_err(|_| malformed("x-fs-timestamp is not an integer"))?;
    check_timestamp(shared, config.replay_window, config.clock_skew, timestamp)?;

    let body_hash = request.body_hash?;
    if request.signed_body_hash != body_hash {
        return Err(Error::new(
            ErrorCode::BodyHashMismatch,
            "recomputed body hash does not match the signed x-fs-body-hash",
        ));
    }
    if !config.business_id.is_empty() && request.business_id != config.business_id {
        return Err(Error::new(
            ErrorCode::RouteMismatch,
            "signed business-id does not match this backend's business",
        ));
    }

    let canonical = wire::canonical_string(&wire::SigningInput {
        method: &request.method,
        path: &request.path,
        query: &request.raw_query,
        body_hash: &body_hash,
        request_id: &request.request_id,
        timestamp,
        business_id: &request.business_id,
        backend_id: &request.backend_id,
        route_id: &request.route_id,
        policy_version: &policy_version,
        context_hash: &wire::sha256_hex(request.context.as_bytes()),
        environment_id: &environment,
    });
    let key = key_for(shared, config, &request.kid).await?;
    match wire::verify(&canonical, &request.signature, &key) {
        Err(_) => return Err(malformed("x-fs-signature could not be decoded or verified")),
        Ok(false) => {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "Ed25519 signature verification failed",
            ))
        }
        Ok(true) => {}
    }

    let environment_id = (!environment.is_empty()).then_some(environment.as_str());
    let signed = signed_context(&request.context, &request.business_id)?;
    if signed
        .as_ref()
        .is_some_and(|signed| !signed.environment_matches(environment_id))
    {
        return Err(Error::new(
            ErrorCode::EnvironmentMismatch,
            "the signed context disagrees with the signed environment header",
        ));
    }
    config.accepts.check(environment_id)?;

    let mut refresh = Refresh {
        shared,
        result: None,
    };
    check_backend(shared, config, &request.backend_id, &mut refresh).await?;
    let label = resolve_environment(config, environment_id, &mut refresh).await?;
    shared.check_serves(&label)?;
    check_route(
        shared,
        config,
        &request.route_id,
        &policy_version,
        &mut refresh,
    )
    .await?;

    consume_request_id(shared, &request.request_id).await?;
    let principal = principal_of(signed.as_ref())?;
    Ok(Verified {
        environment: label,
        request_id: request.request_id,
        business_id: request.business_id,
        backend_id: request.backend_id,
        route_id: request.route_id,
        policy_version,
        signed_at: timestamp,
        body_hash,
        principal,
        signed_context: signed,
    })
}

/// The gateway's key for `kid`. A fresh cache answers with no lock and no
/// call. Otherwise the key set is fetched as its own task: the key id is not
/// yet authenticated, so a caller that names an unknown key and hangs up must
/// not be able to cancel the fetch and so dodge the limit on how often keys
/// are fetched.
async fn key_for(
    shared: &Arc<Shared>,
    config: &Config,
    kid: &str,
) -> Result<Arc<crate::wire::Jwk>, Error> {
    if let Some(key) = shared.key_cache(config).fresh(kid) {
        return Ok(key);
    }
    let unavailable = || Error::new(ErrorCode::JwksUnavailable, "the key lookup did not finish");
    let (shared, kid) = (Arc::clone(shared), kid.to_owned());
    let lookup = tokio::spawn(async move {
        match shared.keys.get() {
            Some(cache) => cache.find(&kid).await,
            None => Err(unavailable()),
        }
    });
    lookup.await.unwrap_or_else(|_| Err(unavailable()))
}

/// The request id is consumed only once everything else has passed, so a
/// request refused earlier can be retried unchanged, and unsigned traffic
/// cannot fill the store.
async fn consume_request_id(shared: &Shared, request_id: &str) -> Result<(), Error> {
    match shared.nonces.check_and_remember(request_id).await {
        Err(error) => Err(Error::new(
            ErrorCode::ReplayedNonce,
            format!("replay store is unavailable, refusing the request rather than skipping one-time-use enforcement: {error}"),
        )),
        Ok(true) => Err(Error::new(
            ErrorCode::ReplayedNonce,
            "x-fs-request-id has already been seen (replay)",
        )),
        Ok(false) => Ok(()),
    }
}

fn principal_of(signed: Option<&SignedContext>) -> Result<Option<crate::claims::Principal>, Error> {
    signed
        .map(|signed| {
            signed.principal().ok_or_else(|| {
                Error::new(
                    ErrorCode::ContextUnverified,
                    "x-fs-context carried an invalid or incomplete consumer principal",
                )
            })
        })
        .transpose()
}

fn check_timestamp(shared: &Shared, window: i64, skew: i64, timestamp: i64) -> Result<(), Error> {
    let now = (shared.clock)()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let delta = now.abs_diff(timestamp);
    if delta <= window.unsigned_abs() {
        Ok(())
    } else if delta <= window.saturating_add(skew).unsigned_abs() {
        Err(Error::new(
            ErrorCode::ClockSkew,
            "x-fs-timestamp is outside the replay window but within clock-skew tolerance",
        ))
    } else {
        Err(Error::new(
            ErrorCode::ExpiredSignature,
            "x-fs-timestamp is outside the replay window",
        ))
    }
}

fn signed_context(header: &str, business_id: &str) -> Result<Option<SignedContext>, Error> {
    if header.is_empty() {
        return Ok(None);
    }
    let signed = SignedContext::decode(header).ok_or_else(|| {
        Error::new(
            ErrorCode::ContextUnverified,
            "x-fs-context payload could not be parsed as a cv=2 claim",
        )
    })?;
    if signed.business_id != business_id {
        return Err(Error::new(
            ErrorCode::ContextUnverified,
            "x-fs-context was minted for a different business than the signed request",
        ));
    }
    Ok(Some(signed))
}

async fn resolve_environment(
    config: &Config,
    id: Option<&str>,
    refresh: &mut Refresh<'_>,
) -> Result<Environment, Error> {
    if let Some(label) = config.environment(id) {
        return Ok(label.clone());
    }
    let key = format!(
        "environment:{}",
        id.unwrap_or(EnvironmentKind::Production.as_str())
    );
    if refresh.acquire(&key) {
        if let Ok(fresh) = refresh.get().await {
            if let Some(label) = fresh.environment(id) {
                return Ok(label.clone());
            }
        }
    }
    Err(Error::new(
        ErrorCode::EnvironmentUnknown,
        "the signed environment is unknown after bootstrap refresh",
    ))
}

/// Refuses a backend id this key does not serve. A key's backend ids can grow
/// while this process runs (a new preview deployment bound to the same
/// origin), and the gateway signs requests for the new id at once, so an
/// unknown id triggers one rate-limited refresh before the request is refused.
/// It runs only after the signature has verified.
async fn check_backend(
    shared: &Shared,
    config: &Config,
    backend_id: &str,
    refresh: &mut Refresh<'_>,
) -> Result<(), Error> {
    if config.backend_ids.is_empty() || config.backend_ids.contains(backend_id) {
        return Ok(());
    }
    if refresh.acquire(&format!("backend:{backend_id}")) {
        match refresh.get().await {
            Ok(fresh) if fresh.backend_ids.contains(backend_id) => return Ok(()),
            Ok(_) => {}
            Err(error) => shared.warn(&format!(
                "bootstrap refresh failed while resolving backend {backend_id:?}: {error}"
            )),
        }
    }
    Err(Error::new(
        ErrorCode::RouteMismatch,
        "signed backend-id is not one this deployment serves",
    ))
}

/// Refuses a route this backend does not serve. A newly released route
/// reaches the gateway before this process next refreshes its configuration,
/// so an unknown route (or a changed policy version) triggers one
/// rate-limited refresh before the request is refused.
async fn check_route(
    shared: &Shared,
    config: &Config,
    route_id: &str,
    policy_version: &str,
    refresh: &mut Refresh<'_>,
) -> Result<(), Error> {
    if route_id.is_empty() {
        return Ok(());
    }
    let mut known = config.route_ids.contains(route_id);
    let stale = !policy_version.is_empty() && policy_version != config.policy_version;
    if known && !stale {
        return Ok(());
    }
    let key = if known {
        format!("policy:{policy_version}")
    } else {
        format!("route:{route_id}")
    };
    if refresh.acquire(&key) {
        match refresh.get().await {
            Ok(fresh) => known = fresh.route_ids.contains(route_id),
            Err(error) => shared.warn(&format!(
                "route-set refresh failed while resolving route {route_id:?}: {error}"
            )),
        }
    }
    if known {
        return Ok(());
    }
    let or = |value: &str, fallback: &str| {
        if value.is_empty() {
            fallback.to_owned()
        } else {
            value.to_owned()
        }
    };
    let age = shared
        .config
        .age_seconds()
        .map_or("<unknown>".to_owned(), |seconds| format!("{seconds}s"));
    shared.warn(&format!(
        "signed route-id {route_id:?} is not served by this backend (signed policyVersion={}, cached policyVersion={}, bootstrap age={age})",
        or(policy_version, "<none>"),
        or(&config.policy_version, "<unknown>"),
    ));
    Err(Error::new(
        ErrorCode::RouteUnknown,
        format!("signed route-id {route_id:?} is not served by this backend"),
    )
    .detail(wire::ROUTE_ID_KEY, route_id))
}
