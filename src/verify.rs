use std::sync::Arc;

use crate::claims::SignedContext;
use crate::context::Verified;
use crate::error::Error;
use crate::names;
use crate::platform::{Config, Environment, Identity};
use crate::request::{Extracted, Headers};
use crate::shared::Shared;
use crate::signing::{self, Refusal, SignedRequest};
use crate::vocabulary::{EnvironmentKind, ErrorCode, SignatureRefusalReason};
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
            empty => empty.insert(self.shared.config.refresh().await),
        }
    }

    /// The same for a request the cached configuration can serve too.
    async fn get_briefly(&mut self) -> &Result<Arc<Config>, Error> {
        match &mut self.result {
            Some(result) => result,
            empty => empty.insert(self.shared.config.refresh_briefly().await),
        }
    }

    /// The configuration this request refreshed to, or the one it began with.
    fn latest<'c>(&'c self, config: &'c Config) -> &'c Config {
        match &self.result {
            Some(Ok(fresh)) => fresh,
            _ => config,
        }
    }
}

/// The numbers and lists a request's headers carry, read strictly.
struct Parsed {
    timestamp: i64,
    environment_epoch: i64,
    key_ids: Vec<String>,
}

/// Refuses a request that cannot verify, from its headers alone: no
/// signature, or a required header missing or malformed. It runs before the
/// body is read and before configuration is loaded, so such a request costs
/// no memory and no call to the platform.
pub(crate) fn preflight(headers: &dyn Headers) -> Result<(), Error> {
    let value = |name: &str| headers.get(name).unwrap_or_default();
    if value(names::HEADER_SIGNATURE).is_empty() {
        return Err(Error::new(
            ErrorCode::MissingSignature,
            format!("request is missing the {} header", names::HEADER_SIGNATURE),
        ));
    }
    // Sent on every request, and empty when there is nothing to say.
    let optional = [names::HEADER_ENVIRONMENT_ID, names::HEADER_POLICY_VERSION];
    let required = [
        names::HEADER_CERTIFICATE,
        names::HEADER_KEY_IDS,
        names::HEADER_ENVIRONMENT_EPOCH,
        names::HEADER_REPORT_URL,
        names::HEADER_REQUEST_ID,
        names::HEADER_TIMESTAMP,
        names::HEADER_BUSINESS_ID,
        names::HEADER_BACKEND_ID,
        names::HEADER_BODY_HASH,
    ];
    if optional.iter().any(|name| headers.get(name).is_none())
        || required.iter().any(|name| value(name).is_empty())
    {
        return Err(Error::new(
            ErrorCode::MalformedSignature,
            "request is missing one or more required x-fs-* headers",
        ));
    }
    parse(
        value(names::HEADER_TIMESTAMP),
        value(names::HEADER_ENVIRONMENT_EPOCH),
        value(names::HEADER_KEY_IDS),
    )
    .map(|_| ())
}

fn parse(timestamp: &str, environment_epoch: &str, key_ids: &str) -> Result<Parsed, Error> {
    let malformed = |name: &str| {
        Error::new(
            ErrorCode::MalformedSignature,
            format!("the {name} header is malformed"),
        )
    };
    Ok(Parsed {
        timestamp: signing::parse_integer(timestamp)
            .ok_or_else(|| malformed(names::HEADER_TIMESTAMP))?,
        environment_epoch: signing::parse_integer(environment_epoch)
            .filter(|epoch| *epoch > 0)
            .ok_or_else(|| malformed(names::HEADER_ENVIRONMENT_EPOCH))?,
        key_ids: signing::parse_key_ids(key_ids).ok_or_else(|| malformed(names::HEADER_KEY_IDS))?,
    })
}

/// Verifies a request that passed [`preflight`]. Nothing here calls the
/// platform until the signature has verified.
pub(crate) async fn verify(
    shared: &Arc<Shared>,
    config: &Config,
    request: Extracted,
) -> Result<Verified, Error> {
    let parsed = parse(
        &request.timestamp,
        &request.environment_epoch,
        &request.key_ids,
    )?;
    check_business(&config.identity, &request.business_id)?;
    if !request.proven && request.body_hash.is_err() {
        // What a body is refused for (read too early, too large) is told
        // only to a sender whose signature holds.
        check_signature(shared, &request, &parsed, &request.signed_body_hash)?;
    }
    let body_hash = request.body_hash.clone()?;
    if request.proven {
        // The signature covers the signed body hash, so what is left is that
        // the body matches it, and that the request did not go stale while
        // its body arrived.
        shared
            .signatures
            .check_still_current(&request.certificate, parsed.timestamp, (shared.clock)())
            .map_err(refused)?;
        if request.signed_body_hash != body_hash {
            return Err(refused(Refusal::BodyHashMismatch));
        }
    } else {
        check_signature(shared, &request, &parsed, &body_hash)?;
    }

    let environment = request.environment.unwrap_or_default();
    let policy_version = request.policy_version.unwrap_or_default();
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
    check_deployment(
        &config.identity,
        &request.backend_id,
        environment_id,
        parsed.environment_epoch,
    )?;
    config.accepts.check(environment_id)?;

    let mut refresh = Refresh {
        shared,
        result: None,
    };
    let label = resolve_environment(config, environment_id, &mut refresh).await?;
    shared.check_serves(&label, &refresh.latest(config).environments)?;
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
        environment_epoch: parsed.environment_epoch,
        report_url: request.report_url,
        request_id: request.request_id,
        business_id: request.business_id,
        backend_id: request.backend_id,
        route_id: request.route_id,
        policy_version,
        signed_at: parsed.timestamp,
        body_hash,
        principal,
        signed_context: signed,
    })
}

/// Proves the signature from the headers alone, before any body is read. It
/// runs the checks [`verify`] starts with, in the same order, so a request
/// is refused with the same code either way.
pub(crate) fn prove(shared: &Shared, config: &Config, request: &Extracted) -> Result<(), Error> {
    let parsed = parse(
        &request.timestamp,
        &request.environment_epoch,
        &request.key_ids,
    )?;
    check_business(&config.identity, &request.business_id)?;
    check_signature(shared, request, &parsed, &request.signed_body_hash)
}

fn check_signature(
    shared: &Shared,
    request: &Extracted,
    parsed: &Parsed,
    body_hash: &str,
) -> Result<(), Error> {
    let signed = SignedRequest {
        method: &request.method,
        path: &request.path,
        query: &request.raw_query,
        body_hash: &request.signed_body_hash,
        request_id: &request.request_id,
        timestamp: parsed.timestamp,
        business_id: &request.business_id,
        backend_id: &request.backend_id,
        environment_id: request.environment.as_deref().unwrap_or_default(),
        environment_epoch: parsed.environment_epoch,
        route_id: &request.route_id,
        policy_version: request.policy_version.as_deref().unwrap_or_default(),
        context_hash: &wire::sha256_hex(request.context.as_bytes()),
        key_ids: &parsed.key_ids,
        report_url: &request.report_url,
    };
    shared
        .signatures
        .check_request(
            &request.certificate,
            &request.signature,
            &signed,
            body_hash,
            (shared.clock)(),
        )
        .map_err(refused)
}

/// The error a refused signature is answered with. The code is the shared
/// one; the reason is added only where it says more.
fn refused(refusal: Refusal) -> Error {
    let because = |code, reason: SignatureRefusalReason, message: &str| {
        Error::new(code, message).detail(wire::REASON_KEY, reason.as_str())
    };
    match refusal {
        Refusal::CertificateInvalid => because(
            ErrorCode::BadSignature,
            SignatureRefusalReason::CertificateInvalid,
            "x-fs-certificate is malformed or not signed by a trusted platform root",
        ),
        Refusal::UnknownPlatformRoot => because(
            ErrorCode::BadSignature,
            SignatureRefusalReason::UnknownPlatformRoot,
            "x-fs-certificate names a platform root this SDK release does not know; update the SDK",
        ),
        Refusal::CertificateExpired => because(
            ErrorCode::ExpiredSignature,
            SignatureRefusalReason::CertificateExpired,
            "x-fs-certificate is outside its validity; check this server's clock",
        ),
        Refusal::KeyNotAuthorized => because(
            ErrorCode::UnknownKeyId,
            SignatureRefusalReason::KeyNotAuthorized,
            "the request was signed for another secret key; check that this backend's secret key is current",
        ),
        Refusal::BadSignature => Error::new(
            ErrorCode::BadSignature,
            "Ed25519 signature verification failed",
        ),
        Refusal::ExpiredSignature => Error::new(
            ErrorCode::ExpiredSignature,
            "x-fs-timestamp is outside the 60-second signature window",
        ),
        Refusal::BodyHashMismatch => Error::new(
            ErrorCode::BodyHashMismatch,
            "recomputed body hash does not match the signed x-fs-body-hash",
        ),
    }
}

fn check_business(identity: &Identity, business_id: &str) -> Result<(), Error> {
    if business_id == identity.business_id {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::RouteMismatch,
        "signed business-id does not match this backend's business",
    ))
}

/// Refuses a request signed for another deployment than this one. The
/// configuration fixed which one this is, so no refresh could change the
/// answer.
fn check_deployment(
    identity: &Identity,
    backend_id: &str,
    environment_id: Option<&str>,
    epoch: i64,
) -> Result<(), Error> {
    if backend_id != identity.backend_id {
        return Err(Error::new(
            ErrorCode::RouteMismatch,
            "signed backend-id is not the one this deployment serves",
        ));
    }
    let same_environment = identity
        .environment
        .as_ref()
        .is_none_or(|expected| expected.as_deref() == environment_id);
    if !same_environment {
        return Err(Error::new(
            ErrorCode::EnvironmentMismatch,
            "the request is for another environment than the one this deployment serves",
        ));
    }
    if identity.epoch.is_some_and(|expected| expected != epoch) {
        return Err(Error::new(
            ErrorCode::EnvironmentMismatch,
            "the request is for another version of this environment, which was deleted and created again",
        ));
    }
    Ok(())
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
    // A deployment fixed to one environment never learns of another.
    if config.identity.environment.is_none() && refresh.acquire(&key) {
        // An error means that nothing may be served any more, and says why.
        let fresh = refresh.get().await.as_ref().map_err(Error::clone)?;
        if let Some(label) = fresh.environment(id) {
            return Ok(label.clone());
        }
    }
    Err(Error::new(
        ErrorCode::EnvironmentUnknown,
        "the signed environment is unknown after bootstrap refresh",
    ))
}

/// Refuses a route this backend does not serve. A newly released route
/// reaches the gateway before this process next refreshes its configuration,
/// so an unknown route triggers one rate-limited refresh before the request is
/// refused. So does a changed policy version on a known route, but that request
/// can be served either way, so it waits only briefly.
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
        let refreshed = if known {
            refresh.get_briefly().await
        } else {
            refresh.get().await
        };
        // An error means that nothing may be served any more, and says why.
        let fresh = refreshed.as_ref().map_err(Error::clone)?;
        known = fresh.route_ids.contains(route_id);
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
