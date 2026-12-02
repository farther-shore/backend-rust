//! Receives platform webhooks for a client: loads the endpoint's signing
//! secrets with the secret key and checks each verified delivery against the
//! environments and business the key serves.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::http_client::Api;
use crate::names;
use crate::platform::{Config, Environment};
use crate::shared::Shared;
use crate::usage::lock;
use crate::vocabulary::{EnvironmentKind, ErrorCode};
use crate::webhook_envelope::{environment_label, parse_rfc3339, text};
use crate::webhooks::{
    secret_missing, secrets_unavailable, verify_delivery, DeliveryHeaders, WebhookResponse,
    WebhookVerifyError,
};
use crate::wire;

const SECRETS_DEADLINE: Duration = Duration::from_secs(10);
const SECRETS_MAX_CACHE: Duration = Duration::from_secs(300);
const SECRETS_FORCED_REFRESH: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretEntry {
    secret: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    environment_ids: Option<Vec<Value>>,
    #[serde(default)]
    previous_secret: Option<String>,
    #[serde(default)]
    previous_secret_expires_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretsBody {
    secrets: Vec<SecretEntry>,
    #[serde(default)]
    refresh_after_seconds: Option<f64>,
}

#[derive(Clone)]
struct ScopedSecret {
    secret: String,
    scope: String,
    environment_ids: Vec<Option<String>>,
}

/// Signing secrets loaded with the secret key, reused for at most five
/// minutes. This is only a performance cache: a cold process fetches, and a
/// signature miss refreshes once (at most once per ten seconds) so a rotated
/// secret is picked up.
#[derive(Default)]
pub(crate) struct SecretCache {
    state: Mutex<SecretState>,
    gate: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct SecretState {
    cached: Option<(Arc<SecretsBody>, SystemTime)>,
    last_forced: Option<SystemTime>,
    generation: u64,
    last_fetch_failed: bool,
}

enum SecretsError {
    Unavailable,
    Missing,
}

impl SecretsError {
    fn response(&self) -> WebhookResponse {
        match self {
            Self::Unavailable => secrets_unavailable(),
            Self::Missing => secret_missing(),
        }
    }
}

fn scope_is_valid(scope: &str) -> bool {
    [
        names::SCOPE_ALL,
        names::SCOPE_PRODUCTION,
        names::SCOPE_NON_PRODUCTION,
    ]
    .contains(&scope)
        || scope
            .strip_prefix(names::SCOPE_KIND_PREFIX)
            .is_some_and(|kind| !kind.is_empty() && !kind.contains(':'))
        || scope
            .strip_prefix(names::SCOPE_ENVIRONMENT_PREFIX)
            .is_some_and(|id| !id.is_empty())
}

fn flatten(body: &SecretsBody, now: SystemTime) -> Result<Vec<ScopedSecret>, SecretsError> {
    let now_millis = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64);
    let mut secrets = Vec::new();
    for entry in &body.secrets {
        // An unknown or missing scope, or unresolved ids, cannot authorize
        // any event.
        let scope = entry.scope.as_deref().filter(|scope| scope_is_valid(scope));
        let ids = entry.environment_ids.as_ref().and_then(|ids| {
            ids.iter()
                .map(|id| match id {
                    Value::Null => Some(None),
                    Value::String(id) if !id.is_empty() => Some(Some(id.clone())),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
        });
        let (Some(scope), Some(environment_ids)) = (scope, ids) else {
            return Err(SecretsError::Unavailable);
        };
        let scoped = |secret: &str| ScopedSecret {
            secret: secret.to_owned(),
            scope: scope.to_owned(),
            environment_ids: environment_ids.clone(),
        };
        secrets.push(scoped(&entry.secret));
        if let (Some(previous), Some(expires)) =
            (&entry.previous_secret, &entry.previous_secret_expires_at)
        {
            if !previous.is_empty() && parse_rfc3339(expires).is_some_and(|at| at > now_millis) {
                secrets.push(scoped(previous));
            }
        }
    }
    if secrets.is_empty() {
        return Err(SecretsError::Missing);
    }
    Ok(secrets)
}

async fn secrets_for(
    shared: &Shared,
    cache: &SecretCache,
    force: bool,
) -> Result<Vec<ScopedSecret>, SecretsError> {
    let clock = &shared.webhooks.clock;
    let generation = {
        let mut state = lock(&cache.state);
        let now = clock();
        if let Some((body, expires_at)) = &state.cached {
            let forced_recently = state.last_forced.is_some_and(|at| {
                now.duration_since(at).unwrap_or(Duration::ZERO) < SECRETS_FORCED_REFRESH
            });
            let reusable = if force {
                forced_recently
            } else {
                now < *expires_at
            };
            if reusable {
                return flatten(body, now);
            }
        }
        if force {
            state.last_forced = Some(now);
        }
        state.generation
    };

    let _gate = cache.gate.lock().await;
    {
        // A caller that waited behind another's fetch shares its outcome,
        // failure included, so a burst of deliveries costs one call.
        let state = lock(&cache.state);
        if state.generation != generation {
            return match &state.cached {
                Some((body, _)) if !state.last_fetch_failed => flatten(body, clock()),
                _ => Err(SecretsError::Unavailable),
            };
        }
    }
    let fetched = fetch_secrets(shared).await;
    let fetched_at = clock();
    let mut state = lock(&cache.state);
    state.generation += 1;
    state.last_fetch_failed = fetched.is_none();
    let body = fetched.ok_or(SecretsError::Unavailable)?;
    let reuse = Duration::try_from_secs_f64(body.refresh_after_seconds.unwrap_or(0.0))
        .unwrap_or(Duration::ZERO)
        .min(SECRETS_MAX_CACHE);
    state.cached = Some((Arc::clone(&body), fetched_at + reuse));
    flatten(&body, fetched_at)
}

async fn fetch_secrets(shared: &Shared) -> Option<Arc<SecretsBody>> {
    let request = Api::request(
        http::Method::GET,
        &format!("{}{}", shared.api_url, wire::WEBHOOK_SECRETS_PATH),
        Some(&shared.secret_key),
        None,
    )
    .ok()?;
    let response = shared.api.exchange(request, SECRETS_DEADLINE).await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    serde_json::from_slice(response.body()).map(Arc::new).ok()
}

async fn authorization(
    shared: &Shared,
    environment_id: Option<&str>,
) -> Result<Arc<Config>, Error> {
    let config = shared.config.current().await?;
    if config.environment(environment_id).is_none()
        && shared.limiter.try_acquire(&format!(
            "webhook-environment:{}",
            environment_id.unwrap_or("null")
        ))
    {
        return shared.config.refresh().await;
    }
    Ok(config)
}

/// Checks a verified delivery's environment and business against what this
/// secret key serves. Only a verified body can supply either.
async fn validate_envelope(
    shared: &Shared,
    body: &[u8],
    matching: Option<&[ScopedSecret]>,
) -> Result<Option<WebhookResponse>, Error> {
    // The dispatcher reports a body that is not a JSON object.
    let Ok(Value::Object(envelope)) = serde_json::from_slice::<Value>(body) else {
        return Ok(None);
    };
    let invalid = || {
        Ok(Some(WebhookResponse::rejected(
            ErrorCode::InvalidEnvelope.into(),
        )))
    };
    let mismatch = || {
        Ok(Some(WebhookResponse::rejected(
            ErrorCode::EnvironmentMismatch.into(),
        )))
    };
    let environment_id = match envelope.get("environmentId") {
        Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.as_str()),
        _ => return invalid(),
    };
    let Some(label) = envelope.get("environment").and_then(environment_label) else {
        return invalid();
    };
    if label.id.as_deref() != environment_id {
        return invalid();
    }

    let config = authorization(shared, environment_id).await?;
    let listed = config.environment(label.id.as_deref());
    // A live id is the environment's identity; its slug, name and branch may
    // have been renamed since the event was signed. Refuse only a label that
    // changes kind or claims another live environment's slug, name or branch.
    let conflicts = match listed {
        Some(listed) => {
            let claims_another = |field: fn(&Environment) -> Option<&str>| {
                field(listed) != field(&label)
                    && config
                        .environments
                        .iter()
                        .any(|entry| !std::ptr::eq(entry, listed) && field(entry) == field(&label))
            };
            listed.kind != label.kind
                || claims_another(|entry| Some(&entry.slug))
                || claims_another(|entry| Some(&entry.name))
                || claims_another(|entry| entry.branch.as_deref())
        }
        None => {
            label.kind == EnvironmentKind::Production
                || config
                    .environments
                    .iter()
                    .any(|entry| entry.slug == label.slug || entry.branch == label.branch)
        }
    };
    if conflicts {
        return mismatch();
    }

    let historical = environment_id.is_some() && listed.is_none();
    let kind = label.kind.as_str();
    let covers_kind = |scope: Option<&str>| {
        scope == Some(names::SCOPE_ALL)
            || scope.and_then(|scope| scope.strip_prefix(names::SCOPE_KIND_PREFIX)) == Some(kind)
            || (scope == Some(names::SCOPE_NON_PRODUCTION)
                && label.kind != EnvironmentKind::Production)
    };
    // Only broad scopes may authorize an environment that no longer exists;
    // environment scopes keep exact-id custody.
    // Secrets set in code carry no scope: only loaded ones are checked here.
    let authorized = matching.is_none_or(|matching| {
        matching.iter().any(|entry| {
            entry
                .environment_ids
                .iter()
                .any(|id| id.as_deref() == environment_id)
                || (historical && covers_kind(Some(&entry.scope)))
        })
    });
    if !authorized {
        return mismatch();
    }
    if !(historical && covers_kind(config.scope.as_deref())) {
        config.accepts.check(environment_id)?;
    }
    shared.check_serves(listed.unwrap_or(&label))?;
    if text(&envelope, "businessId") != Some(config.business_id.as_str()) {
        return Ok(Some(WebhookResponse::rejected(
            ErrorCode::BusinessMismatch.into(),
        )));
    }
    Ok(None)
}

/// Receives one delivery for a client: with the configured secrets when
/// there are any, otherwise with secrets loaded from the platform.
pub(crate) async fn receive(
    shared: &Shared,
    cache: &SecretCache,
    delivery: DeliveryHeaders,
    body: Bytes,
) -> WebhookResponse {
    let response = answer(shared, cache, delivery, body).await;
    shared.webhooks.observe(response)
}

async fn answer(
    shared: &Shared,
    cache: &SecretCache,
    delivery: DeliveryHeaders,
    body: Bytes,
) -> WebhookResponse {
    let webhooks = &shared.webhooks;
    if body.len() > webhooks.max_body_bytes {
        return WebhookResponse::payload_too_large();
    }
    let now = || (webhooks.clock)();
    if !webhooks.secrets.is_empty() {
        let verified = verify_delivery(&delivery, &body, &webhooks.secrets, now());
        if verified.is_ok() {
            match validate_envelope(shared, &body, None).await {
                Ok(None) => {}
                Ok(Some(response)) => return response,
                Err(error) => return WebhookResponse::from_error(&error),
            }
        }
        return webhooks.dispatch(verified, &body).await;
    }

    let matching = |scoped: &[ScopedSecret]| -> Vec<ScopedSecret> {
        scoped
            .iter()
            .filter(|entry| verify_delivery(&delivery, &body, &[&entry.secret], now()).is_ok())
            .cloned()
            .collect()
    };
    let verify = |scoped: &[ScopedSecret]| {
        let secrets: Vec<&str> = scoped.iter().map(|entry| entry.secret.as_str()).collect();
        verify_delivery(&delivery, &body, &secrets, now())
    };
    let mut scoped = match secrets_for(shared, cache, false).await {
        Ok(scoped) => scoped,
        Err(error) => return error.response(),
    };
    let mut verified = verify(&scoped);
    if verified == Err(WebhookVerifyError::NoMatchingSignature) {
        scoped = match secrets_for(shared, cache, true).await {
            Ok(scoped) => scoped,
            Err(error) => return error.response(),
        };
        verified = verify(&scoped);
    }
    if verified.is_ok() {
        let mut rejected = validate_envelope(shared, &body, Some(&matching(&scoped))).await;
        // Reused secrets may predate a new environment the endpoint now
        // covers: re-read them once before refusing.
        if matches!(&rejected, Ok(Some(response)) if response.status == http::StatusCode::UNAUTHORIZED)
        {
            scoped = match secrets_for(shared, cache, true).await {
                Ok(scoped) => scoped,
                Err(error) => return error.response(),
            };
            rejected = validate_envelope(shared, &body, Some(&matching(&scoped))).await;
        }
        match rejected {
            Ok(None) => {}
            Ok(Some(response)) => return response,
            Err(error) => return WebhookResponse::from_error(&error),
        }
    }
    webhooks.dispatch(verified, &body).await
}

#[cfg(test)]
mod tests {
    use super::scope_is_valid;

    #[test]
    fn secret_scopes_are_validated() {
        for scope in [
            "all",
            "production",
            "non-production",
            "kind:preview",
            "env:env_1",
            "env:a:b",
        ] {
            assert!(scope_is_valid(scope), "{scope}");
        }
        for scope in ["", "ALL", "kind:", "kind:a:b", "env:", "everything"] {
            assert!(!scope_is_valid(scope), "{scope}");
        }
    }
}
