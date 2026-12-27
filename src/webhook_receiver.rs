//! Receives platform webhooks for a client: checks each verified delivery
//! against the environments and business the secret key serves.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::Value;

use crate::error::Error;
use crate::names;
use crate::platform::{Config, Environment};
use crate::shared::Shared;
use crate::vocabulary::{EnvironmentKind, ErrorCode};
use crate::webhook_envelope::{environment_label, text};
use crate::webhook_signature::{verify_delivery, DeliveryHeaders};
use crate::webhooks::WebhookResponse;

async fn authorization(
    shared: &Shared,
    environment_id: Option<&str>,
) -> Result<Arc<Config>, Error> {
    let config = shared.config.current().await?;
    // A client fixed to one environment has nothing to learn from a refresh:
    // any other environment stays refused.
    if config.identity.environment.is_none()
        && config.environment(environment_id).is_none()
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
async fn validate_envelope(shared: &Shared, body: &[u8]) -> Result<Option<WebhookResponse>, Error> {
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
    let scope = config.scope.as_deref();
    let covers_kind = scope == Some(names::SCOPE_ALL)
        || scope.and_then(|scope| scope.strip_prefix(names::SCOPE_KIND_PREFIX)) == Some(kind)
        || (scope == Some(names::SCOPE_NON_PRODUCTION)
            && label.kind != EnvironmentKind::Production);
    // Only a key with a broad scope may receive events of an environment that
    // no longer exists.
    if !(historical && covers_kind) {
        config.accepts.check(environment_id)?;
    }
    shared.check_serves(listed.unwrap_or(&label), &config.environments)?;
    let pinned = &config.identity.environment;
    if pinned.as_ref().is_some_and(|pinned| *pinned != label.id) {
        return mismatch();
    }
    if text(&envelope, "businessId") != Some(config.identity.business_id.as_str()) {
        return Ok(Some(WebhookResponse::rejected(
            ErrorCode::BusinessMismatch.into(),
        )));
    }
    Ok(None)
}

/// Receives one delivery for a client.
pub(crate) async fn receive(
    shared: &Shared,
    delivery: DeliveryHeaders,
    body: Bytes,
) -> WebhookResponse {
    let response = answer(shared, delivery, body).await;
    shared.webhooks.observe(response)
}

async fn answer(shared: &Shared, delivery: DeliveryHeaders, body: Bytes) -> WebhookResponse {
    let webhooks = &shared.webhooks;
    if body.len() > webhooks.max_body_bytes {
        return WebhookResponse::payload_too_large();
    }
    let verified = verify_delivery(&delivery, &body, &shared.signatures, (webhooks.clock)());
    if verified.is_ok() {
        match validate_envelope(shared, &body).await {
            Ok(None) => {}
            Ok(Some(response)) => return response,
            Err(error) => return WebhookResponse::from_error(&error),
        }
    }
    webhooks.dispatch(verified, &body).await
}
