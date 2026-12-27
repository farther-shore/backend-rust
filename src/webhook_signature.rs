//! Checks the signature of one webhook delivery.

use std::time::SystemTime;

use serde_json::{Map, Value};

use crate::names;
use crate::request::Headers;
use crate::signing::{parse_key_ids, Checker, Refusal, SignedDelivery};
use crate::vocabulary::WebhookVerifyError;
use crate::webhook_envelope::text;
use crate::wire;

/// The most digits of a unix timestamp in seconds.
const MAX_TIMESTAMP_DIGITS: usize = 12;

/// A delivery whose signature and timestamp were accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedWebhook {
    /// The delivery id, stable across retries.
    pub id: String,
    /// When this attempt was signed, in unix seconds.
    pub timestamp: u64,
}

/// The signature headers of one delivery.
#[derive(Clone, Debug, Default)]
pub(crate) struct DeliveryHeaders {
    id: String,
    timestamp: String,
    signature: String,
    certificate: String,
    key_ids: String,
}

impl DeliveryHeaders {
    pub(crate) fn read(headers: &dyn Headers) -> Self {
        let get = |name: &str| headers.get(name).unwrap_or_default().to_owned();
        Self {
            id: get(names::HEADER_WEBHOOK_ID),
            timestamp: get(names::HEADER_WEBHOOK_TIMESTAMP),
            signature: get(names::HEADER_WEBHOOK_SIGNATURE),
            certificate: get(names::HEADER_CERTIFICATE),
            key_ids: get(names::HEADER_KEY_IDS),
        }
    }
}

pub(crate) fn verify_delivery(
    delivery: &DeliveryHeaders,
    body: &[u8],
    checker: &Checker,
    now: SystemTime,
) -> Result<VerifiedWebhook, WebhookVerifyError> {
    let sent = [
        &delivery.id,
        &delivery.timestamp,
        &delivery.signature,
        &delivery.certificate,
        &delivery.key_ids,
    ];
    if sent.iter().any(|value| value.is_empty()) {
        return Err(WebhookVerifyError::MissingHeaders);
    }
    let digits = delivery.timestamp.len() <= MAX_TIMESTAMP_DIGITS
        && delivery.timestamp.bytes().all(|b| b.is_ascii_digit());
    let timestamp: u64 = delivery
        .timestamp
        .parse()
        .ok()
        .filter(|_| digits)
        .ok_or(WebhookVerifyError::InvalidTimestamp)?;
    let key_ids = parse_key_ids(&delivery.key_ids).ok_or(WebhookVerifyError::MissingHeaders)?;

    // The signature names the business, environment and event type, which
    // are read from the body it covers: a body that does not say them was
    // never signed.
    let envelope = serde_json::from_slice::<Value>(body).ok();
    let (business_id, environment_id, event_type) = envelope
        .as_ref()
        .and_then(Value::as_object)
        .and_then(claims)
        .ok_or(WebhookVerifyError::NoMatchingSignature)?;
    let signed = SignedDelivery {
        webhook_id: &delivery.id,
        timestamp: timestamp as i64,
        business_id,
        environment_id,
        event_type,
        body_hash: &wire::sha256_hex(body),
        key_ids: &key_ids,
    };
    checker
        .check_delivery(&delivery.certificate, &delivery.signature, &signed, now)
        .map_err(|refusal| match refusal {
            Refusal::ExpiredSignature => WebhookVerifyError::TimestampOutOfTolerance,
            _ => WebhookVerifyError::NoMatchingSignature,
        })?;
    Ok(VerifiedWebhook {
        id: delivery.id.clone(),
        timestamp,
    })
}

/// The business, environment (empty for production) and event type a body
/// says it is for.
fn claims(envelope: &Map<String, Value>) -> Option<(&str, &str, &str)> {
    let environment_id = match envelope.get("environmentId") {
        None | Some(Value::Null) => "",
        Some(Value::String(id)) => id,
        Some(_) => return None,
    };
    Some((
        text(envelope, "businessId")?,
        environment_id,
        text(envelope, "type")?,
    ))
}
