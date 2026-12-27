//! What the SDK and the platform agree on besides signatures (see
//! [`signing`](crate::signing)): endpoints, body hashing, encodings, the
//! caller context and the shape of a secret key.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

/// The platform endpoints the SDK calls, under the API base URL.
pub(crate) const BOOTSTRAP_PATH: &str = "/v1/runtime/bootstrap";
pub(crate) const HEALTH_PATH: &str = "/v1/runtime/health";
pub(crate) const DRIFT_PATH: &str = "/v1/runtime/drift";

/// The decision a caller context gives for permissions no role assigns.
pub(crate) const DECISION_ALLOW: &str = "allow";
pub(crate) const DECISION_DENY: &str = "deny";

/// What the SDK tells the platform about this process.
pub(crate) const SDK_LANGUAGE: &str = "rust";
pub(crate) const HEALTH_READY: &str = "ready";
pub(crate) const HEALTH_STOPPING: &str = "stopping";

/// The key of the code in a refusal body: `{"error": "<code>"}`.
pub(crate) const ERROR_KEY: &str = "error";
/// The key of a refused route's id in a `route_unknown` body.
pub(crate) const ROUTE_ID_KEY: &str = "routeId";
/// The key of a refused signature's
/// [`SignatureRefusalReason`](crate::SignatureRefusalReason) in the body.
pub(crate) const REASON_KEY: &str = "reason";

/// The prefixes a secret key starts with.
const SECRET_KEY_PREFIXES: [&str; 2] = ["fsrt_live_", "fsrt_test_"];

pub(crate) const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
pub(crate) const EMPTY_BODY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub(crate) const STREAMING_BODY_HASH: &str = "STREAM";

const CONTEXT_PREFIX: &str = "fsctx.";
const CONTEXT_SUFFIX: &str = ".v1";
const MAX_CONTEXT_LENGTH: usize = 16 * 1024;

pub(crate) fn body_hash_exempt(content_type: &str) -> bool {
    let base = content_type.split(';').next().unwrap_or("").trim();
    [
        "text/event-stream",
        "application/octet-stream",
        "multipart/form-data",
    ]
    .iter()
    .any(|exempt| base.eq_ignore_ascii_case(exempt))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// The base64url HMAC-SHA256 of `payload` under `secret`.
pub(crate) fn hmac_base64url(payload: &[u8], secret: &str) -> String {
    // HMAC accepts a key of any length, so this never takes the default.
    Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map(|mut mac| {
            mac.update(payload);
            encode_base64url(&mac.finalize().into_bytes())
        })
        .unwrap_or_default()
}

pub(crate) fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded base64url. Padding, a character outside the alphabet or
/// stray trailing bits are refused, so each value has one spelling.
pub(crate) fn decode_base64url(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).ok()
}

/// Decodes an `x-fs-context` header value into its claims. It performs no
/// authentication: the request signature covers the header's hash.
pub(crate) fn decode_context(header: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    if header.is_empty() || header.len() > MAX_CONTEXT_LENGTH {
        return None;
    }
    let segment = header
        .strip_prefix(CONTEXT_PREFIX)?
        .strip_suffix(CONTEXT_SUFFIX)?;
    if segment.is_empty()
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    match serde_json::from_slice(&decode_base64url(segment)?).ok()? {
        serde_json::Value::Object(claims) => Some(claims),
        _ => None,
    }
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn encode_context(claims: &serde_json::Value) -> String {
    format!(
        "{CONTEXT_PREFIX}{}{CONTEXT_SUFFIX}",
        encode_base64url(claims.to_string().as_bytes())
    )
}

pub(crate) fn secret_key_is_valid(key: &str) -> bool {
    SECRET_KEY_PREFIXES
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

/// The secret key prefixes, for a message: `fsrt_live_ or fsrt_test_`.
pub(crate) fn secret_key_prefixes() -> String {
    SECRET_KEY_PREFIXES.join(" or ")
}

/// A boxed, sendable future: what [`HttpClient`](crate::HttpClient),
/// [`NonceStore`](crate::NonceStore) and
/// [`WebhookStore`](crate::webhooks::WebhookStore) methods return.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

pub(crate) fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
