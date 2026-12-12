//! The request-signing format shared by every Farther Shore backend SDK. The
//! signing vectors in `tests/data` pin it byte for byte.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// The platform endpoints the SDK calls, under the API base URL.
pub(crate) const BOOTSTRAP_PATH: &str = "/v1/runtime/bootstrap";
pub(crate) const HEALTH_PATH: &str = "/v1/runtime/health";
pub(crate) const WEBHOOK_SECRETS_PATH: &str = "/v1/runtime/webhook-secrets";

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

/// The prefixes a secret key starts with.
const SECRET_KEY_PREFIXES: [&str; 2] = ["fsrt_live_", "fsrt_test_"];

pub(crate) const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
pub(crate) const EMPTY_BODY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub(crate) const STREAMING_BODY_HASH: &str = "STREAM";

pub(crate) const CLOCK_SKEW_SECONDS: i64 = 5;
pub(crate) const REPLAY_WINDOW_SECONDS: i64 = 300;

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

pub(crate) struct SigningInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body_hash: &'a str,
    pub request_id: &'a str,
    pub timestamp: i64,
    pub business_id: &'a str,
    pub backend_id: &'a str,
    pub route_id: &'a str,
    pub policy_version: &'a str,
    pub context_hash: &'a str,
    pub environment_id: &'a str,
}

pub(crate) fn canonical_string(input: &SigningInput<'_>) -> String {
    let method = input.method.to_ascii_uppercase();
    let timestamp = input.timestamp.to_string();
    let fields: [(&str, &str); 12] = [
        ("method", &method),
        ("path", input.path),
        ("query", input.query),
        ("body-hash", input.body_hash),
        ("request-id", input.request_id),
        ("timestamp", &timestamp),
        ("business-id", input.business_id),
        ("backend-id", input.backend_id),
        ("route-id", input.route_id),
        ("policy-version", input.policy_version),
        ("context-hash", input.context_hash),
        ("environment-id", input.environment_id),
    ];
    let mut out = String::with_capacity(512);
    for (index, (name, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(name);
        out.push(':');
        out.push_str(value);
    }
    out
}

/// An Ed25519 public key in JSON Web Key form.
#[derive(Debug, Deserialize)]
pub(crate) struct Jwk {
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub crv: String,
    #[serde(default)]
    pub x: String,
    #[serde(default)]
    pub kid: String,
    // Decompressing the curve point costs about as much as a verification,
    // so it is done once per key, not once per request.
    #[serde(skip)]
    parsed: std::sync::OnceLock<Option<VerifyingKey>>,
}

pub(crate) struct Malformed;

impl Jwk {
    #[cfg(test)]
    pub(crate) fn new(kty: &str, crv: &str, x: &str) -> Self {
        Self {
            kty: kty.into(),
            crv: crv.into(),
            x: x.into(),
            kid: String::new(),
            parsed: std::sync::OnceLock::new(),
        }
    }

    fn verifying_key(&self) -> Result<&VerifyingKey, Malformed> {
        self.parsed
            .get_or_init(|| {
                if self.kty != "OKP" || self.crv != "Ed25519" {
                    return None;
                }
                let raw: [u8; 32] = decode_base64url(&self.x)?.try_into().ok()?;
                VerifyingKey::from_bytes(&raw).ok()
            })
            .as_ref()
            .ok_or(Malformed)
    }
}

/// Checks a base64url Ed25519 signature over `canonical`. An undecodable key
/// or signature is `Err`; a well-formed signature that does not match is
/// `Ok(false)`.
pub(crate) fn verify(canonical: &str, signature: &str, key: &Jwk) -> Result<bool, Malformed> {
    let public = key.verifying_key()?;
    let raw = decode_base64url(signature).ok_or(Malformed)?;
    let Ok(bytes) = <[u8; 64]>::try_from(raw) else {
        return Ok(false);
    };
    Ok(public
        .verify(canonical.as_bytes(), &Signature::from_bytes(&bytes))
        .is_ok())
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn sign(canonical: &str, seed: &[u8; 32]) -> String {
    use ed25519_dalek::Signer as _;
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    encode_base64url(&key.sign(canonical.as_bytes()).to_bytes())
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn public_key_base64url(seed: &[u8; 32]) -> String {
    encode_base64url(
        ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .as_bytes(),
    )
}

fn hmac_sha256(key: &[u8], payload: &[u8]) -> Option<Hmac<Sha256>> {
    // HMAC accepts a key of any length, so this is always `Some`.
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(payload);
    Some(mac)
}

/// The base64url HMAC-SHA256 of `payload` under `secret`.
pub(crate) fn hmac_base64url(payload: &[u8], secret: &str) -> String {
    hmac_sha256(secret.as_bytes(), payload)
        .map(|mac| encode_base64url(&mac.finalize().into_bytes()))
        .unwrap_or_default()
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn hmac_standard_base64(key: &[u8], payload: &[u8]) -> String {
    hmac_sha256(key, payload)
        .map(|mac| base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()))
        .unwrap_or_default()
}

/// Compares an HMAC in constant time.
pub(crate) fn hmac_matches(key: &[u8], payload: &[u8], candidate: &[u8]) -> bool {
    hmac_sha256(key, payload).is_some_and(|mac| mac.verify_slice(candidate).is_ok())
}

pub(crate) fn decode_standard_base64(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT
        .decode(value)
        .ok()
}

pub(crate) fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode_base64url(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).ok()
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
