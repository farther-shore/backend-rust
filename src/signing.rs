//! Platform signatures, version 2: how a request or a webhook delivery is
//! proved to come from the platform.
//!
//! Every release pins the platform's root keys. A signature arrives with a
//! certificate, signed by one of those roots, that names the short-lived key
//! it was made with. Nothing is fetched and no secret is shared: the lines
//! each signature covers are rebuilt here byte for byte, which the vectors
//! in `tests/data/request-signing-v2.json` pin.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

use crate::error::Error;
use crate::vocabulary::ErrorCode;
use crate::wire;

/// How long a signature is accepted for, and how far a sender's clock may
/// disagree with this one, in either direction.
pub(crate) const WINDOW_SECONDS: i64 = 60;
pub(crate) const CLOCK_SKEW_SECONDS: i64 = 5;

const CERTIFICATE_MAX_LIFETIME_SECONDS: i64 = 7 * 24 * 60 * 60;
const MAX_KEY_IDS: usize = 16;
const MAX_KID_LENGTH: usize = 64;
/// The largest integer every SDK reads exactly (2^53 - 1).
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

const CERTIFICATE_VERSION: &str = "1";
const SIGNATURE_VERSION: &str = "2";

// The start of each line of the signed texts, in order.
const CERTIFICATE_FIELDS: [&str; 7] = [
    "fs-certificate:",
    "purpose:",
    "kid:",
    "public-key:",
    "not-before:",
    "not-after:",
    "root-kid:",
];
const REQUEST_FIELDS: [&str; 17] = [
    "fs-request:",
    "method:",
    "path:",
    "query:",
    "body-hash:",
    "request-id:",
    "timestamp:",
    "business-id:",
    "backend-id:",
    "environment-id:",
    "environment-epoch:",
    "route-id:",
    "policy-version:",
    "context-hash:",
    "key-ids:",
    "report-url:",
    "certificate-kid:",
];
const WEBHOOK_FIELDS: [&str; 9] = [
    "fs-webhook:",
    "webhook-id:",
    "timestamp:",
    "business-id:",
    "environment-id:",
    "event-type:",
    "body-hash:",
    "key-ids:",
    "certificate-kid:",
];

/// One of the platform's root public keys. The roots a release trusts are
/// [`PINNED_PLATFORM_ROOTS`]; tests that sign with their own root pass it to
/// [`ClientBuilder::trusted_roots`](crate::ClientBuilder::trusted_roots).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformRoot {
    kid: Cow<'static, str>,
    public_key: Cow<'static, str>,
}

impl PlatformRoot {
    /// A root named `kid`, with its raw 32-byte Ed25519 public key in
    /// unpadded base64url.
    #[must_use]
    pub fn new(
        kid: impl Into<Cow<'static, str>>,
        public_key: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            kid: kid.into(),
            public_key: public_key.into(),
        }
    }

    const fn pinned(kid: &'static str, public_key: &'static str) -> Self {
        Self {
            kid: Cow::Borrowed(kid),
            public_key: Cow::Borrowed(public_key),
        }
    }

    /// The name certificates call this root by.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public key, in unpadded base64url.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key
    }
}

/// The platform roots this release trusts: the current and the next one of
/// every Farther Shore environment, so a root can be replaced without a
/// release in between. They are public keys.
pub const PINNED_PLATFORM_ROOTS: &[PlatformRoot] = &[
    PlatformRoot::pinned(
        "fs-root-stage-2026-12",
        "qygQSHAWRw1lxvX8oRPrCieBG4keLYDli3yX2kHaJwY",
    ),
    PlatformRoot::pinned(
        "fs-root-stage-2027-06b",
        "kUuGifxUkUHkIFQsAP1vAnw8MtAcgy6yCgFjLL4lOB4",
    ),
    PlatformRoot::pinned(
        "fs-root-prod-2026-12",
        "T6ndL57lFfeElh6oKqyO2fRatuE5nCfmykE5or7S5So",
    ),
    PlatformRoot::pinned(
        "fs-root-prod-2027-06b",
        "mh5YApC2qdNFx1HVXSvJ4FeJdbYxWimBVU_jiNlE9H8",
    ),
];

/// What a certificate's key may sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Request,
    Webhook,
}

impl Purpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Webhook => "webhook",
        }
    }
}

/// Why a signature was refused, in the order the checks run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    CertificateInvalid,
    UnknownPlatformRoot,
    CertificateExpired,
    BadSignature,
    ExpiredSignature,
    BodyHashMismatch,
    KeyNotAuthorized,
}

/// The fields a request signature covers. The certificate's own key name is
/// covered too, and is taken from the certificate.
pub(crate) struct SignedRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body_hash: &'a str,
    pub request_id: &'a str,
    pub timestamp: i64,
    pub business_id: &'a str,
    pub backend_id: &'a str,
    pub environment_id: &'a str,
    pub environment_epoch: i64,
    pub route_id: &'a str,
    pub policy_version: &'a str,
    pub context_hash: &'a str,
    pub key_ids: &'a [String],
    pub report_url: &'a str,
}

impl SignedRequest<'_> {
    /// The lines the signature covers. `None` when a value could not have
    /// been signed.
    pub(crate) fn canonical(&self, certificate_kid: &str) -> Option<String> {
        if !(0..=MAX_SAFE_INTEGER).contains(&self.timestamp)
            || !(1..=MAX_SAFE_INTEGER).contains(&self.environment_epoch)
            || !is_kid(certificate_kid)
            || !is_report_url(self.report_url)
        {
            return None;
        }
        lines(
            REQUEST_FIELDS,
            [
                SIGNATURE_VERSION,
                &self.method.to_ascii_uppercase(),
                self.path,
                self.query,
                self.body_hash,
                self.request_id,
                &self.timestamp.to_string(),
                self.business_id,
                self.backend_id,
                self.environment_id,
                &self.environment_epoch.to_string(),
                self.route_id,
                self.policy_version,
                self.context_hash,
                &join_key_ids(self.key_ids)?,
                self.report_url,
                certificate_kid,
            ],
        )
    }
}

/// The fields a webhook signature covers. The business, environment and
/// event type are read from the body the signature also covers.
pub(crate) struct SignedDelivery<'a> {
    pub webhook_id: &'a str,
    pub timestamp: i64,
    pub business_id: &'a str,
    /// Empty for production.
    pub environment_id: &'a str,
    pub event_type: &'a str,
    pub body_hash: &'a str,
    pub key_ids: &'a [String],
}

impl SignedDelivery<'_> {
    pub(crate) fn canonical(&self, certificate_kid: &str) -> Option<String> {
        if !(0..=MAX_SAFE_INTEGER).contains(&self.timestamp)
            || !is_kid(certificate_kid)
            || !is_hash(self.body_hash)
        {
            return None;
        }
        lines(
            WEBHOOK_FIELDS,
            [
                SIGNATURE_VERSION,
                self.webhook_id,
                &self.timestamp.to_string(),
                self.business_id,
                self.environment_id,
                self.event_type,
                self.body_hash,
                &join_key_ids(self.key_ids)?,
                certificate_kid,
            ],
        )
    }
}

/// One `name:value` line for each label. A value holding a line break could pass for
/// another field, so it is refused.
fn lines<const N: usize>(labels: [&str; N], values: [&str; N]) -> Option<String> {
    let mut out = String::with_capacity(1024);
    for (label, value) in labels.into_iter().zip(values) {
        if value.contains(['\n', '\r']) {
            return None;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(label);
        out.push_str(value);
    }
    Some(out)
}

/// The reverse of [`lines`]: exactly these fields, in this order.
fn read_lines<'a, const N: usize>(labels: [&str; N], text: &'a str) -> Option<[&'a str; N]> {
    let mut values = [""; N];
    if text.contains('\r') || text.split('\n').count() != N {
        return None;
    }
    for ((label, value), line) in labels.iter().zip(&mut values).zip(text.split('\n')) {
        *value = line.strip_prefix(label)?;
    }
    Some(values)
}

fn is_kid(value: &str) -> bool {
    (1..=MAX_KID_LENGTH).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A lowercase hex SHA-256.
fn is_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// An absolute https address with no user info.
fn is_report_url(value: &str) -> bool {
    value.parse::<http::Uri>().is_ok_and(|url| {
        url.scheme() == Some(&http::uri::Scheme::HTTPS)
            && url.host().is_some_and(|host| !host.is_empty())
            && url
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@'))
    })
}

/// A non-negative integer in its one canonical spelling: digits only, no
/// leading zero.
pub(crate) fn parse_integer(value: &str) -> Option<i64> {
    let canonical = value == "0"
        || (!value.is_empty()
            && !value.starts_with('0')
            && value.bytes().all(|b| b.is_ascii_digit()));
    value
        .parse()
        .ok()
        .filter(|parsed| canonical && *parsed <= MAX_SAFE_INTEGER)
}

/// The key ids header: 1 to 16 distinct ids, sorted and comma separated.
pub(crate) fn parse_key_ids(header: &str) -> Option<Vec<String>> {
    let ids: Vec<String> = header.split(',').map(str::to_owned).collect();
    let sorted = ids.windows(2).all(|pair| pair[0] < pair[1]);
    (sorted && ids.len() <= MAX_KEY_IDS && ids.iter().all(|id| is_hash(id))).then_some(ids)
}

fn join_key_ids(ids: &[String]) -> Option<String> {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    let joined = sorted.join(",");
    parse_key_ids(&joined).map(|_| joined)
}

/// The id a secret key is named by in a signature: its SHA-256.
pub(crate) fn key_id(secret_key: &str) -> String {
    wire::sha256_hex(secret_key.as_bytes())
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn unix_seconds(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// How long after a Unix second `now` is, in nanoseconds: negative before it.
/// A fraction of a second counts. Dropping it would accept a request for
/// longer than its id is remembered.
fn nanos_since(unix_second: i64, now: SystemTime) -> i128 {
    let now = match now.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_nanos() as i128,
        Err(before) => -(before.duration().as_nanos() as i128),
    };
    now - seconds(unix_second)
}

fn seconds(count: i64) -> i128 {
    i128::from(count) * 1_000_000_000
}

fn public_key(encoded: &str) -> Option<VerifyingKey> {
    let raw: [u8; 32] = wire::decode_base64url(encoded)?.try_into().ok()?;
    VerifyingKey::from_bytes(&raw).ok()
}

fn signature_matches(key: &VerifyingKey, text: &str, signature: &[u8]) -> bool {
    Signature::from_slice(signature)
        .is_ok_and(|signature| key.verify(text.as_bytes(), &signature).is_ok())
}

/// A certificate one of the trusted roots signed.
struct Certificate {
    header: String,
    purpose: String,
    kid: String,
    key: VerifyingKey,
    not_before: i64,
    not_after: i64,
}

impl Certificate {
    fn verify(header: &str, roots: &[(String, VerifyingKey)]) -> Result<Self, Refusal> {
        let (text, signature, root_kid) = split(header).ok_or(Refusal::CertificateInvalid)?;
        let (_, root) = roots
            .iter()
            .find(|(kid, _)| *kid == root_kid)
            .ok_or(Refusal::UnknownPlatformRoot)?;
        if !signature_matches(root, &text, &signature) {
            return Err(Refusal::CertificateInvalid);
        }
        Self::read(header, &text).ok_or(Refusal::CertificateInvalid)
    }

    fn read(header: &str, text: &str) -> Option<Self> {
        let [_, purpose, kid, key, not_before, not_after, _] =
            read_lines(CERTIFICATE_FIELDS, text)?;
        Some(Self {
            header: header.to_owned(),
            purpose: purpose.to_owned(),
            kid: kid.to_owned(),
            key: public_key(key)?,
            not_before: parse_integer(not_before)?,
            not_after: parse_integer(not_after)?,
        })
    }

    fn is_current(&self, now: SystemTime) -> bool {
        self.not_after > self.not_before
            && self.not_after - self.not_before <= CERTIFICATE_MAX_LIFETIME_SECONDS
            && nanos_since(self.not_before, now) >= -seconds(CLOCK_SKEW_SECONDS)
            && nanos_since(self.not_after, now) <= seconds(CLOCK_SKEW_SECONDS)
    }
}

/// A well-formed certificate header's text, its signature, and the name of
/// the root that signed it. Nothing here is authenticated yet.
fn split(header: &str) -> Option<(String, Vec<u8>, String)> {
    let (text, signature) = header.split_once('.')?;
    let signature = wire::decode_base64url(signature)?;
    let text = String::from_utf8(wire::decode_base64url(text)?).ok()?;
    let [version, purpose, kid, key, not_before, not_after, root_kid] =
        read_lines(CERTIFICATE_FIELDS, &text)?;
    let well_formed = version == CERTIFICATE_VERSION
        && [Purpose::Request, Purpose::Webhook]
            .iter()
            .any(|known| known.as_str() == purpose)
        && is_kid(kid)
        && is_kid(root_kid)
        && !key.is_empty()
        && parse_integer(not_before).is_some()
        && parse_integer(not_after).is_some();
    let root_kid = root_kid.to_owned();
    well_formed.then_some((text, signature, root_kid))
}

/// Checks platform signatures for one secret key, against a fixed set of
/// roots.
pub(crate) struct Checker {
    roots: Vec<(String, VerifyingKey)>,
    key_id: String,
    // The last certificate a root was found to have signed. One is in use
    // for days, so its root signature is not checked again on every request.
    // Its validity is.
    certificate: ArcSwapOption<Certificate>,
}

impl Checker {
    /// `key_id` is the [`key_id`] of this process's secret key.
    pub(crate) fn new(roots: &[PlatformRoot], key_id: String) -> Result<Self, Error> {
        let parsed: Option<Vec<_>> = roots
            .iter()
            .map(|root| {
                let key = public_key(root.public_key()).filter(|_| is_kid(root.kid()))?;
                Some((root.kid().to_owned(), key))
            })
            .collect();
        let roots = parsed.filter(|roots| !roots.is_empty()).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidConfiguration,
                "trusted roots must hold at least one root, each with a name and a base64url Ed25519 public key",
            )
        })?;
        Ok(Self {
            roots,
            key_id,
            certificate: ArcSwapOption::empty(),
        })
    }

    fn certificate(
        &self,
        header: &str,
        purpose: Purpose,
        now: SystemTime,
    ) -> Result<Arc<Certificate>, Refusal> {
        let known = self.certificate.load_full();
        let certificate = match known.filter(|known| known.header == header) {
            Some(known) => known,
            None => {
                let checked = Arc::new(Certificate::verify(header, &self.roots)?);
                self.certificate.store(Some(Arc::clone(&checked)));
                checked
            }
        };
        if certificate.purpose != purpose.as_str() {
            return Err(Refusal::CertificateInvalid);
        }
        if !certificate.is_current(now) {
            return Err(Refusal::CertificateExpired);
        }
        Ok(certificate)
    }

    /// Checks a request against the body this process received, whose hash is
    /// `body_hash`.
    pub(crate) fn check_request(
        &self,
        certificate: &str,
        signature: &str,
        request: &SignedRequest<'_>,
        body_hash: &str,
        now: SystemTime,
    ) -> Result<(), Refusal> {
        let certificate = self.certificate(certificate, Purpose::Request, now)?;
        let canonical = request.canonical(&certificate.kid);
        check_signature(&certificate, canonical, signature)?;
        check_window(request.timestamp, now)?;
        if request.body_hash != body_hash {
            return Err(Refusal::BodyHashMismatch);
        }
        self.check_key(request.key_ids)
    }

    /// Reads both clocks again for a request whose signature is already
    /// proven. A body can take longer to arrive than the window lasts, and a
    /// request id is remembered only that long.
    pub(crate) fn check_still_current(
        &self,
        certificate: &str,
        timestamp: i64,
        now: SystemTime,
    ) -> Result<(), Refusal> {
        self.certificate(certificate, Purpose::Request, now)?;
        check_window(timestamp, now)
    }

    /// Checks a webhook delivery. Its body hash is always the one of the
    /// received body, so another body is a signature that does not match.
    pub(crate) fn check_delivery(
        &self,
        certificate: &str,
        signature: &str,
        delivery: &SignedDelivery<'_>,
        now: SystemTime,
    ) -> Result<(), Refusal> {
        let certificate = self.certificate(certificate, Purpose::Webhook, now)?;
        let canonical = delivery.canonical(&certificate.kid);
        check_signature(&certificate, canonical, signature)?;
        check_window(delivery.timestamp, now)?;
        self.check_key(delivery.key_ids)
    }

    fn check_key(&self, key_ids: &[String]) -> Result<(), Refusal> {
        if key_ids.contains(&self.key_id) {
            return Ok(());
        }
        Err(Refusal::KeyNotAuthorized)
    }
}

fn check_signature(
    certificate: &Certificate,
    canonical: Option<String>,
    signature: &str,
) -> Result<(), Refusal> {
    let matches = canonical
        .zip(wire::decode_base64url(signature))
        .is_some_and(|(text, signature)| signature_matches(&certificate.key, &text, &signature));
    if matches {
        return Ok(());
    }
    Err(Refusal::BadSignature)
}

fn check_window(timestamp: i64, now: SystemTime) -> Result<(), Refusal> {
    let accepted = -seconds(CLOCK_SKEW_SECONDS)..=seconds(WINDOW_SECONDS + CLOCK_SKEW_SECONDS);
    if accepted.contains(&nanos_since(timestamp, now)) {
        return Ok(());
    }
    Err(Refusal::ExpiredSignature)
}

/// The signing half, for tests: a root, and a short-lived key it certifies.
#[cfg(any(test, feature = "testing"))]
pub(crate) mod issue {
    use ed25519_dalek::{Signer as _, SigningKey};

    use crate::signing::{lines, Purpose, CERTIFICATE_FIELDS, CERTIFICATE_VERSION};
    use crate::wire;

    /// The unpadded base64url signature of `text` under a key's seed.
    pub(crate) fn sign(text: &str, seed: &[u8; 32]) -> String {
        let key = SigningKey::from_bytes(seed);
        wire::encode_base64url(&key.sign(text.as_bytes()).to_bytes())
    }

    pub(crate) fn public_key(seed: &[u8; 32]) -> String {
        wire::encode_base64url(SigningKey::from_bytes(seed).verifying_key().as_bytes())
    }

    /// A certificate for the key `kid`, signed by the root `root_kid`.
    pub(crate) struct Certificate<'a> {
        pub purpose: Purpose,
        pub kid: &'a str,
        pub seed: &'a [u8; 32],
        pub not_before: i64,
        pub not_after: i64,
        pub root_kid: &'a str,
        pub root_seed: &'a [u8; 32],
    }

    impl Certificate<'_> {
        pub(crate) fn header(&self) -> Option<String> {
            let text = lines(
                CERTIFICATE_FIELDS,
                [
                    CERTIFICATE_VERSION,
                    self.purpose.as_str(),
                    self.kid,
                    &public_key(self.seed),
                    &self.not_before.to_string(),
                    &self.not_after.to_string(),
                    self.root_kid,
                ],
            )?;
            let signature = sign(&text, self.root_seed);
            Some(format!(
                "{}.{signature}",
                wire::encode_base64url(text.as_bytes())
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const VECTORS: &str = include_str!("../tests/data/request-signing-v2.json");

    fn unix(seconds: &serde_json::Value) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds.as_u64().unwrap())
    }

    // A shared replay store keeps an id for the window plus the skew on both
    // sides, so a signature must not be good for a fraction longer.
    #[test]
    fn the_window_counts_fractions_of_a_second() {
        let signed = 1_000_000;
        let at = |millis: u64| UNIX_EPOCH + Duration::from_millis(millis);
        assert!(check_window(signed, at(999_994_999)).is_err());
        assert!(check_window(signed, at(999_995_000)).is_ok());
        assert!(check_window(signed, at(1_000_065_000)).is_ok());
        assert!(check_window(signed, at(1_000_065_001)).is_err());
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn text<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
        value[key].as_str().unwrap_or_else(|| panic!("{key}"))
    }

    fn key_ids(signed: &serde_json::Value) -> Vec<String> {
        serde_json::from_value(signed["keyIds"].clone()).unwrap()
    }

    fn checker(file: &serde_json::Value, own_key_id: &str) -> Checker {
        let roots: Vec<_> = file["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|root| {
                PlatformRoot::new(
                    text(root, "kid").to_owned(),
                    text(root, "publicKey").to_owned(),
                )
            })
            .collect();
        Checker::new(&roots, own_key_id.to_owned()).unwrap()
    }

    /// The shared name of a verdict. The certificate's key name is signed but
    /// never sent on its own, so a mismatch shows as a bad signature.
    fn verdict(result: Result<(), Refusal>) -> &'static str {
        match result {
            Ok(()) => "ok",
            Err(Refusal::CertificateInvalid) => "certificate_invalid",
            Err(Refusal::UnknownPlatformRoot) => "unknown_platform_root",
            Err(Refusal::CertificateExpired) => "certificate_expired",
            Err(Refusal::BadSignature) => "bad_signature",
            Err(Refusal::ExpiredSignature) => "expired_signature",
            Err(Refusal::BodyHashMismatch) => "body_hash_mismatch",
            Err(Refusal::KeyNotAuthorized) => "key_not_authorized",
        }
    }

    fn signed_request<'a>(signed: &'a serde_json::Value, ids: &'a [String]) -> SignedRequest<'a> {
        SignedRequest {
            method: text(signed, "method"),
            path: text(signed, "path"),
            query: text(signed, "query"),
            body_hash: text(signed, "bodyHash"),
            request_id: text(signed, "requestId"),
            timestamp: signed["timestamp"].as_i64().unwrap(),
            business_id: text(signed, "businessId"),
            backend_id: text(signed, "backendId"),
            environment_id: text(signed, "environmentId"),
            environment_epoch: signed["environmentEpoch"].as_i64().unwrap(),
            route_id: text(signed, "routeId"),
            policy_version: text(signed, "policyVersion"),
            context_hash: text(signed, "contextHash"),
            key_ids: ids,
            report_url: text(signed, "reportUrl"),
        }
    }

    #[test]
    fn every_request_vector_is_reproduced_and_judged() {
        let file = vectors();
        let requests = file["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 21);
        let mut identity_mismatches = Vec::new();
        for vector in requests {
            let name = text(vector, "name");
            let signed = &vector["signed"];
            let ids = key_ids(signed);
            let request = signed_request(signed, &ids);
            assert_eq!(
                request.canonical(text(signed, "certificateKid")).as_deref(),
                Some(text(vector, "expectedCanonicalString")),
                "{name}"
            );
            let result = checker(&file, text(vector, "ownKeyId")).check_request(
                text(vector, "certificate"),
                text(vector, "signature"),
                &request,
                text(vector, "recomputedBodyHash"),
                unix(&vector["now"]),
            );
            let expected = text(vector, "expected");
            // The signature says who the request is for; whether that is this
            // process is judged against its configuration. `src/tests.rs`
            // drives those three refusals through a client.
            if [
                "business_mismatch",
                "backend_mismatch",
                "environment_mismatch",
            ]
            .contains(&expected)
            {
                assert_eq!(result, Ok(()), "{name}");
                identity_mismatches.push(expected);
                continue;
            }
            assert_eq!(verdict(result), expected, "{name}");
        }
        assert_eq!(identity_mismatches.len(), 3);
    }

    #[test]
    fn every_webhook_vector_is_reproduced_and_judged() {
        let file = vectors();
        let webhooks = file["webhooks"].as_array().unwrap();
        assert_eq!(webhooks.len(), 4);
        for vector in webhooks {
            let name = text(vector, "name");
            let signed = &vector["signed"];
            let ids = key_ids(signed);
            let delivery = SignedDelivery {
                webhook_id: text(signed, "webhookId"),
                timestamp: signed["timestamp"].as_i64().unwrap(),
                business_id: text(signed, "businessId"),
                environment_id: text(signed, "environmentId"),
                event_type: text(signed, "eventType"),
                body_hash: text(signed, "bodyHash"),
                key_ids: &ids,
            };
            assert_eq!(
                delivery
                    .canonical(text(signed, "certificateKid"))
                    .as_deref(),
                Some(text(vector, "expectedCanonicalString")),
                "{name}"
            );
            let result = checker(&file, text(vector, "ownKeyId")).check_delivery(
                text(vector, "certificate"),
                text(vector, "signature"),
                &delivery,
                unix(&vector["now"]),
            );
            assert_eq!(verdict(result), text(vector, "expected"), "{name}");
        }
    }

    #[test]
    fn the_constants_are_the_shared_ones() {
        let file = vectors();
        let constants = &file["constants"];
        assert_eq!(constants["windowSeconds"], WINDOW_SECONDS);
        assert_eq!(constants["clockSkewSeconds"], CLOCK_SKEW_SECONDS);
        assert_eq!(
            constants["certificateMaxLifetimeSeconds"],
            CERTIFICATE_MAX_LIFETIME_SECONDS
        );
        assert_eq!(constants["maxKeyIds"], MAX_KEY_IDS);
        for (field, labels) in [
            ("certificateFields", &CERTIFICATE_FIELDS[..]),
            ("requestFields", &REQUEST_FIELDS[..]),
            ("webhookFields", &WEBHOOK_FIELDS[..]),
        ] {
            let names: Vec<&str> = labels
                .iter()
                .map(|label| label.strip_suffix(':').unwrap())
                .collect();
            assert_eq!(constants[field], serde_json::json!(names), "{field}");
        }
        for (name, header) in [
            ("signature", crate::names::HEADER_SIGNATURE),
            ("certificate", crate::names::HEADER_CERTIFICATE),
            ("keyIds", crate::names::HEADER_KEY_IDS),
            ("environmentEpoch", crate::names::HEADER_ENVIRONMENT_EPOCH),
            ("reportUrl", crate::names::HEADER_REPORT_URL),
        ] {
            assert_eq!(constants["requestHeaders"][name], header, "{name}");
        }
        for (name, header) in [
            ("signature", crate::names::HEADER_WEBHOOK_SIGNATURE),
            ("certificate", crate::names::HEADER_CERTIFICATE),
            ("webhookId", crate::names::HEADER_WEBHOOK_ID),
            ("timestamp", crate::names::HEADER_WEBHOOK_TIMESTAMP),
            ("keyIds", crate::names::HEADER_KEY_IDS),
        ] {
            assert_eq!(constants["webhookHeaders"][name], header, "{name}");
        }
    }

    #[test]
    fn a_secret_key_is_named_by_its_hash() {
        for secret in vectors()["secrets"].as_array().unwrap() {
            assert_eq!(key_id(text(secret, "secret")), text(secret, "keyId"));
        }
    }

    #[test]
    fn every_pinned_root_can_be_used() {
        assert_eq!(PINNED_PLATFORM_ROOTS.len(), 4);
        assert!(Checker::new(PINNED_PLATFORM_ROOTS, key_id("fsrt_test_a")).is_ok());
    }

    #[test]
    fn roots_that_cannot_verify_anything_are_refused() {
        let key = PINNED_PLATFORM_ROOTS[0].public_key().to_owned();
        for roots in [
            vec![],
            vec![PlatformRoot::new("", key.clone())],
            vec![PlatformRoot::new("root", "short")],
            vec![PlatformRoot::new("root", format!("{key}="))],
        ] {
            let error = Checker::new(&roots, String::new()).err().unwrap();
            assert_eq!(error.code(), ErrorCode::InvalidConfiguration);
        }
    }

    #[test]
    fn integers_and_key_ids_have_one_spelling() {
        assert_eq!(parse_integer("0"), Some(0));
        assert_eq!(parse_integer("9007199254740991"), Some(MAX_SAFE_INTEGER));
        for bad in [
            "",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "1e3",
            "0x1",
            "9007199254740992",
            "99999999999999999999",
        ] {
            assert_eq!(parse_integer(bad), None, "{bad}");
        }
        let id = |n: usize| format!("{n:064x}");
        let list = |range: std::ops::Range<usize>| range.map(id).collect::<Vec<_>>().join(",");
        assert_eq!(parse_key_ids(&list(0..16)).map(|ids| ids.len()), Some(16));
        for bad in [
            String::new(),
            list(0..17),
            format!("{},{}", id(1), id(1)),
            format!("{},{}", id(2), id(1)),
            format!("{}, {}", id(1), id(2)),
            format!("{},", id(1)),
            id(1).replace('0', "A"),
            "abc".to_owned(),
        ] {
            assert_eq!(parse_key_ids(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_value_that_could_not_have_been_signed_has_no_canonical_text() {
        let file = vectors();
        let signed = &file["requests"][0]["signed"];
        let ids = key_ids(signed);
        let request = || signed_request(signed, &ids);
        assert!(request().canonical("kid").is_some());
        assert!(request().canonical("").is_none());
        assert!(request().canonical("a b").is_none());
        let refused = [
            SignedRequest {
                path: "/a\nmethod:GET",
                ..request()
            },
            SignedRequest {
                query: "a\r",
                ..request()
            },
            SignedRequest {
                timestamp: -1,
                ..request()
            },
            SignedRequest {
                environment_epoch: 0,
                ..request()
            },
            SignedRequest {
                key_ids: &[],
                ..request()
            },
            SignedRequest {
                report_url: "http://a.test/",
                ..request()
            },
            SignedRequest {
                report_url: "https://user@a.test/",
                ..request()
            },
            SignedRequest {
                report_url: "/_fs/usage/reports",
                ..request()
            },
        ];
        for (index, request) in refused.iter().enumerate() {
            assert!(request.canonical("kid").is_none(), "{index}");
        }
    }

    #[test]
    fn a_malformed_certificate_is_refused_and_never_panics() {
        let file = vectors();
        let vector = &file["requests"][0];
        let good = text(vector, "certificate");
        let now = unix(&vector["now"]);
        let (body, signature) = good.split_once('.').unwrap();
        let plain = String::from_utf8(wire::decode_base64url(body).unwrap()).unwrap();
        let with_text =
            |text: &str| format!("{}.{signature}", wire::encode_base64url(text.as_bytes()));
        let checker = checker(&file, "");
        let judge = |header: &str| {
            checker
                .certificate(header, Purpose::Request, now)
                .map(|_| ())
        };
        assert_eq!(judge(good), Ok(()));
        for bad in [
            String::new(),
            ".".to_owned(),
            body.to_owned(),
            format!("{good}."),
            format!("{good}.{signature}"),
            format!("{good}="),
            format!(" {good}"),
            format!("{}.{signature}", wire::encode_base64url(&[0xff, 0xfe])),
            with_text(""),
            with_text(&format!("{plain}\n")),
            with_text(&format!("{plain}\nextra:1")),
            with_text(&plain.replace('\n', "\r\n")),
            with_text(&plain.replace("fs-certificate:1", "fs-certificate:2")),
            with_text(&plain.replace("purpose:request", "purpose:other")),
            with_text(&plain.replace("not-before:", "not-before:0")),
            // Well formed, but not what the root signed.
            with_text(&plain.replace("purpose:request", "purpose:webhook")),
        ] {
            assert_eq!(judge(&bad), Err(Refusal::CertificateInvalid), "{bad}");
        }
        // A refused certificate does not replace the good one, and the good
        // one is still judged on its validity every time.
        assert_eq!(judge(good), Ok(()));
        assert_eq!(
            checker
                .certificate(
                    good,
                    Purpose::Request,
                    now + Duration::from_secs(CERTIFICATE_MAX_LIFETIME_SECONDS as u64 * 2)
                )
                .err(),
            Some(Refusal::CertificateExpired)
        );
        assert_eq!(
            checker.certificate(good, Purpose::Webhook, now).err(),
            Some(Refusal::CertificateInvalid)
        );
    }
}
