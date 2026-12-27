use crate::error::Error;
use crate::names;
use crate::usage::ResponseLane;
use crate::vocabulary::ErrorCode;
use crate::wire;

/// Read access to a request's headers. Implemented for [`http::HeaderMap`]
/// and, with the `actix-web` feature, for actix-web's header map.
pub trait Headers {
    /// The first value of a header, or `None` when the header was not sent.
    /// A header sent with an empty value is `Some("")`. `name` is lower case.
    fn get(&self, name: &str) -> Option<&str>;
}

impl Headers for http::HeaderMap {
    fn get(&self, name: &str) -> Option<&str> {
        http::HeaderMap::get(self, name).map(|value| value.to_str().unwrap_or_default())
    }
}

/// The body of an [`IncomingRequest`].
#[derive(Clone, Copy, Debug)]
pub enum IncomingBody<'a> {
    /// The raw request body, exactly as received.
    Bytes(&'a [u8]),
    /// The body was not read because its content type is exempt from
    /// hashing. See [`body_hash_exempt`].
    Exempt,
}

/// One inbound HTTP request to verify. The framework integrations build it;
/// build one yourself only when integrating a framework that has no
/// integration.
#[allow(missing_debug_implementations)]
pub struct IncomingRequest<'a> {
    /// The request method.
    pub method: http::Method,
    /// The path exactly as it was sent: no host, no query, and not
    /// percent-decoded.
    pub path: &'a str,
    /// The query exactly as it was sent, without the leading `?`.
    pub raw_query: &'a str,
    /// The request headers.
    pub headers: &'a dyn Headers,
    /// The raw body.
    pub body: IncomingBody<'a>,
    /// Lets usage reported before the response starts ride the response
    /// headers. Without it, usage is delivered with a separate call.
    pub response: Option<ResponseLane>,
}

/// Whether requests with this content type are verified without reading the
/// body: `text/event-stream`, `application/octet-stream` and
/// `multipart/form-data`. Matching ignores case and parameters such as a
/// multipart boundary.
#[must_use]
pub fn body_hash_exempt(content_type: &str) -> bool {
    wire::body_hash_exempt(content_type)
}

/// The largest request body that is hashed and buffered (10 MiB). A larger
/// body is refused with `body_too_large`.
pub const MAX_BODY_BYTES: usize = wire::MAX_BODY_BYTES;

/// Everything verification needs from a request, taken before the first
/// `await` so the verification future borrows nothing from the framework.
pub(crate) struct Extracted {
    pub method: String,
    pub path: String,
    pub raw_query: String,
    pub signature: String,
    pub certificate: String,
    pub key_ids: String,
    pub environment_epoch: String,
    pub report_url: String,
    pub request_id: String,
    pub timestamp: String,
    pub business_id: String,
    pub backend_id: String,
    pub environment: Option<String>,
    pub route_id: String,
    pub policy_version: Option<String>,
    pub signed_body_hash: String,
    pub context: String,
    pub body_hash: Result<String, Error>,
    pub response: Option<ResponseLane>,
    /// The signature over these headers is already proven.
    pub proven: bool,
}

impl Extracted {
    pub(crate) fn read(request: IncomingRequest<'_>) -> Self {
        let header = |name: &str| request.headers.get(name).map(str::to_owned);
        let signature = header(names::HEADER_SIGNATURE).unwrap_or_default();
        let body_hash = match request.body {
            _ if signature.is_empty() => Ok(String::new()),
            IncomingBody::Exempt => Ok(wire::STREAMING_BODY_HASH.to_owned()),
            IncomingBody::Bytes(body) if missing_bytes(request.headers, body) > 0 => {
                Err(body_already_read(missing_bytes(request.headers, body)))
            }
            IncomingBody::Bytes([]) => Ok(wire::EMPTY_BODY_SHA256.to_owned()),
            IncomingBody::Bytes(body) if body.len() > wire::MAX_BODY_BYTES => Err(body_too_large()),
            IncomingBody::Bytes(body) => Ok(wire::sha256_hex(body)),
        };
        Self {
            method: request.method.as_str().to_owned(),
            path: request.path.to_owned(),
            raw_query: request.raw_query.to_owned(),
            signature,
            certificate: header(names::HEADER_CERTIFICATE).unwrap_or_default(),
            key_ids: header(names::HEADER_KEY_IDS).unwrap_or_default(),
            environment_epoch: header(names::HEADER_ENVIRONMENT_EPOCH).unwrap_or_default(),
            report_url: header(names::HEADER_REPORT_URL).unwrap_or_default(),
            request_id: header(names::HEADER_REQUEST_ID).unwrap_or_default(),
            timestamp: header(names::HEADER_TIMESTAMP).unwrap_or_default(),
            business_id: header(names::HEADER_BUSINESS_ID).unwrap_or_default(),
            backend_id: header(names::HEADER_BACKEND_ID).unwrap_or_default(),
            environment: header(names::HEADER_ENVIRONMENT_ID),
            route_id: header(names::HEADER_ROUTE_ID).unwrap_or_default(),
            policy_version: header(names::HEADER_POLICY_VERSION),
            signed_body_hash: header(names::HEADER_BODY_HASH).unwrap_or_default(),
            context: header(names::HEADER_CONTEXT).unwrap_or_default(),
            body_hash,
            response: request.response,
            proven: false,
        }
    }

    /// Everything the signature covers, as received.
    pub(crate) fn signed(&self) -> Vec<Option<String>> {
        let sent = |value: &str| Some(value.to_owned());
        vec![
            sent(&self.method),
            sent(&self.path),
            sent(&self.raw_query),
            sent(&self.signature),
            sent(&self.certificate),
            sent(&self.key_ids),
            sent(&self.environment_epoch),
            sent(&self.report_url),
            sent(&self.request_id),
            sent(&self.timestamp),
            sent(&self.business_id),
            sent(&self.backend_id),
            self.environment.clone(),
            sent(&self.route_id),
            self.policy_version.clone(),
            sent(&self.signed_body_hash),
            sent(&self.context),
        ]
    }
}

/// How many bytes short of its declared length a received body is. A body
/// cut short on the wire is a read error, so a short one with none was read
/// by something in front of the SDK.
fn missing_bytes(headers: &dyn Headers, body: &[u8]) -> u64 {
    let declared = headers
        .get(http::header::CONTENT_LENGTH.as_str())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    declared.saturating_sub(body.len() as u64)
}

/// The refusal for a body that was read before the SDK could verify it.
/// Hashing what is left would accept a body added to a request that was
/// signed as having none.
fn body_already_read(missing: u64) -> Error {
    Error::new(
        ErrorCode::RawBodyUnavailable,
        format!(
            "request body is {missing} bytes short of its declared length; read it only after the SDK has verified it"
        ),
    )
}

pub(crate) fn body_too_large() -> Error {
    Error::new(
        ErrorCode::BodyTooLarge,
        format!(
            "request body exceeds the {}-byte limit",
            wire::MAX_BODY_BYTES
        ),
    )
}
