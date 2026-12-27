use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use http::StatusCode;

use crate::vocabulary::{ErrorCode, SignatureRefusalReason};
use crate::wire;

/// The cause of an [`Error`], from [`std::error::Error::source`].
pub(crate) type Source = Arc<dyn std::error::Error + Send + Sync>;

/// The one error type of this SDK: a request that failed verification, a
/// caller or permission that is required and missing, or a client that
/// cannot be built.
///
/// The framework integrations answer it with [`Error::status`] and the JSON
/// body from [`Error::body`]: `{"error": "<code>"}`. Branch on
/// [`Error::code`]:
///
/// ```
/// use farthershore_backend::{Error, ErrorCode};
///
/// fn describe(error: &Error) -> &'static str {
///     match error.code() {
///         ErrorCode::PermissionDenied => "the caller lacks a permission",
///         ErrorCode::ExpiredSignature => "check the server clock",
///         _ => "refused",
///     }
/// }
/// # let _ = describe;
/// ```
#[derive(Clone, Debug)]
pub struct Error {
    code: ErrorCode,
    status: StatusCode,
    message: String,
    details: BTreeMap<String, String>,
    required_permission: Option<String>,
    source: Option<Source>,
}

impl Error {
    /// An error answered with its code's status from
    /// [`ErrorCode::status`]. A code that is never an HTTP answer, such as
    /// `invalid_configuration`, is answered with 500 if a handler returns it.
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let status = match code.status() {
            Some(status) => status,
            None => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            code,
            status,
            message: message.into(),
            details: BTreeMap::new(),
            required_permission: None,
            source: None,
        }
    }

    pub(crate) fn detail(mut self, key: &str, value: &str) -> Self {
        self.details.insert(key.to_owned(), value.to_owned());
        self
    }

    pub(crate) fn permission(mut self, key: &str) -> Self {
        self.required_permission = Some(key.to_owned());
        self
    }

    pub(crate) fn caused_by(mut self, source: Source) -> Self {
        self.source = Some(source);
        self
    }

    /// The stable reason for the refusal.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The HTTP status to respond with.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// A description for logs. It is never sent to the caller.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The permission a `permission_denied` error was raised for.
    #[must_use]
    pub fn required_permission(&self) -> Option<&str> {
        self.required_permission.as_deref()
    }

    /// Why a signature was refused, where that says more than
    /// [`code`](Self::code) does.
    #[must_use]
    pub fn reason(&self) -> Option<SignatureRefusalReason> {
        SignatureRefusalReason::parse(self.details.get(wire::REASON_KEY)?)
    }

    /// The JSON response body: `{"error": "<code>"}` plus any details, such
    /// as the `routeId` of a `route_unknown` error or the `reason` of a
    /// refused signature.
    #[must_use]
    pub fn body(&self) -> String {
        let mut body: serde_json::Map<String, serde_json::Value> = self
            .details
            .iter()
            .map(|(key, value)| (key.clone(), value.as_str().into()))
            .collect();
        body.insert(wire::ERROR_KEY.to_owned(), self.code.as_str().into());
        serde_json::Value::Object(body).to_string()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "farthershore: {}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.source {
            Some(source) => Some(source.as_ref()),
            None => None,
        }
    }
}
