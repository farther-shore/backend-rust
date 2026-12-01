use std::collections::BTreeMap;
use std::fmt;

/// A stable, machine-readable reason a request was refused. Every Farther
/// Shore backend SDK uses the same codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The request carries no `x-fs-signature` header.
    MissingSignature,
    /// A required platform header is missing or cannot be decoded.
    MalformedSignature,
    /// The signing key is not one the platform publishes.
    UnknownKeyId,
    /// The platform's configuration or keys could not be loaded.
    JwksUnavailable,
    /// The signature does not match the request.
    BadSignature,
    /// The body is not the one that was signed.
    BodyHashMismatch,
    /// The request was signed for another business or backend.
    RouteMismatch,
    /// The timestamp is just outside the replay window.
    ClockSkew,
    /// The timestamp is outside the replay window.
    ExpiredSignature,
    /// The request id has been seen before.
    ReplayedNonce,
    /// The body is larger than [`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES).
    BodyTooLarge,
    /// The request is for an environment this secret key does not serve.
    EnvironmentMismatch,
    /// The signed environment is not one the business has.
    EnvironmentUnknown,
    /// No secret key was configured.
    MissingToken,
    /// The secret key is malformed or was rejected by the platform.
    InvalidToken,
    /// There is no verified context, or its caller claims are invalid.
    ContextUnverified,
    /// The operation needs a member and the caller is not one.
    MemberSubjectRequired,
    /// The operation needs a service account and the caller is not one.
    ServiceSubjectRequired,
    /// The platform refused the request's surface.
    SurfaceNotAllowed,
    /// The signature is valid but this backend does not serve the signed
    /// route, even after refreshing its configuration.
    RouteUnknown,
    /// The request is verified but carries no caller, where one is needed.
    PrincipalRequired,
    /// The caller lacks a required permission.
    PermissionDenied,
    /// A meter, measure or dimension key is malformed.
    InvalidMeterKey,
    /// A usage value is malformed.
    InvalidMeterValue,
    /// A `units_consumed` entry is malformed.
    InvalidUnitsConsumed,
    /// The handler failed for a reason that is not the caller's fault, such
    /// as usage that could not be recorded. Answered with 500.
    Internal,
}

impl ErrorCode {
    /// The code as it appears on the wire, such as `"bad_signature"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingSignature => "missing_signature",
            Self::MalformedSignature => "malformed_signature",
            Self::UnknownKeyId => "unknown_key_id",
            Self::JwksUnavailable => "jwks_unavailable",
            Self::BadSignature => "bad_signature",
            Self::BodyHashMismatch => "body_hash_mismatch",
            Self::RouteMismatch => "route_mismatch",
            Self::ClockSkew => "clock_skew",
            Self::ExpiredSignature => "expired_signature",
            Self::ReplayedNonce => "replayed_nonce",
            Self::BodyTooLarge => "body_too_large",
            Self::EnvironmentMismatch => "environment_mismatch",
            Self::EnvironmentUnknown => "environment_unknown",
            Self::MissingToken => "missing_token",
            Self::InvalidToken => "invalid_token",
            Self::ContextUnverified => "context_unverified",
            Self::MemberSubjectRequired => "member_subject_required",
            Self::ServiceSubjectRequired => "service_subject_required",
            Self::SurfaceNotAllowed => "surface_not_allowed",
            Self::RouteUnknown => "route_unknown",
            Self::PrincipalRequired => "principal_required",
            Self::PermissionDenied => "permission_denied",
            Self::InvalidMeterKey => "invalid_meter_key",
            Self::InvalidMeterValue => "invalid_meter_value",
            Self::InvalidUnitsConsumed => "invalid_units_consumed",
            Self::Internal => "internal_error",
        }
    }

    /// The HTTP status a verification failure with this code is answered
    /// with: 413 for `body_too_large`, 403 for `surface_not_allowed` and
    /// `route_unknown`, 500 for `internal_error`, and 401 otherwise.
    pub const fn status(self) -> u16 {
        match self {
            Self::Internal => 500,
            Self::BodyTooLarge => 413,
            Self::SurfaceNotAllowed | Self::RouteUnknown => 403,
            _ => 401,
        }
    }

    /// Codes the platform itself may return when the SDK loads its
    /// configuration.
    pub(crate) fn from_platform(code: &str) -> Option<Self> {
        const KNOWN: [ErrorCode; 19] = [
            ErrorCode::MissingSignature,
            ErrorCode::MalformedSignature,
            ErrorCode::UnknownKeyId,
            ErrorCode::JwksUnavailable,
            ErrorCode::BadSignature,
            ErrorCode::BodyHashMismatch,
            ErrorCode::RouteMismatch,
            ErrorCode::ClockSkew,
            ErrorCode::ExpiredSignature,
            ErrorCode::ReplayedNonce,
            ErrorCode::BodyTooLarge,
            ErrorCode::EnvironmentMismatch,
            ErrorCode::EnvironmentUnknown,
            ErrorCode::MissingToken,
            ErrorCode::InvalidToken,
            ErrorCode::ContextUnverified,
            ErrorCode::MemberSubjectRequired,
            ErrorCode::ServiceSubjectRequired,
            ErrorCode::SurfaceNotAllowed,
        ];
        KNOWN.into_iter().find(|known| known.as_str() == code)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returned when a request fails verification, when a caller or permission is
/// required and missing, or when the SDK cannot start.
///
/// The framework integrations answer it with [`Error::status`] and the JSON
/// body from [`Error::body`]: `{"error": "<code>"}`.
#[derive(Clone, Debug)]
pub struct Error {
    code: ErrorCode,
    status: u16,
    message: String,
    details: BTreeMap<String, String>,
    required_permission: Option<String>,
}

impl Error {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::with_status(code, code.status(), message)
    }

    pub(crate) fn with_status(code: ErrorCode, status: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            status,
            message: message.into(),
            details: BTreeMap::new(),
            required_permission: None,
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

    /// The stable reason for the refusal.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The HTTP status to respond with.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// A description for logs. It is never sent to the caller.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The permission a `permission_denied` error was raised for.
    pub fn required_permission(&self) -> Option<&str> {
        self.required_permission.as_deref()
    }

    /// The JSON response body: `{"error": "<code>"}` plus any details, such
    /// as the `routeId` of a `route_unknown` error.
    pub fn body(&self) -> String {
        let mut body = self.details.clone();
        body.insert("error".to_owned(), self.code.as_str().to_owned());
        serde_json::to_string(&body).unwrap_or_else(|_| r#"{"error":"internal_error"}"#.to_owned())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "farthershore: {}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}
