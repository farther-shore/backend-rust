//! Why a platform webhook delivery is refused, and the status it is answered
//! with.

use std::fmt;

use http::StatusCode;

use crate::vocabulary::{ErrorCode, WebhookVerifyError};

impl WebhookVerifyError {
    /// The HTTP status the delivery is answered with: 400 when the signature
    /// headers are missing, 401 otherwise.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::MissingHeaders => StatusCode::BAD_REQUEST,
            Self::InvalidTimestamp | Self::TimestampOutOfTolerance | Self::NoMatchingSignature => {
                StatusCode::UNAUTHORIZED
            }
        }
    }
}

/// Why a delivery was refused, as given to
/// [`Webhooks::on_rejected`](crate::webhooks::Webhooks::on_rejected).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookRejectionReason {
    /// The signature was not accepted.
    Verify(WebhookVerifyError),
    /// The delivery was refused with an error code: `invalid_json`,
    /// `invalid_envelope`, `payload_too_large`, `environment_mismatch`,
    /// `business_mismatch`, or a code from loading the configuration.
    Refused(ErrorCode),
}

impl WebhookRejectionReason {
    /// The reason as it appears in the response body's `error`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verify(reason) => reason.as_str(),
            Self::Refused(code) => code.as_str(),
        }
    }

    /// The HTTP status the delivery is answered with.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Verify(reason) => reason.status(),
            Self::Refused(code) => match code.status() {
                Some(status) => status,
                None => StatusCode::INTERNAL_SERVER_ERROR,
            },
        }
    }
}

impl From<WebhookVerifyError> for WebhookRejectionReason {
    fn from(reason: WebhookVerifyError) -> Self {
        Self::Verify(reason)
    }
}

impl From<ErrorCode> for WebhookRejectionReason {
    fn from(code: ErrorCode) -> Self {
        Self::Refused(code)
    }
}

impl fmt::Display for WebhookRejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vocabulary::WebhookEventType;

    #[test]
    fn each_event_type_has_one_wire_name() {
        let names: std::collections::BTreeSet<&str> = WebhookEventType::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect();
        assert_eq!(names.len(), WebhookEventType::ALL.len());
        for kind in WebhookEventType::ALL {
            assert_eq!(WebhookEventType::parse(kind.as_str()), Some(*kind));
        }
        assert_eq!(WebhookEventType::parse("invoice.finalized"), None);
    }

    #[test]
    fn rejection_reasons_keep_their_wire_codes_and_statuses() {
        let cases = [
            (
                WebhookVerifyError::MissingHeaders.into(),
                "missing_headers",
                400,
            ),
            (
                WebhookVerifyError::NoMatchingSignature.into(),
                "no_matching_signature",
                401,
            ),
            (ErrorCode::InvalidJson.into(), "invalid_json", 400),
            (ErrorCode::InvalidEnvelope.into(), "invalid_envelope", 400),
            (ErrorCode::PayloadTooLarge.into(), "payload_too_large", 413),
            (
                ErrorCode::EnvironmentMismatch.into(),
                "environment_mismatch",
                401,
            ),
            (ErrorCode::BusinessMismatch.into(), "business_mismatch", 401),
        ];
        for (reason, code, status) in cases {
            let reason: WebhookRejectionReason = reason;
            assert_eq!((reason.as_str(), reason.status().as_u16()), (code, status));
        }
    }
}
