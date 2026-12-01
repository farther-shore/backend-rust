//! The fixed vocabularies of platform webhooks: event types and the reasons a
//! delivery is refused.

use std::fmt;

use crate::error::ErrorCode;

/// An event type the platform delivers. Pass it to
/// [`Webhooks::on`](crate::webhooks::Webhooks::on).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum WebhookEventType {
    /// `subscription.created`
    SubscriptionCreated,
    /// `subscription.updated`
    SubscriptionUpdated,
    /// `subscription.canceled`
    SubscriptionCanceled,
    /// `payment.succeeded`
    PaymentSucceeded,
    /// `payment.failed`
    PaymentFailed,
    /// `entitlement.changed`
    EntitlementChanged,
    /// `usage.threshold_reached`
    UsageThresholdReached,
    /// `balance.low`
    BalanceLow,
    /// `balance.exhausted`
    BalanceExhausted,
    /// `customer.created`
    CustomerCreated,
    /// `customer.deleted`
    CustomerDeleted,
    /// `customer.member.added`
    CustomerMemberAdded,
    /// `customer.member.updated`
    CustomerMemberUpdated,
    /// `customer.member.removed`
    CustomerMemberRemoved,
    /// `webhook.test`: the synthetic event the "Send test" action emits.
    Test,
}

impl WebhookEventType {
    /// Every event type this SDK knows.
    pub const ALL: [Self; 15] = [
        Self::SubscriptionCreated,
        Self::SubscriptionUpdated,
        Self::SubscriptionCanceled,
        Self::PaymentSucceeded,
        Self::PaymentFailed,
        Self::EntitlementChanged,
        Self::UsageThresholdReached,
        Self::BalanceLow,
        Self::BalanceExhausted,
        Self::CustomerCreated,
        Self::CustomerDeleted,
        Self::CustomerMemberAdded,
        Self::CustomerMemberUpdated,
        Self::CustomerMemberRemoved,
        Self::Test,
    ];

    /// The type as it appears in a delivery, such as `"payment.failed"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SubscriptionCreated => "subscription.created",
            Self::SubscriptionUpdated => "subscription.updated",
            Self::SubscriptionCanceled => "subscription.canceled",
            Self::PaymentSucceeded => "payment.succeeded",
            Self::PaymentFailed => "payment.failed",
            Self::EntitlementChanged => "entitlement.changed",
            Self::UsageThresholdReached => "usage.threshold_reached",
            Self::BalanceLow => "balance.low",
            Self::BalanceExhausted => "balance.exhausted",
            Self::CustomerCreated => "customer.created",
            Self::CustomerDeleted => "customer.deleted",
            Self::CustomerMemberAdded => "customer.member.added",
            Self::CustomerMemberUpdated => "customer.member.updated",
            Self::CustomerMemberRemoved => "customer.member.removed",
            Self::Test => "webhook.test",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|known| known.as_str() == name)
    }
}

impl fmt::Display for WebhookEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a delivery's signature was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookVerifyError {
    /// A `webhook-id`, `webhook-timestamp` or `webhook-signature` header is
    /// missing.
    MissingHeaders,
    /// `webhook-timestamp` is not a unix timestamp.
    InvalidTimestamp,
    /// The timestamp is more than five minutes from now.
    TimestampOutOfTolerance,
    /// No signature matches any accepted secret.
    NoMatchingSignature,
}

impl WebhookVerifyError {
    /// The reason as it appears in the response body.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingHeaders => "missing_headers",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::TimestampOutOfTolerance => "timestamp_out_of_tolerance",
            Self::NoMatchingSignature => "no_matching_signature",
        }
    }
}

impl fmt::Display for WebhookVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for WebhookVerifyError {}

/// Why a delivery was refused, as given to
/// [`Webhooks::on_rejected`](crate::webhooks::Webhooks::on_rejected).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookRejectionReason {
    /// The signature was not accepted.
    Verify(WebhookVerifyError),
    /// The body is not JSON.
    InvalidJson,
    /// The body is not a well-formed platform event.
    InvalidEnvelope,
    /// The body is larger than the limit.
    PayloadTooLarge,
    /// The event is for an environment this backend does not serve.
    EnvironmentMismatch,
    /// The event is for another business.
    BusinessMismatch,
    /// Refused by a check that answers with one of the SDK's error codes.
    Refused(ErrorCode),
}

impl WebhookRejectionReason {
    /// The reason as it appears in the response body's `error`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verify(reason) => reason.as_str(),
            Self::InvalidJson => "invalid_json",
            Self::InvalidEnvelope => "invalid_envelope",
            Self::PayloadTooLarge => "payload_too_large",
            Self::EnvironmentMismatch => "environment_mismatch",
            Self::BusinessMismatch => "business_mismatch",
            Self::Refused(code) => code.as_str(),
        }
    }

    /// The HTTP status the delivery is answered with.
    pub const fn status(self) -> u16 {
        match self {
            Self::Verify(WebhookVerifyError::MissingHeaders)
            | Self::InvalidJson
            | Self::InvalidEnvelope => 400,
            Self::PayloadTooLarge => 413,
            Self::Refused(code) => code.status(),
            Self::Verify(_) | Self::EnvironmentMismatch | Self::BusinessMismatch => 401,
        }
    }
}

impl From<WebhookVerifyError> for WebhookRejectionReason {
    fn from(reason: WebhookVerifyError) -> Self {
        Self::Verify(reason)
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

    #[test]
    fn each_event_type_has_one_wire_name() {
        let names: std::collections::BTreeSet<&str> = WebhookEventType::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect();
        assert_eq!(names.len(), WebhookEventType::ALL.len());
        for kind in WebhookEventType::ALL {
            assert_eq!(WebhookEventType::parse(kind.as_str()), Some(kind));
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
            (WebhookRejectionReason::InvalidJson, "invalid_json", 400),
            (
                WebhookRejectionReason::InvalidEnvelope,
                "invalid_envelope",
                400,
            ),
            (
                WebhookRejectionReason::PayloadTooLarge,
                "payload_too_large",
                413,
            ),
            (
                WebhookRejectionReason::EnvironmentMismatch,
                "environment_mismatch",
                401,
            ),
            (
                WebhookRejectionReason::BusinessMismatch,
                "business_mismatch",
                401,
            ),
        ];
        for (reason, code, status) in cases {
            assert_eq!((reason.as_str(), reason.status()), (code, status));
        }
    }
}
