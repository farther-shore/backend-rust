//! The header names and key scopes on the wire between the gateway, the
//! platform and this SDK, each spelled once.

pub(crate) const HEADER_SIGNATURE: &str = "x-fs-signature";
pub(crate) const HEADER_KEY_ID: &str = "x-fs-key-id";
pub(crate) const HEADER_REQUEST_ID: &str = "x-fs-request-id";
pub(crate) const HEADER_TIMESTAMP: &str = "x-fs-timestamp";
pub(crate) const HEADER_BUSINESS_ID: &str = "x-fs-business-id";
pub(crate) const HEADER_ENVIRONMENT_ID: &str = "x-fs-environment-id";
pub(crate) const HEADER_BACKEND_ID: &str = "x-fs-backend-id";
pub(crate) const HEADER_ROUTE_ID: &str = "x-fs-route-id";
pub(crate) const HEADER_POLICY_VERSION: &str = "x-fs-policy-version";
pub(crate) const HEADER_BODY_HASH: &str = "x-fs-body-hash";
pub(crate) const HEADER_CONTEXT: &str = "x-fs-context";

pub(crate) const HEADER_METERING: &str = "x-fs-metering";
pub(crate) const HEADER_METERING_SIGNATURE: &str = "x-fs-metering-sig";
pub(crate) const HEADER_METERING_TOKEN: &str = "x-fs-metering-token";

/// Every platform request header starts with this.
pub(crate) const HEADER_PREFIX: &str = "x-fs-";

/// The Standard Webhooks signature headers, and the event type the platform
/// adds beside them.
pub(crate) const HEADER_WEBHOOK_ID: &str = "webhook-id";
pub(crate) const HEADER_WEBHOOK_TIMESTAMP: &str = "webhook-timestamp";
pub(crate) const HEADER_WEBHOOK_SIGNATURE: &str = "webhook-signature";
#[cfg(any(test, feature = "testing"))]
pub(crate) const HEADER_WEBHOOK_EVENT: &str = "x-fs-webhook-event";

/// Key scopes the platform names for a secret key or a webhook secret.
pub(crate) const SCOPE_ALL: &str = "all";
pub(crate) const SCOPE_PRODUCTION: &str = "production";
pub(crate) const SCOPE_NON_PRODUCTION: &str = "non-production";
pub(crate) const SCOPE_KIND_PREFIX: &str = "kind:";
pub(crate) const SCOPE_ENVIRONMENT_PREFIX: &str = "env:";
