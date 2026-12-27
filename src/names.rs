//! The header names and key scopes on the wire between the gateway, the
//! platform and this SDK, each spelled once.

pub(crate) const HEADER_SIGNATURE: &str = "x-fs-signature-v2";
pub(crate) const HEADER_CERTIFICATE: &str = "x-fs-certificate";
pub(crate) const HEADER_KEY_IDS: &str = "x-fs-key-ids";
pub(crate) const HEADER_REQUEST_ID: &str = "x-fs-request-id";
pub(crate) const HEADER_TIMESTAMP: &str = "x-fs-timestamp";
pub(crate) const HEADER_BUSINESS_ID: &str = "x-fs-business-id";
pub(crate) const HEADER_ENVIRONMENT_ID: &str = "x-fs-environment-id";
pub(crate) const HEADER_ENVIRONMENT_EPOCH: &str = "x-fs-environment-epoch";
pub(crate) const HEADER_REPORT_URL: &str = "x-fs-report-url";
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

/// The headers of a signed webhook delivery, beside the certificate and the
/// key ids a request also carries, and the event type added next to them.
pub(crate) const HEADER_WEBHOOK_ID: &str = "x-fs-webhook-id";
pub(crate) const HEADER_WEBHOOK_TIMESTAMP: &str = "x-fs-webhook-timestamp";
pub(crate) const HEADER_WEBHOOK_SIGNATURE: &str = "x-fs-webhook-signature";
#[cfg(any(test, feature = "testing"))]
pub(crate) const HEADER_WEBHOOK_EVENT: &str = "x-fs-webhook-event";

/// Key scopes the platform names for a secret key.
pub(crate) const SCOPE_ALL: &str = "all";
pub(crate) const SCOPE_PRODUCTION: &str = "production";
pub(crate) const SCOPE_NON_PRODUCTION: &str = "non-production";
pub(crate) const SCOPE_KIND_PREFIX: &str = "kind:";
pub(crate) const SCOPE_ENVIRONMENT_PREFIX: &str = "env:";

/// Names that would select more than one environment, or production by a
/// second name, and so can never name one preview or one backend.
pub(crate) const WILDCARD: &str = "*";
pub(crate) const RESERVED_PREVIEW_NAMES: [&str; 6] = [
    WILDCARD,
    SCOPE_ALL,
    "all-previews",
    SCOPE_NON_PRODUCTION,
    SCOPE_PRODUCTION,
    "prod",
];

pub(crate) const EVENTS_VERSION: u8 = 1;
pub(crate) const EVENTS_PATH: &str = "/v1/events";
pub(crate) const EVENTS_METHOD: http::Method = http::Method::POST;
pub(crate) const EVENTS_KEY_ID: &str = "x-fs-events-key-id";
pub(crate) const EVENTS_SIGNATURE: &str = "x-fs-events-signature";
pub(crate) const CONTENT_TYPE: &str = "content-type";
pub(crate) const JSON: &str = "application/json";
pub(crate) const EVENTS_DOMAIN: &str = "farthershore:product-events:v1\n";
pub(crate) const EVENT_ID_DOMAIN: &str = "farthershore:product-event-id:v1\n";
pub(crate) const USAGE_SIGNING_INFO: &[u8] = b"fs-usage-signing-v1";
pub(crate) const EVENT_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub(crate) const COSTS_VERSION: u8 = 1;
pub(crate) const COST_ID_DOMAIN: &str = "farthershore:product-cost-id:v1\n";
pub(crate) const COST_WARNING: &str =
    "analytics costs were not sent: use events::sign and events::send for responses without in-band usage";
pub(crate) const COSTS: &str = "costs";
pub(crate) const COSTS_VERSION_FIELD: &str = "costsVersion";
pub(crate) const CATEGORY: &str = "category";
pub(crate) const PROVIDER: &str = "provider";
pub(crate) const MODEL: &str = "model";
pub(crate) const QUANTITIES: &str = "quantities";
pub(crate) const AMOUNT: &str = "amount";
pub(crate) const CURRENCY: &str = "currency";
pub(crate) const AT: &str = "at";
pub(crate) const ID: &str = "id";
pub(crate) const CUSTOMER: &str = "customer";
pub(crate) const REQUEST_ID: &str = "requestId";
pub(crate) const QUANTITIES_BASIS: &str = "quantities:";
pub(crate) const EVENTS_VERSION_FIELD: &str = "eventsVersion";
pub(crate) const EVENTS: &str = "events";
pub(crate) const ISSUED_AT: &str = "issuedAt";
pub(crate) const NAME: &str = "name";
pub(crate) const PROPERTIES: &str = "properties";
pub(crate) const ACCEPTED: &str = "accepted";
pub(crate) const REJECTED: &str = "rejected";
pub(crate) const QUARANTINED: &str = "quarantined";
pub(crate) const INDEX: &str = "index";
pub(crate) const CODE: &str = "code";
pub(crate) const MESSAGE: &str = "message";

/// A meter, measure or dimension key: 1-64 lowercase letters, digits or `_`.
pub(crate) fn is_key(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A dimension value: 1-128 letters, digits or `_ . : -`.
pub(crate) fn is_dim_value(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

pub(crate) const EVENTS_WARNING: &str = "Analytics events were not sent: await tracking before headers close; pending events need in-band usage; use events::sign and events::send for responses without usage.";
