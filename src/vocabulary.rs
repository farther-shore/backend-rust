//! The words every Farther Shore backend SDK shares: error codes and their
//! HTTP statuses, the typed value sets, the one environment variable the SDK
//! reads and the webhook path.
//!
//! Each value is spelled once, here. `tests/vocabulary.rs` compares every
//! set with the shared vocabulary file, so the four SDKs cannot drift apart.

use std::fmt;

use http::StatusCode;

/// The environment variable [`Client::from_env`](crate::Client::from_env)
/// reads the secret key from. It is the only one the SDK reads.
pub const SECRET_KEY_ENV: &str = "FS_SECRET_KEY";

/// Where the platform delivers webhooks. The framework integrations answer
/// it themselves, so it never reaches your handlers.
pub const WEBHOOK_PATH: &str = "/_fs/webhooks";

/// Declares a set of wire values: a `#[non_exhaustive]` enum with `ALL`,
/// `as_str`, `parse` and `Display`, each value written once.
macro_rules! value_set {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$member_meta:meta])* $member:ident => $value:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$member_meta])* $member, )+
        }

        impl $name {
            /// Every member, in the order the shared vocabulary lists them.
            pub const ALL: &'static [Self] = &[$(Self::$member,)+];

            /// The value as it appears on the wire.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$member => $value, )+
                }
            }

            /// The member with this wire value, or `None` for a value this
            /// SDK does not know.
            #[must_use]
            pub fn parse(value: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|member| member.as_str() == value)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

value_set! {
    /// A stable, machine-readable reason for a refusal or a failure. Every
    /// Farther Shore backend SDK uses the same codes, and
    /// [`status`](Self::status) gives the HTTP status each is answered with.
    pub enum ErrorCode {
        /// The request carries no `x-fs-signature-v2` header.
        MissingSignature => "missing_signature",
        /// A required platform header is missing or cannot be decoded.
        MalformedSignature => "malformed_signature",
        /// The request was signed for another secret key than this process's.
        UnknownKeyId => "unknown_key_id",
        /// The platform's configuration could not be loaded.
        JwksUnavailable => "jwks_unavailable",
        /// The signature does not match the request, or its certificate is
        /// not one the platform issued.
        BadSignature => "bad_signature",
        /// The body is not the one that was signed, or could not be read.
        BodyHashMismatch => "body_hash_mismatch",
        /// The request was signed for another business or backend.
        RouteMismatch => "route_mismatch",
        /// Not raised by this version: a request just outside the signature
        /// window is refused with
        /// [`ExpiredSignature`](Self::ExpiredSignature).
        ClockSkew => "clock_skew",
        /// The timestamp is outside the signature window, or the certificate
        /// is outside its validity.
        ExpiredSignature => "expired_signature",
        /// The request id has been seen before.
        ReplayedNonce => "replayed_nonce",
        /// The body is larger than [`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES).
        BodyTooLarge => "body_too_large",
        /// The request is for an environment this backend does not serve, or
        /// the platform's answer would have changed which one it is.
        EnvironmentMismatch => "environment_mismatch",
        /// The signed environment is not one the business has.
        EnvironmentUnknown => "environment_unknown",
        /// No secret key was configured.
        MissingToken => "missing_token",
        /// The secret key is malformed or was rejected by the platform.
        InvalidToken => "invalid_token",
        /// There is no verified context, or its caller claims are invalid.
        ContextUnverified => "context_unverified",
        /// The request is verified but carries no caller, where one is needed.
        PrincipalRequired => "principal_required",
        /// The operation needs a member and the caller is not one.
        MemberSubjectRequired => "member_subject_required",
        /// The operation needs a service account and the caller is not one.
        ServiceSubjectRequired => "service_subject_required",
        /// The platform refused the request's surface.
        SurfaceNotAllowed => "surface_not_allowed",
        /// The signature is valid but this backend does not serve the signed
        /// route, even after refreshing its configuration.
        RouteUnknown => "route_unknown",
        /// The caller lacks a required permission.
        PermissionDenied => "permission_denied",
        /// A body that must be JSON is not.
        InvalidJson => "invalid_json",
        /// The handler failed for a reason that is not the caller's fault,
        /// such as usage that could not be recorded.
        InternalError => "internal_error",
        /// Not raised by this version: webhooks no longer have secrets.
        WebhookSecretsUnavailable => "webhook_secrets_unavailable",
        /// A [`Webhooks`](crate::webhooks::Webhooks) receiver used with no
        /// client was given no usable secret key.
        WebhookSecretMissing => "webhook_secret_missing",
        /// A webhook delivery used a method other than `POST`.
        MethodNotAllowed => "method_not_allowed",
        /// A webhook delivery body is larger than the limit.
        PayloadTooLarge => "payload_too_large",
        /// A webhook delivery body could not be read.
        RawBodyUnavailable => "raw_body_unavailable",
        /// A webhook delivery is not a well-formed platform event.
        InvalidEnvelope => "invalid_envelope",
        /// A webhook delivery is for another business.
        BusinessMismatch => "business_mismatch",
        /// The webhook store could not be reached.
        StoreUnavailable => "store_unavailable",
        /// Another delivery of the same webhook is still running.
        InFlight => "in_flight",
        /// The webhook handler returned an error or panicked.
        HandlerError => "handler_error",
        /// A meter, measure or dimension key is malformed.
        InvalidMeterKey => "invalid_meter_key",
        /// A usage value is malformed.
        InvalidMeterValue => "invalid_meter_value",
        /// A `units_consumed` entry is malformed.
        InvalidUnitsConsumed => "invalid_units_consumed",
        /// A [`BackgroundUsage`](crate::BackgroundUsage) field is missing or
        /// malformed.
        InvalidBackgroundUsage => "invalid_background_usage",
        /// The client was built with an option it cannot honour.
        InvalidConfiguration => "invalid_configuration",
    }
}

impl ErrorCode {
    /// The HTTP status a refusal with this code is answered with. `None` for
    /// the codes that are never an HTTP answer: malformed usage, which is
    /// returned to the handler, and `invalid_configuration`, which is
    /// returned when the client is built.
    #[must_use]
    pub const fn status(self) -> Option<StatusCode> {
        let status = match self {
            Self::MissingSignature
            | Self::MalformedSignature
            | Self::UnknownKeyId
            | Self::JwksUnavailable
            | Self::BadSignature
            | Self::BodyHashMismatch
            | Self::RouteMismatch
            | Self::ClockSkew
            | Self::ExpiredSignature
            | Self::ReplayedNonce
            | Self::EnvironmentMismatch
            | Self::EnvironmentUnknown
            | Self::MissingToken
            | Self::InvalidToken
            | Self::ContextUnverified
            | Self::PrincipalRequired
            | Self::BusinessMismatch => StatusCode::UNAUTHORIZED,
            Self::MemberSubjectRequired
            | Self::ServiceSubjectRequired
            | Self::SurfaceNotAllowed
            | Self::RouteUnknown
            | Self::PermissionDenied => StatusCode::FORBIDDEN,
            Self::BodyTooLarge | Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::InvalidJson | Self::RawBodyUnavailable | Self::InvalidEnvelope => {
                StatusCode::BAD_REQUEST
            }
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::WebhookSecretsUnavailable
            | Self::WebhookSecretMissing
            | Self::StoreUnavailable
            | Self::InFlight => StatusCode::SERVICE_UNAVAILABLE,
            Self::InternalError | Self::HandlerError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::InvalidMeterKey
            | Self::InvalidMeterValue
            | Self::InvalidUnitsConsumed
            | Self::InvalidBackgroundUsage
            | Self::InvalidConfiguration => return None,
        };
        Some(status)
    }
}

value_set! {
    /// The precise reason a signature was refused, where it says more than
    /// the [`ErrorCode`]. It travels as `reason` in the refusal's body and is
    /// what [`Error::reason`](crate::Error::reason) returns.
    pub enum SignatureRefusalReason {
        /// The certificate is malformed, forged or for another purpose. The
        /// code is `bad_signature`.
        CertificateInvalid => "certificate_invalid",
        /// The certificate names a platform root this release does not know:
        /// update the SDK. The code is `bad_signature`.
        UnknownPlatformRoot => "unknown_platform_root",
        /// The certificate is outside its validity: check this server's
        /// clock. The code is `expired_signature`.
        CertificateExpired => "certificate_expired",
        /// The request was signed for another secret key: check that
        /// `FS_SECRET_KEY` is current. The code is `unknown_key_id`.
        KeyNotAuthorized => "key_not_authorized",
    }
}

value_set! {
    /// How a usage report reached the platform.
    pub enum Transport {
        /// The usage rode the response as signed headers, with no network
        /// call.
        ResponseHeaders => "in_band",
        /// The usage was delivered with a separate call after the response
        /// had started.
        PostStream => "post_stream",
    }
}

value_set! {
    /// Why a customer's background work should stop. See
    /// [`BackgroundUsageResult::stop_reason`](crate::BackgroundUsageResult::stop_reason).
    pub enum BackgroundUsageStopReason {
        /// Their balance is used up.
        BalanceExhausted => "balance_exhausted",
        /// They reached a limit.
        LimitReached => "limit_reached",
        /// Their subscription no longer serves them.
        CustomerInactive => "customer_inactive",
    }
}

value_set! {
    /// Whether the caller is a member (a person) or a service account. See
    /// [`Subject::kind`](crate::Subject::kind).
    pub enum SubjectKind {
        /// A person in the customer's organization.
        Member => "member",
        /// An organization-owned service account.
        Service => "service",
    }
}

value_set! {
    /// How a member authenticated.
    pub enum MemberVia {
        /// Signed in to the portal.
        Session => "session",
        /// A personal API key.
        ApiKey => "api_key",
    }
}

value_set! {
    /// The credential a request was made with, as returned by
    /// [`Context::credential_kind`](crate::Context::credential_kind).
    pub enum CredentialKind {
        /// A member signed in to the portal.
        PortalSession => "portal_session",
        /// A personal key or any service account key.
        ApiKey => "api_key",
    }
}

value_set! {
    /// Whether an environment is production or a preview.
    pub enum EnvironmentKind {
        /// The production environment.
        Production => "production",
        /// A preview environment.
        Preview => "preview",
    }
}

value_set! {
    /// How far one-time-use enforcement reaches, from
    /// [`Client::replay_protection`](crate::Client::replay_protection).
    ///
    /// A request older than the signature window is refused in every
    /// deployment. Inside the window, remembering request ids stops a
    /// captured request from being used again.
    pub enum ReplayMode {
        /// The default in-memory store: a captured request could be replayed
        /// once against each other replica, within the window.
        SingleInstance => "single-instance",
        /// A store passed to
        /// [`ClientBuilder::nonce_store`](crate::ClientBuilder::nonce_store):
        /// enforced across every replica that shares it.
        Shared => "shared",
    }
}

/// What a [`WebhookStore`](crate::webhooks::WebhookStore) knows about a
/// delivery id: the outcome of
/// [`WebhookStore::claim`](crate::webhooks::WebhookStore::claim).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookClaim {
    /// Unseen: the caller holds the lease named by `token` and settles it.
    Fresh {
        /// Identifies this lease to
        /// [`WebhookStore::settle`](crate::webhooks::WebhookStore::settle).
        token: String,
    },
    /// Another delivery of this id is still running. The receiver answers
    /// 503 and the platform retries.
    InFlight,
    /// Already handled. The receiver answers 200 without running the
    /// handler.
    Processed,
    /// The store cannot retain the id. The handler runs without a lease.
    Saturated,
}

impl WebhookClaim {
    /// The claim's state as the shared vocabulary names it, such as
    /// `"in_flight"`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Fresh { .. } => "fresh",
            Self::InFlight => "in_flight",
            Self::Processed => "processed",
            Self::Saturated => "saturated",
        }
    }
}

value_set! {
    /// Why a webhook delivery's signature was not accepted.
    pub enum WebhookVerifyError {
        /// One of the delivery's `x-fs-*` signature headers is missing or
        /// malformed.
        MissingHeaders => "missing_headers",
        /// `x-fs-webhook-timestamp` is not a unix timestamp.
        InvalidTimestamp => "invalid_timestamp",
        /// The delivery was signed more than 60 seconds ago, or in the
        /// future.
        TimestampOutOfTolerance => "timestamp_out_of_tolerance",
        /// The signature does not match the delivery, its certificate is not
        /// one the platform issued, or it was signed for another secret key.
        NoMatchingSignature => "no_matching_signature",
    }
}

impl std::error::Error for WebhookVerifyError {}

value_set! {
    /// What happened to a webhook delivery that was accepted. It is answered
    /// with 200 and `{"ok": true, "kind": "<outcome>", "id": "<delivery id>"}`.
    pub enum WebhookOutcome {
        /// A handler ran and succeeded.
        Handled => "handled",
        /// No handler is registered for the event type.
        Ignored => "ignored",
        /// The event type is newer than this SDK.
        UnknownType => "unknown_type",
        /// The store reports the delivery was already handled.
        Duplicate => "duplicate",
    }
}

value_set! {
    /// An event type the platform delivers. Pass it to
    /// [`Webhooks::on`](crate::webhooks::Webhooks::on).
    pub enum WebhookEventType {
        /// `subscription.created`
        SubscriptionCreated => "subscription.created",
        /// `subscription.updated`
        SubscriptionUpdated => "subscription.updated",
        /// `subscription.canceled`
        SubscriptionCanceled => "subscription.canceled",
        /// `payment.succeeded`
        PaymentSucceeded => "payment.succeeded",
        /// `payment.failed`
        PaymentFailed => "payment.failed",
        /// `entitlement.changed`
        EntitlementChanged => "entitlement.changed",
        /// `usage.threshold_reached`
        UsageThresholdReached => "usage.threshold_reached",
        /// `balance.low`
        BalanceLow => "balance.low",
        /// `balance.exhausted`
        BalanceExhausted => "balance.exhausted",
        /// `customer.created`
        CustomerCreated => "customer.created",
        /// `customer.deleted`
        CustomerDeleted => "customer.deleted",
        /// `customer.member.added`
        CustomerMemberAdded => "customer.member.added",
        /// `customer.member.updated`
        CustomerMemberUpdated => "customer.member.updated",
        /// `customer.member.removed`
        CustomerMemberRemoved => "customer.member.removed",
        /// `webhook.test`: the synthetic event the "Send test" action emits.
        WebhookTest => "webhook.test",
    }
}

pub(crate) fn is_event_error(code: &str) -> bool {
    ProductEventErrorCode::parse(code).is_some()
}
value_set! {
    /// Contract failure codes for analytics input and delivery.
    pub enum ProductEventErrorCode {
        /// Invalid event identifier.
        InvalidEventId => "invalid_event_id",
        /// Invalid event name.
        InvalidEventName => "invalid_event_name",
        /// Invalid flat properties.
        InvalidEventProperty => "invalid_event_property",
        /// Invalid epoch milliseconds.
        InvalidEventTime => "invalid_event_time",
        /// Too many events.
        TooManyEvents => "too_many_events",
        /// Serialized events exceed the byte budget.
        EventsTooLarge => "events_too_large",
        /// Missing customer.
        MissingCustomer => "missing_customer",
        /// Invalid signature.
        InvalidSignature => "invalid_signature",
        /// Invalid batch or acceptance response.
        InvalidBatch => "invalid_batch",
    }
}

/// Pricing basis for a builder-reported amount.
pub const COST_PRICING_REPORTED: &str = "reported";

value_set! {
    /// Contract failure codes for cost statements.
    pub enum ProductCostErrorCode {
        /// Invalid ULID-shaped identifier.
        InvalidCostId => "invalid_event_id",
        /// Invalid dotted category.
        InvalidCostCategory => "invalid_cost_category",
        /// Invalid named quantities.
        InvalidCostQuantity => "invalid_cost_quantity",
        /// Invalid decimal or unsafe micros.
        InvalidCostAmount => "invalid_cost_amount",
        /// Missing or invalid currency.
        InvalidCostCurrency => "invalid_cost_currency",
        /// Invalid epoch milliseconds.
        InvalidCostTime => "invalid_event_time",
        /// Cost count exceeds the limit.
        TooManyCosts => "too_many_costs",
        /// Serialized costs exceed the limit.
        CostsTooLarge => "costs_too_large",
        /// Missing batch customer.
        MissingCustomer => "missing_customer",
        /// Invalid signature.
        InvalidSignature => "invalid_signature",
        /// Invalid batch or response.
        InvalidBatch => "invalid_batch",
    }
}

macro_rules! analytics_serde {
    ($name:ident) => {
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = <String as serde::Deserialize>::deserialize(deserializer)?;
                Self::parse(&value).ok_or_else(|| serde::de::Error::custom("unknown wire value"))
            }
        }
    };
}
analytics_serde!(ProductEventErrorCode);
analytics_serde!(ProductCostErrorCode);

/// Shared analytics limit: inBandCount.
pub const PRODUCT_EVENT_IN_BAND_COUNT: usize = 20;

/// Shared analytics limit: inBandBytes.
pub const PRODUCT_EVENT_IN_BAND_BYTES: usize = 8192;

/// Shared analytics limit: batchCount.
pub const PRODUCT_EVENT_BATCH_COUNT: usize = 500;

/// Shared analytics limit: batchBytes.
pub const PRODUCT_EVENT_BATCH_BYTES: usize = 262144;

/// Shared analytics limit: nameChars.
pub const PRODUCT_EVENT_NAME_CHARS: usize = 64;

/// Shared analytics limit: propertyKeyChars.
pub const PRODUCT_EVENT_PROPERTY_KEY_CHARS: usize = 128;

/// Shared analytics limit: propertyStringChars.
pub const PRODUCT_EVENT_PROPERTY_STRING_CHARS: usize = 256;

/// Shared analytics limit: propertiesBytes.
pub const PRODUCT_EVENT_PROPERTIES_BYTES: usize = 2048;

/// Shared analytics limit: inBandCount.
pub const PRODUCT_COST_IN_BAND_COUNT: usize = 20;

/// Shared analytics limit: inBandBytes.
pub const PRODUCT_COST_IN_BAND_BYTES: usize = 4096;

/// Shared analytics limit: batchCount.
pub const PRODUCT_COST_BATCH_COUNT: usize = 500;

/// Shared analytics limit: batchBytes.
pub const PRODUCT_COST_BATCH_BYTES: usize = 262144;

/// Shared analytics limit: categoryChars.
pub const PRODUCT_COST_CATEGORY_CHARS: usize = 64;

/// Shared analytics limit: providerChars.
pub const PRODUCT_COST_PROVIDER_CHARS: usize = 128;

/// Shared analytics limit: modelChars.
pub const PRODUCT_COST_MODEL_CHARS: usize = 128;

/// Shared analytics limit: quantityKeyChars.
pub const PRODUCT_COST_QUANTITY_KEY_CHARS: usize = 64;

/// Shared analytics limit: quantityCount.
pub const PRODUCT_COST_QUANTITY_COUNT: usize = 4;

/// Shared analytics limit: requestIdChars.
pub const PRODUCT_COST_REQUEST_ID_CHARS: usize = 128;
