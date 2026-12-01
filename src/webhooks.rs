//! Platform webhooks: subscription, payment, balance and customer events the
//! platform delivers to your backend.
//!
//! Deliveries are signed with the [Standard Webhooks](https://www.standardwebhooks.com)
//! scheme. The framework integrations receive them on [`WEBHOOK_PATH`] and
//! run the handlers you register:
//!
//! ```no_run
//! use farthershore_backend::webhooks::Webhooks;
//! use farthershore_backend::webhooks::WebhookEventType;
//! use farthershore_backend::Client;
//!
//! # fn build() -> Result<(), farthershore_backend::Error> {
//! let webhooks = Webhooks::new().on(WebhookEventType::SubscriptionCreated, |event, delivery| async move {
//!     println!("{} for {}", delivery.webhook_id, event.business_id);
//!     Ok(())
//! });
//! let fs = Client::builder().webhooks(webhooks).build()?;
//! # let _ = fs;
//! # Ok(())
//! # }
//! ```
//!
//! The platform delivers at least once: the same event can arrive again with
//! the same [`WebhookDelivery::webhook_id`]. The SDK keeps no state between
//! requests, so make each handler safe to repeat on that id, or pass a
//! [`WebhookStore`].

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde_json::{Map, Value};

use crate::error::{Error, ErrorCode};
use crate::http_client::{BoxError, Clock};
use crate::platform::Environment;
use crate::request::Headers;
use crate::usage::BoxFuture;
use crate::webhook_envelope::{envelope_is_well_formed, environment_label, text};
pub use crate::webhook_types::{WebhookEventType, WebhookRejectionReason, WebhookVerifyError};
use crate::wire;

/// Where the platform delivers webhooks. The framework integrations answer
/// it themselves, so it never reaches your handlers.
pub const WEBHOOK_PATH: &str = "/_fs/webhooks";

/// The default cap on a delivery body (1 MiB).
pub const WEBHOOK_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Deliveries whose timestamp is further than this from now are refused.
pub const WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS: u64 = 300;

const HEADER_ID: &str = "webhook-id";
const HEADER_TIMESTAMP: &str = "webhook-timestamp";
const HEADER_SIGNATURE: &str = "webhook-signature";
const SECRET_PREFIX: &str = "fswh_";

/// A delivery whose signature and timestamp were accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedWebhook {
    /// The delivery id, stable across retries.
    pub id: String,
    /// When this attempt was signed, in unix seconds.
    pub timestamp: u64,
}

/// The three signature headers of one delivery.
#[derive(Clone, Debug, Default)]
pub(crate) struct DeliveryHeaders {
    id: String,
    timestamp: String,
    signature: String,
}

impl DeliveryHeaders {
    pub(crate) fn read(headers: &dyn Headers) -> Self {
        let get = |name: &str| headers.get(name).unwrap_or_default().to_owned();
        Self {
            id: get(HEADER_ID),
            timestamp: get(HEADER_TIMESTAMP),
            signature: get(HEADER_SIGNATURE),
        }
    }
}

/// Resolves a secret to its HMAC key. `fswh_` (and `whsec_`) secrets are
/// base64 after the prefix; anything else is used as raw bytes. An empty key
/// is refused: anyone could reproduce it.
fn secret_key_bytes(secret: &str) -> Option<Vec<u8>> {
    let key = match secret
        .strip_prefix(SECRET_PREFIX)
        .or_else(|| secret.strip_prefix("whsec_"))
    {
        Some(encoded) => wire::decode_standard_base64(encoded)?,
        None => secret.as_bytes().to_vec(),
    };
    (!key.is_empty()).then_some(key)
}

fn signed_content(id: &str, timestamp: u64, body: &[u8]) -> Vec<u8> {
    let mut content = format!("{id}.{timestamp}.").into_bytes();
    content.extend_from_slice(body);
    content
}

#[cfg(any(test, feature = "testing"))]
pub(crate) fn signature_header(secrets: &[&str], id: &str, timestamp: u64, body: &[u8]) -> String {
    let content = signed_content(id, timestamp, body);
    secrets
        .iter()
        .filter_map(|secret| secret_key_bytes(secret))
        .map(|key| format!("v1,{}", wire::hmac_standard_base64(&key, &content)))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn verify_delivery<S: AsRef<str>>(
    delivery: &DeliveryHeaders,
    body: &[u8],
    secrets: &[S],
    now: SystemTime,
) -> Result<VerifiedWebhook, WebhookVerifyError> {
    if delivery.id.is_empty() || delivery.timestamp.is_empty() || delivery.signature.is_empty() {
        return Err(WebhookVerifyError::MissingHeaders);
    }
    let digits =
        delivery.timestamp.len() <= 12 && delivery.timestamp.bytes().all(|b| b.is_ascii_digit());
    let timestamp: u64 = delivery
        .timestamp
        .parse()
        .ok()
        .filter(|_| digits)
        .ok_or(WebhookVerifyError::InvalidTimestamp)?;
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    if now.abs_diff(timestamp) > WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS {
        return Err(WebhookVerifyError::TimestampOutOfTolerance);
    }
    let presented: Vec<Vec<u8>> = delivery
        .signature
        .split(' ')
        .filter_map(|entry| entry.strip_prefix("v1,"))
        .filter_map(wire::decode_standard_base64)
        .collect();
    let content = signed_content(&delivery.id, timestamp, body);
    let matched = secrets
        .iter()
        .filter_map(|secret| secret_key_bytes(secret.as_ref()))
        .any(|key| {
            presented
                .iter()
                .any(|candidate| wire::hmac_matches(&key, &content, candidate))
        });
    if matched {
        Ok(VerifiedWebhook {
            id: delivery.id.clone(),
            timestamp,
        })
    } else {
        Err(WebhookVerifyError::NoMatchingSignature)
    }
}

/// Checks one delivery's signature and timestamp. This is the low-level
/// check; [`Webhooks`] adds parsing and routing on top.
///
/// Any matching `v1,` signature passes, and every secret is tried, so pass
/// the current and the previous secret while rolling a rotation. The
/// comparison is constant-time.
pub fn verify_webhook<S: AsRef<str>>(
    headers: &dyn Headers,
    body: &[u8],
    secrets: &[S],
) -> Result<VerifiedWebhook, WebhookVerifyError> {
    verify_delivery(
        &DeliveryHeaders::read(headers),
        body,
        secrets,
        SystemTime::now(),
    )
}

/// A platform event, as delivered.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WebhookEvent {
    /// The delivery id; equal to [`WebhookDelivery::webhook_id`].
    pub id: String,
    /// The event type. `None` for an event type this SDK does not know,
    /// which only an [`on_unknown`](Webhooks::on_unknown) handler receives.
    pub event_type: Option<WebhookEventType>,
    /// The event type as delivered, such as `"subscription.created"`. Use it
    /// to log an event type this SDK does not know.
    pub type_name: String,
    /// When the event was recorded, as an ISO 8601 string.
    pub created_at: String,
    /// The business the event belongs to.
    pub business_id: String,
    /// The environment the event happened in. `None` for an event type this
    /// SDK does not know that carries no valid environment.
    pub environment: Option<Environment>,
    /// The event's payload. Its keys depend on the event type.
    pub data: Map<String, Value>,
}

impl WebhookEvent {
    /// Deserializes [`data`](Self::data) into your own type.
    pub fn data_as<T: serde::de::DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_value(Value::Object(self.data.clone()))
    }
}

/// Typed payloads for [`WebhookEvent::data_as`], one per event type.
///
/// Producers may omit a field, so every field is optional unless the platform
/// always sends it. Unknown fields are ignored: a newer platform can add
/// fields without breaking a handler.
///
/// ```
/// use farthershore_backend::webhooks::{data, WebhookEvent};
///
/// fn subscription_of(event: &WebhookEvent) -> Option<String> {
///     event.data_as::<data::PaymentFailed>().ok()?.subscription_id
/// }
/// ```
pub mod data {
    use serde::Deserialize;

    /// `subscription.created`.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct SubscriptionCreated {
        /// The new subscription.
        pub subscription_id: Option<String>,
        /// The plan it is on; `None` while no plan is pinned.
        pub compiled_plan_id: Option<String>,
    }

    /// `subscription.updated`.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct SubscriptionUpdated {
        /// The subscription that changed.
        pub subscription_id: Option<String>,
        /// Why it changed, such as `plan_changed`.
        pub reason: Option<String>,
        /// The subscription's lifecycle state.
        pub lifecycle: Option<String>,
        /// The plan it is on now.
        pub compiled_plan_id: Option<String>,
    }

    /// `subscription.canceled`.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct SubscriptionCanceled {
        /// The subscription that was canceled.
        pub subscription_id: Option<String>,
        /// Why it was canceled.
        pub reason: Option<String>,
        /// The subscription's lifecycle state.
        pub lifecycle: Option<String>,
    }

    /// `payment.succeeded` and `payment.failed`.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct Payment {
        /// The subscription the payment is for.
        pub subscription_id: Option<String>,
        /// The invoice that was paid or failed.
        pub invoice_id: Option<String>,
        /// The amount, in the currency's smallest unit.
        pub amount: Option<f64>,
        /// The lowercase ISO 4217 currency code.
        pub currency: Option<String>,
        /// Why the payment was attempted or failed.
        pub reason: Option<String>,
    }

    /// `payment.succeeded`.
    pub type PaymentSucceeded = Payment;
    /// `payment.failed`.
    pub type PaymentFailed = Payment;

    /// `entitlement.changed`.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct EntitlementChanged {
        /// The plan that was published.
        pub compiled_plan_id: Option<String>,
        /// The plan's lineage, when it belongs to one.
        pub lineage_id: Option<String>,
        /// The plan's status.
        pub status: Option<String>,
    }

    /// `usage.threshold_reached`.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct UsageThresholdReached {
        /// The subscription whose usage crossed the level.
        pub subscription_id: Option<String>,
        /// The customer.
        pub subscriber_id: Option<String>,
        /// The limit that was crossed.
        pub limit_id: Option<String>,
        /// The level crossed, such as `"0.8"`.
        pub threshold: Option<String>,
        /// The start of the usage window, in unix milliseconds.
        pub window_start_ms: Option<f64>,
        /// The end of the usage window, in unix milliseconds.
        pub window_end_ms: Option<f64>,
    }

    /// `balance.low` and `balance.exhausted`. Amounts are decimal strings in
    /// the business's usage unit.
    #[derive(Clone, Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct Balance {
        /// The customer whose balance crossed the level.
        pub customer_id: String,
        /// `money` or `credits`.
        pub unit_kind: String,
        /// The currency code or the credit unit's key.
        pub unit_code: String,
        /// How to show the unit.
        pub unit_name: String,
        /// What is left. It can be negative.
        pub available: String,
        /// The level that was crossed.
        pub threshold: String,
        /// When it happened, as an ISO 8601 string.
        pub occurred_at: String,
    }

    /// `balance.low`.
    pub type BalanceLow = Balance;
    /// `balance.exhausted`.
    pub type BalanceExhausted = Balance;

    /// `customer.created`.
    #[derive(Clone, Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct CustomerCreated {
        /// The customer's id: the `org_id` of its callers.
        pub customer_id: String,
        /// The customer's email, when known.
        pub email: Option<String>,
        /// When the customer was created, as an ISO 8601 string.
        pub created_at: String,
    }

    /// `customer.deleted`.
    #[derive(Clone, Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct CustomerDeleted {
        /// The customer's id.
        pub customer_id: String,
        /// The customer's email, when known.
        pub email: Option<String>,
        /// When the customer was deleted, as an ISO 8601 string.
        pub deleted_at: String,
    }

    /// `customer.member.added`, `customer.member.updated` and
    /// `customer.member.removed`. Use it for provisioning only: authorize
    /// each request from its own verified context.
    #[derive(Clone, Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[non_exhaustive]
    pub struct CustomerMember {
        /// The customer the member belongs to.
        pub customer_id: String,
        /// The member's id.
        pub member_id: String,
        /// The member's email, when known.
        pub email: Option<String>,
        /// The account role.
        pub role: Option<String>,
        /// The assigned role keys.
        #[serde(default)]
        pub roles: Vec<String>,
        /// The permissions granted directly, not the effective set.
        #[serde(default)]
        pub permissions: Vec<String>,
        /// Increases with every member or role change of the customer.
        pub revision: Option<f64>,
    }
}

/// The delivery a handler is running for.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WebhookDelivery {
    /// The same value on every retry and redelivery of one event. Store it
    /// with the effect your handler writes and skip an id you have already
    /// applied.
    pub webhook_id: String,
    /// When this attempt was signed.
    pub signed_at: SystemTime,
}

/// The outcome of [`WebhookStore::claim`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookClaim {
    /// Unseen: the caller holds the lease named by `token` and settles it.
    Fresh {
        /// Identifies this lease to [`WebhookStore::settle`].
        token: String,
    },
    /// Another delivery of this id is still running. The receiver answers 503
    /// and the platform retries.
    InFlight,
    /// Already handled. The receiver answers 200 without running the handler.
    Processed,
    /// The store cannot retain the id. The handler runs without a lease.
    Saturated,
}

/// How a claimed delivery ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookSettlement {
    /// The handler succeeded: keep the id so retries are recognised.
    Processed,
    /// The handler failed: drop the lease so the retry runs it again.
    Release,
}

/// An optional delivery-id store, backed by your database or Redis, that
/// stops a redelivered event from running its handler twice.
///
/// `claim` must be atomic. `settle` must do nothing unless `token` still
/// names the live lease, so a handler that outlives its lease cannot disturb
/// the delivery that replaced it.
pub trait WebhookStore: Send + Sync + 'static {
    /// Claims a delivery id before its handler runs.
    fn claim<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<WebhookClaim, BoxError>>;

    /// Resolves a [`WebhookClaim::Fresh`] claim.
    fn settle<'a>(
        &'a self,
        id: &'a str,
        token: &'a str,
        outcome: WebhookSettlement,
    ) -> BoxFuture<'a, Result<(), BoxError>>;
}

type Handler = Arc<
    dyn Fn(WebhookEvent, WebhookDelivery) -> BoxFuture<'static, Result<(), BoxError>> + Send + Sync,
>;

/// Handlers for platform webhooks.
///
/// Pass it to [`ClientBuilder::webhooks`](crate::ClientBuilder::webhooks) and
/// the framework integrations receive deliveries on [`WEBHOOK_PATH`], using
/// signing secrets loaded with your secret key. To receive on a route of your
/// own, with no client, set the endpoint's secret with
/// [`secret`](Self::secret) and call [`handle`](Self::handle).
#[derive(Clone)]
pub struct Webhooks {
    pub(crate) secrets: Vec<String>,
    handlers: HashMap<WebhookEventType, Handler>,
    on_unknown: Option<Handler>,
    on_rejected: Option<RejectionObserver>,
    on_duplicate: Option<DuplicateObserver>,
    store: Option<Arc<dyn WebhookStore>>,
    pub(crate) max_body_bytes: usize,
    pub(crate) clock: Clock,
}

impl Default for Webhooks {
    fn default() -> Self {
        Self {
            secrets: Vec::new(),
            handlers: HashMap::new(),
            on_unknown: None,
            on_rejected: None,
            on_duplicate: None,
            store: None,
            max_body_bytes: WEBHOOK_MAX_BODY_BYTES,
            clock: Arc::new(SystemTime::now),
        }
    }
}

type RejectionObserver = Arc<dyn Fn(&WebhookRejection) + Send + Sync>;
type DuplicateObserver = Arc<dyn Fn(&str, Option<WebhookEventType>) + Send + Sync>;

fn boxed<F, Fut>(handler: F) -> Handler
where
    F: Fn(WebhookEvent, WebhookDelivery) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
{
    Arc::new(move |event, delivery| Box::pin(handler(event, delivery)))
}

impl Webhooks {
    /// No handlers: every delivery is verified and acknowledged.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an accepted signing secret (`fswh_…`). Add the current and the
    /// previous secret while rolling a rotation. With no secret, the client
    /// loads the endpoint's secrets from the platform.
    pub fn secret(mut self, secret: impl Into<String>) -> Self {
        self.secrets.push(secret.into());
        self
    }

    /// Runs `handler` for one event type, such as
    /// [`WebhookEventType::PaymentFailed`]. Return an error and the platform
    /// retries the delivery.
    pub fn on<F, Fut>(mut self, event_type: WebhookEventType, handler: F) -> Self
    where
        F: Fn(WebhookEvent, WebhookDelivery) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        self.handlers.insert(event_type, boxed(handler));
        self
    }

    /// Runs `handler` for an event type this SDK does not know (a newer
    /// platform). Such a delivery is always acknowledged.
    pub fn on_unknown<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(WebhookEvent, WebhookDelivery) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        self.on_unknown = Some(boxed(handler));
        self
    }

    /// Calls `observer` for every delivery refused as unauthentic or
    /// malformed (a 400, 401 or 413), for logging or metrics. It cannot
    /// change the answer. A body an integration refuses as too large before
    /// reading it is not observed.
    pub fn on_rejected(
        mut self,
        observer: impl Fn(&WebhookRejection) + Send + Sync + 'static,
    ) -> Self {
        self.on_rejected = Some(Arc::new(observer));
        self
    }

    /// Calls `observer` with the delivery id and event type when your
    /// [store](Self::store) reports a delivery already processed, which is
    /// acknowledged without running its handler. The event type is `None`
    /// for one this SDK does not know.
    pub fn on_duplicate(
        mut self,
        observer: impl Fn(&str, Option<WebhookEventType>) + Send + Sync + 'static,
    ) -> Self {
        self.on_duplicate = Some(Arc::new(observer));
        self
    }

    pub(crate) fn observe(&self, response: WebhookResponse) -> WebhookResponse {
        match (response.outcome(), &self.on_rejected, &self.on_duplicate) {
            (Outcome::Rejected(reason), Some(observer), _) => observer(&WebhookRejection {
                reason: *reason,
                status: response.status,
            }),
            (Outcome::Duplicate { id, event_type }, _, Some(observer)) => observer(id, *event_type),
            _ => {}
        }
        response
    }

    /// Consults your store before each handler runs. See [`WebhookStore`].
    pub fn store(mut self, store: impl WebhookStore) -> Self {
        self.store = Some(Arc::new(store));
        self
    }

    /// Sets the largest delivery body accepted. The default is
    /// [`WEBHOOK_MAX_BODY_BYTES`].
    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.max_body_bytes = limit;
        self
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self
            .secrets
            .iter()
            .all(|secret| secret_key_bytes(secret).is_some())
        {
            return Ok(());
        }
        Err(Error::with_status(
            ErrorCode::InvalidToken,
            500,
            "a configured webhook signing secret is empty or malformed: expected a non-empty fswh_ secret",
        ))
    }

    /// Verifies one delivery with the secrets set by
    /// [`secret`](Self::secret) and runs its handler. Never fails: the
    /// response says what happened.
    pub fn handle(
        &self,
        headers: &dyn Headers,
        body: Bytes,
    ) -> impl Future<Output = WebhookResponse> + Send + 'static {
        let delivery = DeliveryHeaders::read(headers);
        let webhooks = self.clone();
        async move {
            if webhooks.secrets.is_empty() || webhooks.validate().is_err() {
                return secret_missing();
            }
            if body.len() > webhooks.max_body_bytes {
                return webhooks.observe(WebhookResponse::payload_too_large());
            }
            let verified = verify_delivery(&delivery, &body, &webhooks.secrets, (webhooks.clock)());
            let response = webhooks.dispatch(verified, &body).await;
            webhooks.observe(response)
        }
    }

    pub(crate) async fn dispatch(
        &self,
        verified: Result<VerifiedWebhook, WebhookVerifyError>,
        body: &[u8],
    ) -> WebhookResponse {
        let verified = match verified {
            Ok(verified) => verified,
            Err(reason) => return WebhookResponse::rejected(reason.into()),
        };
        let Ok(parsed) = serde_json::from_slice::<Value>(body) else {
            return WebhookResponse::rejected(WebhookRejectionReason::InvalidJson);
        };
        let invalid = || WebhookResponse::rejected(WebhookRejectionReason::InvalidEnvelope);
        let Some(envelope) = parsed.as_object() else {
            return invalid();
        };
        let (Some(id), Some(event_type)) = (
            envelope.get("id").and_then(Value::as_str),
            envelope.get("type").and_then(Value::as_str),
        ) else {
            return invalid();
        };
        // The signed webhook-id and the body id must agree: a mismatch is a
        // re-wrapped body, not a platform delivery.
        if id != verified.id {
            return invalid();
        }
        let known = WebhookEventType::parse(event_type);
        if known.is_some() && !envelope_is_well_formed(envelope, event_type) {
            return invalid();
        }

        let mut token = None;
        if let Some(store) = &self.store {
            match store.claim(id).await {
                Err(_) => return WebhookResponse::failed(503, "store_unavailable", id),
                Ok(WebhookClaim::Processed) => return WebhookResponse::duplicate(id, known),
                Ok(WebhookClaim::InFlight) => return WebhookResponse::failed(503, "in_flight", id),
                Ok(WebhookClaim::Fresh { token: lease }) => token = Some(lease),
                Ok(WebhookClaim::Saturated) => {}
            }
        }
        let settle = |outcome| async move {
            if let (Some(store), Some(token)) = (&self.store, &token) {
                // A failing store means a later retry may run the handler
                // once more, never that this delivery is lost.
                let _ = store.settle(id, token, outcome).await;
            }
        };

        let event = WebhookEvent {
            id: id.to_owned(),
            event_type: known,
            type_name: event_type.to_owned(),
            created_at: text(envelope, "createdAt").unwrap_or_default().to_owned(),
            business_id: text(envelope, "businessId").unwrap_or_default().to_owned(),
            environment: envelope.get("environment").and_then(environment_label),
            data: envelope
                .get("data")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        };
        let delivery = WebhookDelivery {
            webhook_id: id.to_owned(),
            signed_at: UNIX_EPOCH + Duration::from_secs(verified.timestamp),
        };

        let Some(known) = known else {
            if let Some(handler) = &self.on_unknown {
                // Always acknowledged: a newer platform's event must not
                // turn into a retry storm.
                let _ = handler(event, delivery).await;
            }
            settle(WebhookSettlement::Processed).await;
            return WebhookResponse::acknowledged("unknown_type", id);
        };
        let Some(handler) = self.handlers.get(&known) else {
            settle(WebhookSettlement::Processed).await;
            return WebhookResponse::acknowledged("ignored", id);
        };
        match handler(event, delivery).await {
            Ok(()) => {
                settle(WebhookSettlement::Processed).await;
                WebhookResponse::acknowledged("handled", id)
            }
            Err(_) => {
                settle(WebhookSettlement::Release).await;
                WebhookResponse::failed(500, "handler_error", id)
            }
        }
    }
}

impl fmt::Debug for Webhooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut events: Vec<&WebhookEventType> = self.handlers.keys().collect();
        events.sort();
        f.debug_struct("Webhooks")
            .field("events", &events)
            .finish_non_exhaustive()
    }
}

/// The answer to a webhook delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebhookResponse {
    /// The HTTP status.
    pub status: u16,
    /// The JSON response body.
    pub body: String,
    /// The value of the `Allow` header, on a 405.
    pub allow: Option<&'static str>,
    outcome: Outcome,
}

/// What the observers are told about an answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Outcome {
    #[default]
    Unobserved,
    Rejected(WebhookRejectionReason),
    Duplicate {
        id: String,
        event_type: Option<WebhookEventType>,
    },
}

/// A delivery that was refused, as given to
/// [`Webhooks::on_rejected`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebhookRejection {
    /// Why.
    pub reason: WebhookRejectionReason,
    /// The HTTP status answered: 400, 401 or 413.
    pub status: u16,
}

impl WebhookResponse {
    pub(crate) fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body: body.to_string(),
            allow: None,
            outcome: Outcome::Unobserved,
        }
    }

    pub(crate) fn rejected(reason: WebhookRejectionReason) -> Self {
        let status = reason.status();
        let outcome = match status {
            400 | 401 | 413 => Outcome::Rejected(reason),
            _ => Outcome::Unobserved,
        };
        Self {
            outcome,
            ..Self::error(status, reason.as_str())
        }
    }

    fn error(status: u16, code: &str) -> Self {
        Self::json(status, serde_json::json!({ "error": code }))
    }

    pub(crate) fn failed(status: u16, kind: &str, id: &str) -> Self {
        Self::json(status, serde_json::json!({ "error": kind, "id": id }))
    }

    pub(crate) fn acknowledged(kind: &str, id: &str) -> Self {
        Self::json(
            200,
            serde_json::json!({ "ok": true, "kind": kind, "id": id }),
        )
    }

    pub(crate) fn duplicate(id: &str, event_type: Option<WebhookEventType>) -> Self {
        Self {
            outcome: Outcome::Duplicate {
                id: id.to_owned(),
                event_type,
            },
            ..Self::acknowledged("duplicate", id)
        }
    }

    pub(crate) fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    pub(crate) fn method_not_allowed() -> Self {
        Self {
            allow: Some("POST"),
            ..Self::error(405, "method_not_allowed")
        }
    }

    pub(crate) fn handler_failed() -> Self {
        Self::error(500, "handler_error")
    }

    /// The answer for a delivery body over the limit: 413.
    pub fn payload_too_large() -> Self {
        Self::rejected(WebhookRejectionReason::PayloadTooLarge)
    }

    pub(crate) fn from_error(error: &Error) -> Self {
        match error.code() {
            ErrorCode::EnvironmentMismatch => {
                Self::rejected(WebhookRejectionReason::EnvironmentMismatch)
            }
            code if error.status() == code.status() => {
                Self::rejected(WebhookRejectionReason::Refused(code))
            }
            code => Self::error(error.status(), code.as_str()),
        }
    }
}

pub(crate) fn secret_missing() -> WebhookResponse {
    WebhookResponse::json(
        503,
        serde_json::json!({
            "error": "webhook_secret_missing",
            "message": "No webhook signing secret is available for this key. Bind a backend URL or create a webhook endpoint within the key's scope.",
        }),
    )
}

pub(crate) fn secrets_unavailable() -> WebhookResponse {
    WebhookResponse::error(503, "webhook_secrets_unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook_envelope::parse_rfc3339;

    #[test]
    fn parses_rfc3339_timestamps() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339("2026-11-30T12:34:56.789Z"),
            Some(1_796_042_096_789)
        );
        assert_eq!(
            parse_rfc3339("2026-11-30T12:34:56+02:00"),
            Some(1_796_034_896_000)
        );
        assert_eq!(
            parse_rfc3339("2024-02-29T00:00:00.5Z"),
            Some(1_709_164_800_500)
        );
        for bad in [
            "",
            "yesterday",
            "2026-11-30",
            "2026-13-01T00:00:00Z",
            "2026-11-30T12:34:56",
            "2026-11-30T12:34:56.Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_empty_signing_key_is_refused() {
        assert!(secret_key_bytes("").is_none());
        assert!(secret_key_bytes("fswh_").is_none());
        assert!(secret_key_bytes("fswh_!!!").is_none());
        assert_eq!(secret_key_bytes("fswh_AQID"), Some(vec![1, 2, 3]));
        assert_eq!(secret_key_bytes("whsec_AQID"), Some(vec![1, 2, 3]));
        assert_eq!(secret_key_bytes("legacy"), Some(b"legacy".to_vec()));
        assert!(Webhooks::new().secret("fswh_").validate().is_err());
    }
}
