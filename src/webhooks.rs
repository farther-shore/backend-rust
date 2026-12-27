//! Platform webhooks: subscription, payment, balance and customer events the
//! platform delivers to your backend.
//!
//! Deliveries are signed by the platform the way requests are, for the same
//! secret key: there is no webhook secret to store or rotate. The framework
//! integrations receive them on [`WEBHOOK_PATH`] and run the handlers you
//! register:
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

use http::{Method, StatusCode};
use serde::Serialize;

use crate::error::Error;
use crate::http_client::{BoxError, Clock};
use crate::platform::Environment;
use crate::request::Headers;
use crate::signing::{Checker, PlatformRoot, PINNED_PLATFORM_ROOTS};
use crate::usage::BoxFuture;
use crate::vocabulary::ErrorCode;
pub use crate::vocabulary::{
    WebhookClaim, WebhookEventType, WebhookOutcome, WebhookVerifyError, WEBHOOK_PATH,
};
use crate::warning::{contain, contain_future, default_warn, safe_warn, Warn};
use crate::webhook_envelope::{envelope_is_well_formed, environment_label, text};
pub use crate::webhook_signature::VerifiedWebhook;
use crate::webhook_signature::{verify_delivery, DeliveryHeaders};
pub use crate::webhook_types::WebhookRejectionReason;
use crate::{signing, wire};

/// The default cap on a delivery body (1 MiB).
pub const WEBHOOK_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Checks one delivery's signature and timestamp, with no client. This is
/// the low-level check; [`Webhooks`] adds parsing and routing on top.
///
/// `body` is the raw body, exactly as received. `secret_key` is this
/// backend's `FS_SECRET_KEY`: the platform names the keys each delivery is
/// for. `roots` is [`PINNED_PLATFORM_ROOTS`], except in a test that signs
/// deliveries with [`testing`](crate::testing) and passes its roots.
///
/// It says nothing about which business or environment the delivery is for:
/// read both from the body, once it has passed.
///
/// ```
/// use farthershore_backend::webhooks::{verify_webhook, WebhookVerifyError};
/// use farthershore_backend::PINNED_PLATFORM_ROOTS;
///
/// fn accept(
///     headers: &http::HeaderMap,
///     body: &[u8],
///     secret_key: &str,
/// ) -> Result<String, WebhookVerifyError> {
///     let verified = verify_webhook(headers, body, secret_key, PINNED_PLATFORM_ROOTS)?;
///     Ok(verified.id)
/// }
/// ```
///
/// # Errors
///
/// A [`WebhookVerifyError`], which says why and which status to answer with.
/// Roots that hold no usable key accept nothing.
pub fn verify_webhook(
    headers: &dyn Headers,
    body: &[u8],
    secret_key: &str,
    roots: &[PlatformRoot],
) -> Result<VerifiedWebhook, WebhookVerifyError> {
    let checker = Checker::new(roots, signing::key_id(secret_key))
        .map_err(|_| WebhookVerifyError::NoMatchingSignature)?;
    verify_delivery(
        &DeliveryHeaders::read(headers),
        body,
        &checker,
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

/// Runs a handler or a store call. A panic is a failure like any other, and
/// the error is its text, for the log.
async fn attempt<T>(call: impl Future<Output = Result<T, BoxError>>) -> Result<T, String> {
    match contain_future(call).await? {
        Ok(value) => Ok(value),
        // Printing the error runs builder code too.
        Err(error) => Err(contain(move || error.to_string()).unwrap_or_else(|panicked| panicked)),
    }
}

/// Handlers for platform webhooks.
///
/// A handler or store that fails is logged as a warning with the delivery id,
/// the event type and the error: through the client's
/// [`on_warning`](crate::ClientBuilder::on_warning), or the `log` crate when
/// used with no client.
///
/// Pass it to [`ClientBuilder::webhooks`](crate::ClientBuilder::webhooks) and
/// the framework integrations receive deliveries on [`WEBHOOK_PATH`] and
/// check them with the client's secret key. To receive on a route of your
/// own, with no client, set the key with [`secret_key`](Self::secret_key) and
/// call [`handle`](Self::handle).
#[derive(Clone)]
#[must_use]
pub struct Webhooks {
    secret_key: Option<String>,
    roots: Option<Vec<PlatformRoot>>,
    handlers: HashMap<WebhookEventType, Handler>,
    on_unknown: Option<Handler>,
    on_rejected: Option<RejectionObserver>,
    on_duplicate: Option<DuplicateObserver>,
    store: Option<Arc<dyn WebhookStore>>,
    pub(crate) max_body_bytes: usize,
    pub(crate) clock: Clock,
    pub(crate) warn: Warn,
}

impl Default for Webhooks {
    fn default() -> Self {
        Self {
            secret_key: None,
            roots: None,
            handlers: HashMap::new(),
            on_unknown: None,
            on_rejected: None,
            on_duplicate: None,
            store: None,
            max_body_bytes: WEBHOOK_MAX_BODY_BYTES,
            clock: Arc::new(SystemTime::now),
            warn: default_warn(),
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

    /// Sets the secret key [`handle`](Self::handle) checks deliveries with:
    /// this backend's `FS_SECRET_KEY`. A [`Client`](crate::Client) uses its
    /// own key instead.
    pub fn secret_key(mut self, key: impl Into<String>) -> Self {
        self.secret_key = Some(key.into());
        self
    }

    /// Replaces the platform roots [`handle`](Self::handle) trusts, for tests
    /// only: pass the roots of the [`testing`](crate::testing) platform. A
    /// [`Client`](crate::Client) uses its own roots instead.
    pub fn trusted_roots(mut self, roots: impl IntoIterator<Item = PlatformRoot>) -> Self {
        self.roots = Some(roots.into_iter().collect());
        self
    }

    /// Runs `handler` for one event type, such as
    /// [`WebhookEventType::PaymentFailed`]. Return an error and the platform
    /// retries the delivery. A handler that panics counts as one that failed.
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

    /// Tells the observers about an answer that is already settled. One that
    /// panics cannot change it.
    pub(crate) fn observe(&self, response: WebhookResponse) -> WebhookResponse {
        let _ = contain(
            || match (response.outcome(), &self.on_rejected, &self.on_duplicate) {
                (Outcome::Rejected(reason), Some(observer), _) => observer(&WebhookRejection {
                    reason: *reason,
                    status: response.status,
                }),
                (Outcome::Duplicate { id, event_type }, _, Some(observer)) => {
                    observer(id, *event_type);
                }
                _ => {}
            },
        );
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

    /// Verifies one delivery with the key set by
    /// [`secret_key`](Self::secret_key) and runs its handler. Never fails:
    /// the response says what happened. Without a usable key it answers 503
    /// `webhook_secret_missing`, so the platform delivers again later.
    pub fn handle(
        &self,
        headers: &dyn Headers,
        body: Bytes,
    ) -> impl Future<Output = WebhookResponse> + Send + 'static {
        let delivery = DeliveryHeaders::read(headers);
        let webhooks = self.clone();
        async move {
            let Some(checker) = webhooks.checker() else {
                return WebhookResponse::error(ErrorCode::WebhookSecretMissing);
            };
            if body.len() > webhooks.max_body_bytes {
                return webhooks.observe(WebhookResponse::payload_too_large());
            }
            let verified = verify_delivery(&delivery, &body, &checker, (webhooks.clock)());
            let response = webhooks.dispatch(verified, &body).await;
            webhooks.observe(response)
        }
    }

    fn checker(&self) -> Option<Checker> {
        let key = self
            .secret_key
            .as_deref()
            .filter(|key| wire::secret_key_is_valid(key))?;
        let roots = self.roots.as_deref().unwrap_or(PINNED_PLATFORM_ROOTS);
        Checker::new(roots, signing::key_id(key)).ok()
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
            return WebhookResponse::rejected(ErrorCode::InvalidJson.into());
        };
        let invalid = || WebhookResponse::rejected(ErrorCode::InvalidEnvelope.into());
        let Some(envelope) = parsed.as_object() else {
            return invalid();
        };
        let (Some(id), Some(event_type)) = (
            envelope.get("id").and_then(Value::as_str),
            envelope.get("type").and_then(Value::as_str),
        ) else {
            return invalid();
        };
        // The signed delivery id and the body id must agree: a mismatch is a
        // re-wrapped body, not a platform delivery.
        if id != verified.id {
            return invalid();
        }
        let known = WebhookEventType::parse(event_type);
        if let Some(known) = known {
            if !envelope_is_well_formed(envelope, known) {
                return invalid();
            }
        }

        let warn = |step: &str, error: &str| {
            safe_warn(
                &self.warn,
                &format!("[farthershore] webhook {step} failed for {event_type} {id}: {error}"),
            );
        };

        let mut token = None;
        if let Some(store) = &self.store {
            match attempt(async { store.claim(id).await }).await {
                Err(error) => {
                    warn("store claim", &error);
                    return WebhookResponse::failed(ErrorCode::StoreUnavailable, id);
                }
                Ok(WebhookClaim::Processed) => return WebhookResponse::duplicate(id, known),
                Ok(WebhookClaim::InFlight) => {
                    return WebhookResponse::failed(ErrorCode::InFlight, id)
                }
                Ok(WebhookClaim::Fresh { token: lease }) => token = Some(lease),
                Ok(WebhookClaim::Saturated) => {}
            }
        }
        let settle = |outcome| async move {
            if let (Some(store), Some(token)) = (&self.store, &token) {
                // A failing store means a later retry may run the handler
                // once more, never that this delivery is lost.
                if let Err(error) = attempt(async { store.settle(id, token, outcome).await }).await
                {
                    warn("store settle", &error);
                }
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
            let mut handled = Ok(());
            if let Some(handler) = &self.on_unknown {
                handled = attempt(async { handler(event, delivery).await }).await;
            }
            // Always acknowledged: a newer platform's event must not turn
            // into a retry storm.
            settle(WebhookSettlement::Processed).await;
            if let Err(error) = handled {
                warn("handler", &error);
            }
            return WebhookResponse::acknowledged(WebhookOutcome::UnknownType, id);
        };
        let Some(handler) = self.handlers.get(&known) else {
            settle(WebhookSettlement::Processed).await;
            return WebhookResponse::acknowledged(WebhookOutcome::Ignored, id);
        };
        match attempt(async { handler(event, delivery).await }).await {
            Ok(()) => {
                settle(WebhookSettlement::Processed).await;
                WebhookResponse::acknowledged(WebhookOutcome::Handled, id)
            }
            Err(error) => {
                // Drop the claim, so the retry runs it again.
                settle(WebhookSettlement::Release).await;
                warn("handler", &error);
                WebhookResponse::failed(ErrorCode::HandlerError, id)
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
    pub status: StatusCode,
    /// The JSON response body.
    pub body: String,
    /// The method to name in the `Allow` header, on a 405.
    pub allow: Option<Method>,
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
    pub status: StatusCode,
}

/// The body of a refused or failed delivery.
#[derive(Serialize)]
struct Refusal<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
}

/// The body of an accepted delivery.
#[derive(Serialize)]
struct Acknowledgement<'a> {
    ok: bool,
    kind: &'a str,
    id: &'a str,
}

impl WebhookResponse {
    fn json(status: StatusCode, body: &impl Serialize) -> Self {
        Self {
            status,
            body: serde_json::to_string(body).unwrap_or_default(),
            allow: None,
            outcome: Outcome::Unobserved,
        }
    }

    pub(crate) fn rejected(reason: WebhookRejectionReason) -> Self {
        let status = reason.status();
        let outcome = match status {
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::PAYLOAD_TOO_LARGE => {
                Outcome::Rejected(reason)
            }
            _ => Outcome::Unobserved,
        };
        Self {
            outcome,
            ..Self::refusal(status, reason.as_str(), None)
        }
    }

    fn refusal(status: StatusCode, error: &str, id: Option<&str>) -> Self {
        Self::json(status, &Refusal { error, id })
    }

    fn error(code: ErrorCode) -> Self {
        Self::refusal(status_of(code), code.as_str(), None)
    }

    pub(crate) fn failed(code: ErrorCode, id: &str) -> Self {
        Self::refusal(status_of(code), code.as_str(), Some(id))
    }

    pub(crate) fn acknowledged(outcome: WebhookOutcome, id: &str) -> Self {
        Self::json(
            StatusCode::OK,
            &Acknowledgement {
                ok: true,
                kind: outcome.as_str(),
                id,
            },
        )
    }

    pub(crate) fn duplicate(id: &str, event_type: Option<WebhookEventType>) -> Self {
        Self {
            outcome: Outcome::Duplicate {
                id: id.to_owned(),
                event_type,
            },
            ..Self::acknowledged(WebhookOutcome::Duplicate, id)
        }
    }

    pub(crate) fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    pub(crate) fn method_not_allowed() -> Self {
        Self {
            allow: Some(Method::POST),
            ..Self::error(ErrorCode::MethodNotAllowed)
        }
    }

    pub(crate) fn handler_failed() -> Self {
        Self::error(ErrorCode::HandlerError)
    }

    /// The answer for a delivery body over the limit: 413
    /// `payload_too_large`.
    #[must_use]
    pub fn payload_too_large() -> Self {
        Self::rejected(ErrorCode::PayloadTooLarge.into())
    }

    /// The answer for a delivery body that could not be read: 400
    /// `raw_body_unavailable`.
    #[must_use]
    pub fn raw_body_unavailable() -> Self {
        Self::error(ErrorCode::RawBodyUnavailable)
    }

    pub(crate) fn from_error(error: &Error) -> Self {
        let code = error.code();
        if code.status() == Some(error.status()) {
            return Self::rejected(code.into());
        }
        Self::refusal(error.status(), code.as_str(), None)
    }
}

/// The status of a webhook answer code; every code used here has one.
fn status_of(code: ErrorCode) -> StatusCode {
    match code.status() {
        Some(status) => status,
        None => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[cfg(test)]
mod tests {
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
    fn rejects_impossible_calendar_dates_and_offsets() {
        for bad in [
            "2026-02-29T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T00:00:00+99:99",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00-00:60",
            "2026-01-01T00:00:00++1:00",
            "2026-01-01T00:00:00+01:+1",
            "2026-01-01T00:00:00+0é:0",
            "2026-01-01T00:00:00+00:é",
            "2016-12-31T23:59:60Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn accepts_gregorian_leap_days_and_bounded_offsets() {
        assert_eq!(parse_rfc3339("2000-02-29T00:00:00Z"), Some(951_782_400_000));
        assert_eq!(
            parse_rfc3339("2026-01-01T05:45:00+05:45"),
            parse_rfc3339("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_rfc3339("2026-01-01T00:00:00-23:59"),
            parse_rfc3339("2026-01-01T23:59:00Z")
        );
        assert!(parse_rfc3339("2026-02-28T23:59:59.999Z").is_some());
        assert!(parse_rfc3339("2026-04-30T23:59:59Z").is_some());
    }
}
