//! Native product analytics. Tracking never bills; use [`crate::Context::report`] for usage.
use crate::vocabulary::*;
use crate::warning::Warn;
use crate::{analytics_json::compact, names, wire};
use ed25519_dalek::Signer as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[doc(hidden)]
pub use crate::vocabulary::ProductEventErrorCode;
/// A typed analytics error with a teaching message.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ProductEventError {
    /// Machine-readable contract code.
    #[doc(hidden)]
    pub code: ProductEventErrorCode,
    /// How to correct the input.
    #[doc(hidden)]
    pub message: String,
}
impl fmt::Display for ProductEventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}
impl std::error::Error for ProductEventError {}
fn fail(code: ProductEventErrorCode, message: &str) -> ProductEventError {
    ProductEventError {
        code,
        message: message.into(),
    }
}
/// A batch may fail event validation or cost validation. Both retain their typed cause.
#[derive(Clone, Debug)]
#[non_exhaustive]
#[doc(hidden)]
pub enum BatchError {
    /// Event validation or signing failure.
    Event(ProductEventError),
    /// Cost validation failure.
    Cost(crate::costs::ProductCostError),
}
impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Event(e) => e.fmt(f),
            Self::Cost(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for BatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Event(e) => Some(e),
            Self::Cost(e) => Some(e),
        }
    }
}
impl From<ProductEventError> for BatchError {
    fn from(error: ProductEventError) -> Self {
        Self::Event(error)
    }
}
impl From<crate::costs::ProductCostError> for BatchError {
    fn from(error: crate::costs::ProductCostError) -> Self {
        Self::Cost(error)
    }
}
type Result<T> = std::result::Result<T, ProductEventError>;
use ProductEventErrorCode::*;
/// When a tracked event happened and what makes it the same event on a retry,
/// for [`Context::track_with_options`](crate::Context::track_with_options).
///
/// ```
/// use std::time::{Duration, SystemTime};
///
/// use farthershore_backend::TrackOptions;
///
/// let options = TrackOptions::new()
///     .at(SystemTime::now() - Duration::from_secs(90))
///     .dedupe_key("export-41");
/// # let _ = options;
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct TrackOptions {
    pub(crate) dedupe_key: Option<String>,
    pub(crate) at: Option<SystemTime>,
}
impl TrackOptions {
    /// No options: the event happened now, and each call records a new one.
    pub fn new() -> Self {
        Self::default()
    }
    /// Names the event so that a repeat is recorded once: pass the same key
    /// on every retry, such as the id of the job that caused the event. The
    /// same name and key for the same customer records it once, and two
    /// customers can use the same key. An empty key is no key. With a key,
    /// also set [`at`](Self::at).
    pub fn dedupe_key(mut self, key: impl Into<String>) -> Self {
        self.dedupe_key = Some(key.into());
        self
    }
    /// Sets when the event happened, if not now. Set it with a dedupe key,
    /// so a retry on a later day is not counted again on that day. A time
    /// before 1970 cannot be recorded.
    pub fn at(mut self, at: SystemTime) -> Self {
        self.at = Some(at);
        self
    }
}
/// A time as the wire carries it: milliseconds since 1970.
fn epoch_millis(at: SystemTime) -> Result<u64> {
    let millis = at
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .unwrap_or(u64::MAX);
    time_valid(&json!(millis))?;
    Ok(millis)
}
fn name_valid(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > PRODUCT_EVENT_NAME_CHARS
        || !name.split('.').all(|part| {
            part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
    {
        return Err(fail(
            InvalidEventName,
            "Use lowercase dot-separated names, at most 64 characters.",
        ));
    }
    Ok(())
}
fn time_valid(value: &Value) -> Result<()> {
    if crate::costs::json_safe_integer(value).is_none() {
        return Err(fail(
            InvalidEventTime,
            "Use nonnegative safe integer epoch milliseconds.",
        ));
    }
    Ok(())
}
fn trimmed(value: &str) -> &str {
    value.trim_matches(|c| matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'))
}
fn properties_valid(value: &Value) -> Result<()> {
    let props = value.as_object().ok_or_else(|| {
        fail(
            InvalidEventProperty,
            "Use flat string, finite number or boolean properties.",
        )
    })?;
    for (key, value) in props {
        if key.is_empty()
            || trimmed(key) != key
            || key.encode_utf16().count() > PRODUCT_EVENT_PROPERTY_KEY_CHARS
        {
            return Err(fail(
                InvalidEventProperty,
                "Use trimmed property keys of 1 to 128 UTF-16 code units.",
            ));
        }
        let valid = match value {
            Value::String(s) => s.encode_utf16().count() <= PRODUCT_EVENT_PROPERTY_STRING_CHARS,
            Value::Number(_) | Value::Bool(_) => true,
            _ => false,
        };
        if !valid {
            return Err(fail(
                InvalidEventProperty,
                "Use flat scalars; strings allow at most 256 UTF-16 code units.",
            ));
        }
    }
    if compact(value).unwrap_or_default().len() > PRODUCT_EVENT_PROPERTIES_BYTES {
        return Err(fail(
            InvalidEventProperty,
            "Properties allow 2 KB of compact UTF-8 JSON; remove properties.",
        ));
    }
    Ok(())
}
fn exact(value: &Value, allowed: &[&str]) -> Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| fail(InvalidBatch, "Expected an object."))?;
    if object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(fail(InvalidBatch, "Remove unknown fields."));
    }
    Ok(())
}
/// Validates an event envelope against the shared wire contract.
#[doc(hidden)]
pub fn validate(value: &Value, batch: bool) -> std::result::Result<(), BatchError> {
    validate_events(value, batch)?;
    if batch && value.get(names::COSTS).is_some() {
        crate::costs::validate_array(value, true)?;
    }
    Ok(())
}
pub(crate) fn validate_events(value: &Value, batch: bool) -> Result<()> {
    let allowed = if batch {
        vec![
            names::EVENTS_VERSION_FIELD,
            names::EVENTS,
            names::ISSUED_AT,
            names::COSTS,
            names::COSTS_VERSION_FIELD,
        ]
    } else {
        vec![names::EVENTS_VERSION_FIELD, names::EVENTS]
    };
    exact(value, &allowed)?;
    if batch && value.get(names::COSTS).is_some() != value.get(names::COSTS_VERSION_FIELD).is_some()
    {
        return Err(fail(
            InvalidBatch,
            "Supply costs and costsVersion together.",
        ));
    }
    if crate::costs::json_safe_integer(&value[names::EVENTS_VERSION_FIELD])
        != Some(u64::from(names::EVENTS_VERSION))
    {
        return Err(fail(InvalidBatch, "Use the supported events version."));
    }
    if batch {
        time_valid(&value[names::ISSUED_AT])?;
    }
    let events = value[names::EVENTS]
        .as_array()
        .ok_or_else(|| fail(InvalidBatch, "Supply an events array."))?;
    // A report is the events of one call to the report address.
    if !batch && events.is_empty() {
        return Err(fail(InvalidBatch, "Report at least one event."));
    }
    let max = if batch {
        PRODUCT_EVENT_BATCH_COUNT
    } else {
        PRODUCT_EVENT_REPORT_COUNT
    };
    if events.len() > max {
        return Err(fail(
            TooManyEvents,
            "Split events into smaller batches (20 per report, 500 per batch).",
        ));
    }
    for event in events {
        validate_event(event, batch)?;
    }
    if batch && compact(value).unwrap_or_default().len() > PRODUCT_EVENT_BATCH_BYTES {
        return Err(fail(
            EventsTooLarge,
            "Split events to fit 256 KB per batch.",
        ));
    }
    Ok(())
}
fn validate_event(event: &Value, batch: bool) -> Result<()> {
    let mut allowed = vec![names::ID, names::NAME, names::AT, names::PROPERTIES];
    if batch {
        allowed.push(names::CUSTOMER);
    }
    exact(event, &allowed)?;
    let id = event[names::ID].as_str().unwrap_or_default();
    if id.len() != 26
        || !id
            .as_bytes()
            .first()
            .is_some_and(|b| (b'0'..=b'7').contains(b))
        || !id.bytes().all(|b| names::EVENT_BASE32.contains(&b))
    {
        return Err(fail(
            InvalidEventId,
            "Use a 26-character uppercase ULID-shaped identifier.",
        ));
    }
    name_valid(event[names::NAME].as_str().unwrap_or_default())?;
    if let Some(at) = event.get(names::AT) {
        time_valid(at)?;
    }
    if let Some(properties) = event.get(names::PROPERTIES) {
        properties_valid(properties)?;
    }
    if batch
        && !event[names::CUSTOMER]
            .as_str()
            .is_some_and(|s| !s.is_empty() && trimmed(s) == s)
    {
        return Err(fail(
            MissingCustomer,
            "Supply the subscriber ID as customer.",
        ));
    }
    Ok(())
}
/// Derives the contract ID without Unicode normalization or ASCII escaping.
#[doc(hidden)]
pub fn derive_product_event_id(name: &str, dedupe_key: &str) -> Result<String> {
    name_valid(name)?;
    Ok(crate::analytics_id::derive(
        names::EVENT_ID_DOMAIN,
        name,
        dedupe_key,
    ))
}
/// What an event's id is derived from beside its name: the customer's
/// subscriber id, one line feed and the key.
fn customer_key(customer: Option<&str>, dedupe_key: String) -> String {
    match customer {
        Some(customer) => format!("{customer}\n{dedupe_key}"),
        None => dedupe_key,
    }
}
#[derive(Default)]
pub(crate) struct Factory {
    last_ms: u64,
    random: u128,
}
impl Factory {
    /// Allocates the next ULID: monotonic within a millisecond, fresh randomness otherwise.
    pub(crate) fn next_id(&mut self) -> Result<String> {
        let now = now_ms().max(self.last_ms);
        if now == self.last_ms {
            self.random += 1;
        } else {
            let mut bytes = [0; 16];
            getrandom::fill(&mut bytes[6..])
                .map_err(|_| fail(InvalidEventId, "Randomness unavailable; retry tracking."))?;
            self.random = u128::from_be_bytes(bytes);
        }
        if self.random >= (1u128 << 80) {
            return Err(fail(
                InvalidEventId,
                "ULID randomness exhausted; retry after the clock advances.",
            ));
        }
        self.last_ms = now;
        Ok(crate::analytics_id::encode(
            (u128::from(now) << 80) | self.random,
        ))
    }
    /// Makes one event. `customer` is the subscriber id the event is about:
    /// a dedupe key is that customer's own, so the same key for two customers
    /// names two events (`tests/data/events-report.json`, `dedupe`).
    pub(crate) fn create(
        &mut self,
        name: &str,
        props: Option<Value>,
        options: TrackOptions,
        customer: Option<&str>,
    ) -> Result<Value> {
        name_valid(name)?;
        if let Some(p) = &props {
            properties_valid(p)?;
        }
        let at = options.at.map(epoch_millis).transpose()?;
        // An empty key is no key: the event gets an id of its own.
        let id = match options.dedupe_key.filter(|key| !key.is_empty()) {
            Some(key) => derive_product_event_id(name, &customer_key(customer, key))?,
            None => self.next_id()?,
        };
        let mut event = json!({names::ID: id, names::NAME: name});
        if let Some(at) = at {
            event[names::AT] = json!(at);
        }
        if let Some(props) = props {
            event[names::PROPERTIES] = props;
        }
        Ok(event)
    }
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) fn ascii_json(json: &str) -> String {
    let mut out = String::new();
    for c in json.chars() {
        if c <= '\u{7e}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}
/// Starts sending one event on its own call, without waiting for the answer.
pub(crate) type PostEvent = Arc<dyn Fn(Value) + Send + Sync>;
/// What becomes of costs a response did not carry: a warning, once.
#[derive(Default)]
pub(crate) struct AnalyticsWarning {
    pending: std::sync::atomic::AtomicBool,
    warned: std::sync::atomic::AtomicBool,
    warn: Option<Warn>,
}
impl std::fmt::Debug for AnalyticsWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnalyticsWarning").finish_non_exhaustive()
    }
}
impl AnalyticsWarning {
    pub(crate) fn costs(warn: Warn) -> Self {
        Self {
            warn: Some(warn),
            ..Default::default()
        }
    }
    pub(crate) fn emit(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.pending.load(SeqCst) && !self.warned.swap(true, SeqCst) {
            if let Some(warn) = &self.warn {
                crate::warning::safe_warn(warn, names::COST_WARNING);
            }
        }
    }
    pub(crate) fn has_pending_analytics(&self) -> bool {
        self.pending.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub(crate) fn pending(&self, pending: bool) {
        self.pending
            .store(pending, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Exact signed bytes and destination metadata. Reuse unchanged for retries.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SignedBatch {
    /// Compact UTF-8 body.
    #[doc(hidden)]
    pub body: String,
    /// Headers contain the key fingerprint, never the secret.
    #[doc(hidden)]
    pub headers: BTreeMap<String, String>,
    /// Contract destination path.
    #[doc(hidden)]
    pub path: &'static str,
    /// Contract HTTP method.
    #[doc(hidden)]
    pub method: http::Method,
}
fn hmac(key: &[u8], payload: &[u8]) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| fail(InvalidBatch, "Cannot derive signing key."))?;
    mac.update(payload);
    Ok(mac.finalize().into_bytes().into())
}
fn seed(secret: &str) -> Result<[u8; 32]> {
    let prk = hmac(&[], secret.as_bytes())?;
    let mut info = names::USAGE_SIGNING_INFO.to_vec();
    info.push(1);
    hmac(&prk, &info)
}
/// Signs an already assembled wire body, preserving its exact bytes.
#[doc(hidden)]
pub fn sign_body(body: &str, secret: &str) -> std::result::Result<SignedBatch, BatchError> {
    if secret.is_empty() {
        return Err(fail(InvalidBatch, "Supply a nonempty secret key in code.").into());
    }
    let value = serde_json::from_str(body).map_err(|_| fail(InvalidBatch, "Supply valid JSON."))?;
    validate(&value, true)?;
    sign_validated_body(body, secret)
}
fn sign_validated_body(body: &str, secret: &str) -> std::result::Result<SignedBatch, BatchError> {
    let signature = ed25519_dalek::SigningKey::from_bytes(&seed(secret)?)
        .sign(format!("{}{body}", names::EVENTS_DOMAIN).as_bytes());
    Ok(SignedBatch {
        body: body.into(),
        headers: BTreeMap::from([
            (
                names::EVENTS_KEY_ID.into(),
                wire::sha256_hex(secret.as_bytes()),
            ),
            (
                names::EVENTS_SIGNATURE.into(),
                wire::encode_base64url(&signature.to_bytes()),
            ),
            (names::CONTENT_TYPE.into(), names::JSON.into()),
        ]),
        path: names::EVENTS_PATH,
        method: names::EVENTS_METHOD,
    })
}
/// Flat property map. Values are checked against the scalar wire contract.
#[doc(hidden)]
pub type Properties = serde_json::Map<String, Value>;
/// A background product event associated with a customer.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ProductEventInput {
    /// Dotted event name.
    #[doc(hidden)]
    pub name: String,
    /// Customer subscriber ID.
    #[doc(hidden)]
    pub customer: String,
    /// Optional flat properties, omitted when absent.
    #[doc(hidden)]
    pub properties: Option<Properties>,
    /// Optional timestamp and retry key.
    #[doc(hidden)]
    pub options: TrackOptions,
}
fn event_values(inputs: &[ProductEventInput]) -> std::result::Result<Vec<Value>, BatchError> {
    if inputs.len() > PRODUCT_EVENT_BATCH_COUNT {
        return Err(fail(TooManyEvents, "Split into batches of at most 500 events.").into());
    }
    let mut factory = Factory::default();
    let mut events = Vec::new();
    for input in inputs {
        let mut event = factory.create(
            &input.name,
            input.properties.clone().map(Value::Object),
            input.options.clone(),
            None,
        )?;
        event[names::CUSTOMER] = json!(input.customer);
        events.push(event);
    }
    Ok(events)
}
/// A background cost statement associated with a customer.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ProductCostInput {
    /// Dotted category.
    #[doc(hidden)]
    pub category: String,
    /// Customer subscriber ID.
    #[doc(hidden)]
    pub customer: String,
    /// Optional request association.
    #[doc(hidden)]
    pub request_id: Option<String>,
    /// Cost fields and retry key.
    #[doc(hidden)]
    pub options: crate::costs::CostOptions,
}
/// Signing options for events and optional cost statements.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SignOptions<'a> {
    /// Secret signing key, supplied in code.
    #[doc(hidden)]
    pub secret_key: &'a str,
    /// Epoch milliseconds; defaults to the current time.
    #[doc(hidden)]
    pub now: Option<u64>,
    /// Absent omits costs; an empty slice includes an empty costs array.
    #[doc(hidden)]
    pub costs: Option<&'a [ProductCostInput]>,
}
/// Signs events and cost statements together, using the existing batch endpoint.
/// Pass `None` to omit the cost version and array, or `Some(&[])` for an empty cost array.
#[doc(hidden)]
pub fn sign(
    inputs: &[ProductEventInput],
    options: SignOptions<'_>,
) -> std::result::Result<SignedBatch, BatchError> {
    let SignOptions {
        costs,
        secret_key: secret,
        now,
    } = options;
    let events = event_values(inputs)?;
    let mut value = json!({names::EVENTS_VERSION_FIELD: names::EVENTS_VERSION, names::EVENTS: events, names::ISSUED_AT: now.unwrap_or_else(now_ms)});
    // Preserve the events-only signing preflight before inspecting any costs.
    if secret.is_empty() {
        return Err(fail(InvalidBatch, "Supply a nonempty secret key in code.").into());
    }
    validate(&value, true)?;
    let Some(costs) = costs else {
        let body = compact(&value).map_err(|_| fail(InvalidBatch, "Supply valid JSON."))?;
        return sign_validated_body(&body, secret);
    };
    if costs.len() > PRODUCT_COST_BATCH_COUNT {
        return Err(crate::costs::fail(
            crate::costs::ProductCostErrorCode::TooManyCosts,
            "Split into batches of at most 500 costs.",
        )
        .into());
    }
    let mut factory = Factory::default();
    let mut values = Vec::new();
    for input in costs {
        let mut cost = crate::costs::create(&input.category, input.options.clone(), || {
            factory.next_id().map_err(|e| {
                crate::costs::fail(
                    crate::costs::ProductCostErrorCode::InvalidCostId,
                    &e.message,
                )
            })
        })?;
        cost[names::CUSTOMER] = json!(input.customer);
        if let Some(id) = &input.request_id {
            cost[names::REQUEST_ID] = json!(id);
        }
        crate::costs::validate_cost(&cost, true)?;
        values.push(cost);
    }
    value[names::COSTS_VERSION_FIELD] = json!(names::COSTS_VERSION);
    value[names::COSTS] = json!(values);
    validate(&value, true)?;
    let costs = values
        .iter()
        .map(|cost| {
            ordered(
                cost,
                &[
                    names::ID,
                    names::CATEGORY,
                    names::PROVIDER,
                    names::MODEL,
                    names::QUANTITIES,
                    names::AMOUNT,
                    names::CURRENCY,
                    names::AT,
                    names::CUSTOMER,
                    names::REQUEST_ID,
                ],
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let events = value[names::EVENTS]
        .as_array()
        .ok_or_else(|| fail(InvalidBatch, "Expected events."))?
        .iter()
        .map(|e| {
            ordered(
                e,
                &[
                    names::ID,
                    names::NAME,
                    names::AT,
                    names::PROPERTIES,
                    names::CUSTOMER,
                ],
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(
        "{{\"{}\":1,\"{}\":[{}],\"{}\":{},\"{}\":1,\"{}\":[{}]}}",
        names::EVENTS_VERSION_FIELD,
        names::EVENTS,
        events,
        names::ISSUED_AT,
        value[names::ISSUED_AT],
        names::COSTS_VERSION_FIELD,
        names::COSTS,
        costs
    );
    sign_validated_body(&body, secret)
}
fn ordered(value: &Value, fields: &[&str]) -> String {
    // This list fixes historical byte order; remaining fields must survive too.
    let remaining = value
        .as_object()
        .into_iter()
        .flat_map(|object| object.keys())
        .map(String::as_str)
        .filter(|key| !fields.contains(key));
    let fields = fields
        .iter()
        .copied()
        .chain(remaining)
        .filter_map(|key| {
            value
                .get(key)
                .map(|v| format!("{}:{}", json!(key), compact(v).unwrap_or_default()))
        })
        .collect::<Vec<_>>();
    format!("{{{}}}", fields.join(","))
}
/// Validates the gateway's acceptance response.
#[doc(hidden)]
pub fn validate_response(value: &Value) -> Result<()> {
    exact(
        value,
        &[
            names::ACCEPTED,
            names::REJECTED,
            names::QUARANTINED,
            names::COSTS,
        ],
    )?;
    if let Some(costs) = value.get(names::COSTS) {
        exact(costs, &[names::ACCEPTED, names::REJECTED])?;
        time_valid(&costs[names::ACCEPTED])?;
        let rejected = costs[names::REJECTED]
            .as_array()
            .ok_or_else(|| fail(InvalidBatch, "Expected rejected costs array."))?;
        for item in rejected {
            exact(item, &[names::INDEX, names::CODE, names::MESSAGE])?;
            time_valid(&item[names::INDEX])?;
            if !item[names::MESSAGE].is_string()
                || crate::costs::ProductCostErrorCode::parse(
                    item[names::CODE].as_str().unwrap_or_default(),
                )
                .is_none()
            {
                return Err(fail(
                    InvalidBatch,
                    "Invalid cost rejection code or message.",
                ));
            }
        }
    }
    time_valid(&value[names::ACCEPTED])?;
    time_valid(&value[names::QUARANTINED])?;
    let rejected = value[names::REJECTED]
        .as_array()
        .ok_or_else(|| fail(InvalidBatch, "Expected rejection details."))?;
    for item in rejected {
        exact(item, &[names::INDEX, names::CODE, names::MESSAGE])?;
        time_valid(&item[names::INDEX])?;
        if !item[names::MESSAGE].is_string()
            || !crate::vocabulary::is_event_error(item[names::CODE].as_str().unwrap_or_default())
        {
            return Err(fail(InvalidBatch, "Invalid rejection code or message."));
        }
    }
    Ok(())
}
/// One rejected batch item.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct BatchRejection<C> {
    /// Index in the submitted array.
    #[doc(hidden)]
    pub index: u64,
    /// Stable validation code.
    #[doc(hidden)]
    pub code: C,
    /// Teaching message.
    #[doc(hidden)]
    pub message: String,
}
/// Acceptance counts for costs.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct CostBatchResponse {
    /// Number accepted.
    #[doc(hidden)]
    pub accepted: u64,
    /// Rejected costs.
    #[doc(hidden)]
    pub rejected: Vec<BatchRejection<crate::costs::ProductCostErrorCode>>,
}
/// Gateway acceptance response for a signed analytics batch.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct BatchResponse {
    /// Number of events accepted.
    #[doc(hidden)]
    pub accepted: u64,
    /// Rejected events.
    #[doc(hidden)]
    pub rejected: Vec<BatchRejection<ProductEventErrorCode>>,
    /// Number quarantined.
    #[doc(hidden)]
    pub quarantined: u64,
    /// Optional cost acceptance results.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[doc(hidden)]
    pub costs: Option<CostBatchResponse>,
}
/// POSTs an unchanged signed batch to the gateway URL supplied in code.
/// The deadline bounds the complete transport exchange, including the response body.
#[doc(hidden)]
pub async fn send(
    batch: &SignedBatch,
    gateway_url: &str,
    client: &impl crate::HttpClient,
    deadline: std::time::Duration,
) -> Result<BatchResponse> {
    if batch.path != names::EVENTS_PATH || batch.method != names::EVENTS_METHOD {
        return Err(fail(
            InvalidBatch,
            "Send the unchanged result of events::sign.",
        ));
    }
    let mut request = http::Request::builder()
        .method(batch.method.clone())
        .uri(format!(
            "{}{}",
            gateway_url.trim_end_matches('/'),
            batch.path
        ));
    for (name, value) in &batch.headers {
        request = request.header(name, value);
    }
    let request = request
        .body(bytes::Bytes::from(batch.body.clone()))
        .map_err(|_| fail(InvalidBatch, "Invalid gateway URL or signed headers."))?;
    let response = tokio::time::timeout(deadline, client.send(request))
        .await
        .map_err(|_| {
            fail(
                InvalidBatch,
                "Event delivery timed out; retry the same signed batch.",
            )
        })?
        .map_err(|_| {
            fail(
                InvalidBatch,
                "Event delivery failed; retry the same signed batch.",
            )
        })?;
    if response.status() != http::StatusCode::ACCEPTED {
        return Err(fail(
            InvalidBatch,
            "Expected HTTP 202; inspect the gateway response.",
        ));
    }
    let result = serde_json::from_slice(response.body())
        .map_err(|_| fail(InvalidBatch, "Invalid acceptance JSON."))?;
    validate_response(&result)?;
    serde_json::from_value(result).map_err(|_| fail(InvalidBatch, "Invalid acceptance JSON."))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    fn input(value: Value) -> ProductEventInput {
        ProductEventInput {
            name: value["name"].as_str().unwrap_or_default().into(),
            customer: value["customer"].as_str().unwrap_or_default().into(),
            properties: value.get("properties").and_then(Value::as_object).cloned(),
            options: TrackOptions {
                at: value
                    .get("at")
                    .and_then(Value::as_u64)
                    .map(|at| UNIX_EPOCH + std::time::Duration::from_millis(at)),
                dedupe_key: value
                    .get("dedupe_key")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            },
        }
    }
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/data/product-events.json")).unwrap()
    }
    #[test]
    fn ordering_does_not_filter_optional_fields() {
        let event = json!({names::ID: "id", names::NAME: "job.done", names::AT: 42, names::PROPERTIES: {"ok": true}});
        let body = ordered(&event, &[names::ID, names::NAME]);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), event);
    }
    #[test]
    fn exact_body_integer_spellings_preserve_bytes_and_errors() {
        for field in [names::ISSUED_AT, names::AT] {
            for spelling in ["1700000000000.0", "1.7e12", "-0.0"] {
                let mut value = json!({
                    (names::EVENTS_VERSION_FIELD): names::EVENTS_VERSION,
                    (names::ISSUED_AT): 0,
                    (names::EVENTS): [{
                        (names::ID): "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                        (names::NAME): "ok",
                        (names::CUSTOMER): "sub_1"
                    }]
                });
                if field == names::ISSUED_AT {
                    value[field] = json!("timestamp");
                } else {
                    value[names::EVENTS][0][field] = json!("timestamp");
                }
                let body = value.to_string().replace("\"timestamp\"", spelling);
                let signed = sign_body(&body, "secret").unwrap();
                assert_eq!(signed.body, body);
            }
        }
        for spelling in [
            "1700000000000.5",
            "9007199254740992",
            "-1",
            "true",
            "null",
            "\"1\"",
        ] {
            let value = json!({
                (names::EVENTS_VERSION_FIELD): names::EVENTS_VERSION,
                (names::ISSUED_AT): "timestamp",
                (names::EVENTS): []
            });
            let body = value.to_string().replace("\"timestamp\"", spelling);
            let BatchError::Event(error) = sign_body(&body, "secret").unwrap_err() else {
                panic!("expected event error");
            };
            assert_eq!(error.code, InvalidEventTime, "{spelling}");
        }
    }
    #[test]
    fn exact_body_cost_integer_spellings_preserve_bytes_and_errors() {
        for spelling in ["1.0", "1e0", "1700000000000.0", "1.7e12"] {
            let value = json!({
                (names::EVENTS_VERSION_FIELD): names::EVENTS_VERSION,
                (names::ISSUED_AT): 0,
                (names::EVENTS): [],
                (names::COSTS_VERSION_FIELD): names::COSTS_VERSION,
                (names::COSTS): [{
                    (names::ID): "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                    (names::CATEGORY): "inference.tokens",
                    (names::CUSTOMER): "sub_1",
                    (names::AMOUNT): "1",
                    (names::CURRENCY): "USD",
                    (names::AT): "timestamp"
                }]
            });
            let body = value.to_string().replace("\"timestamp\"", spelling);
            assert_eq!(sign_body(&body, "secret").unwrap().body, body);
            for invalid in ["1.5", "9007199254740992", "-1", "true", "null", "\"1\""] {
                let body = value.to_string().replace("\"timestamp\"", invalid);
                let BatchError::Cost(error) = sign_body(&body, "secret").unwrap_err() else {
                    panic!("expected cost error");
                };
                assert_eq!(
                    error.code,
                    ProductCostErrorCode::InvalidCostTime,
                    "{invalid}"
                );
            }
        }
    }
    #[test]
    fn javascript_number_serialization_vectors() {
        for case in vectors()["numberSerialization"].as_array().unwrap() {
            let value: Value = serde_json::from_str(case["input"].as_str().unwrap()).unwrap();
            assert_eq!(
                compact(&value).unwrap(),
                case["expected"].as_str().unwrap(),
                "{}",
                case["input"]
            );
        }
    }
    #[test]
    fn generated_batches_use_javascript_numbers() {
        let signed = sign(&[input(json!({"name":"ok", "customer":"sub_1", "properties":{"integral":1.0,"small":1e-7,"large":1e21,"zero":-0.0}}))], SignOptions { secret_key: "secret", now: Some(42), costs: None }).unwrap();
        assert!(signed.body.contains("\"integral\":1,"));
        assert!(signed.body.contains("\"small\":1e-7"));
        assert!(signed.body.contains("\"large\":1e+21"));
        assert!(signed.body.contains("\"zero\":0"));
        let signed = sign(
            &[],
            SignOptions {
                costs: Some(&[ProductCostInput {
                    customer: "sub_1".into(),
                    category: "a".into(),
                    options: crate::costs::CostOptions::default().quantity("tiny", 1e-7),
                    request_id: None,
                }]),
                secret_key: "secret",
                now: Some(42),
            },
        )
        .unwrap();
        assert!(signed.body.contains("\"tiny\":1e-7"));
    }
    #[test]
    fn all_contract_cases() {
        for case in vectors()["cases"].as_array().unwrap() {
            let result = match case["schema"].as_str().unwrap() {
                "report" => validate(&case["input"], false),
                "batch" => validate(&case["input"], true),
                "response" => validate_response(&case["input"]).map_err(BatchError::from),
                schema => panic!("unknown schema {schema}"),
            };
            assert_eq!(
                result.is_ok(),
                case["valid"].as_bool().unwrap(),
                "{}: {result:?}",
                case["name"]
            );
            if let Some(bytes) = case["expectedBytes"].as_u64() {
                let input = &case["input"];
                // A report case counts the bytes of its events alone.
                let size = if case["schema"] == "report" {
                    compact(&input["events"]).unwrap().len()
                } else {
                    compact(input).unwrap().len()
                };
                assert_eq!(size as u64, bytes, "{}", case["name"]);
            }
        }
    }
    #[test]
    fn all_id_derivation_vectors() {
        for case in vectors()["idDerivation"].as_array().unwrap() {
            assert_eq!(
                derive_product_event_id(
                    case["name"].as_str().unwrap(),
                    case["dedupeKey"].as_str().unwrap()
                )
                .unwrap(),
                case["expectedId"]
            );
        }
    }
    #[test]
    fn all_signed_batch_vectors() {
        for case in vectors()["signedBatches"].as_array().unwrap() {
            let signed = sign_body(
                case["bodyUtf8"].as_str().unwrap(),
                case["secret"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(json!(signed.headers), case["expectedHeaders"]);
            assert_eq!(signed.body, case["bodyUtf8"]);
        }
    }
    #[test]
    fn all_key_derivation_vectors() {
        let data: Value =
            serde_json::from_str(include_str!("../tests/data/key-derivation.json")).unwrap();
        for case in data["vectors"].as_array().unwrap() {
            let derived = seed(case["secret"].as_str().unwrap()).unwrap();
            let hex: String = derived.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, case["usageSigningSeed"]);
            assert_eq!(
                crate::signing::issue::public_key(&derived),
                case["usageSigningPublicKey"]
            );
        }
    }
    #[test]
    fn all_header_encoding_vectors() {
        let vectors = vectors();
        let encoding = &vectors["headerEncoding"];
        for payload in encoding["payloads"].as_array().unwrap() {
            let body = ascii_json(&payload.to_string());
            assert!(body.bytes().all(|b| b <= 0x7e));
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), *payload);
        }
    }
    #[test]
    fn all_cost_header_encoding_vectors() {
        let data: Value =
            serde_json::from_str(include_str!("../tests/data/product-costs.json")).unwrap();
        let encoding = &data["headerEncoding"];
        for payload in encoding["payloads"].as_array().unwrap() {
            let body = ascii_json(&payload.to_string());
            assert!(body.is_ascii());
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), *payload);
        }
    }
    #[test]
    fn native_ulids_are_monotonic_and_options_are_validated() {
        let mut factory = Factory::default();
        let mut previous = String::new();
        for _ in 0..1000 {
            let event = factory
                .create("report.exported", None, TrackOptions::default(), None)
                .unwrap();
            let id = event["id"].as_str().unwrap();
            assert!(id > previous.as_str());
            previous = id.into();
        }
        let second = std::time::Duration::from_secs(1);
        // Before 1970, and past the largest whole number every SDK can send.
        for at in [
            UNIX_EPOCH - second,
            UNIX_EPOCH + std::time::Duration::from_millis(1 << 53),
        ] {
            assert_eq!(
                factory
                    .create("ok", None, TrackOptions::new().at(at), None)
                    .unwrap_err()
                    .code,
                InvalidEventTime
            );
        }
        let event = factory
            .create(
                "ok",
                None,
                TrackOptions::new().at(UNIX_EPOCH + second),
                None,
            )
            .unwrap();
        assert_eq!(event["at"], 1000);
        assert_eq!(
            factory
                .create(
                    "ok",
                    Some(json!({"x": null})),
                    TrackOptions::default(),
                    None
                )
                .unwrap_err()
                .code,
            InvalidEventProperty
        );
    }
    #[tokio::test]
    async fn send_posts_exact_signed_bytes_and_checks_acceptance() {
        struct Http {
            batch: SignedBatch,
            status: u16,
            response: Value,
        }
        impl crate::HttpClient for Http {
            fn send(
                &self,
                request: http::Request<bytes::Bytes>,
            ) -> crate::BoxFuture<
                '_,
                std::result::Result<http::Response<bytes::Bytes>, crate::BoxError>,
            > {
                assert_eq!(request.method(), names::EVENTS_METHOD);
                assert_eq!(request.uri(), "https://gateway.example/v1/events");
                assert_eq!(request.body().as_ref(), self.batch.body.as_bytes());
                for (key, value) in &self.batch.headers {
                    assert_eq!(request.headers().get(key).unwrap().to_str().unwrap(), value);
                }
                Box::pin(async move {
                    Ok(http::Response::builder()
                        .status(self.status)
                        .body(bytes::Bytes::from(self.response.to_string()))
                        .unwrap())
                })
            }
        }
        let batch = sign(
            &[input(json!({"name":"ok", "customer":"sub_1"}))],
            SignOptions {
                secret_key: "test-secret",
                now: Some(42),
                costs: None,
            },
        )
        .unwrap();
        let response = json!({"accepted":1,"rejected":[],"quarantined":0});
        let client = Http {
            batch: batch.clone(),
            status: 202,
            response: response.clone(),
        };
        assert_eq!(
            send(
                &batch,
                "https://gateway.example/",
                &client,
                std::time::Duration::from_secs(1)
            )
            .await
            .map(|response| serde_json::to_value(response).unwrap())
            .unwrap(),
            response
        );
        let client = Http {
            batch: batch.clone(),
            status: 200,
            response: response.clone(),
        };
        assert_eq!(
            send(
                &batch,
                "https://gateway.example",
                &client,
                std::time::Duration::from_secs(1)
            )
            .await
            .unwrap_err()
            .code,
            InvalidBatch
        );
        let client = Http {
            batch: batch.clone(),
            status: 202,
            response: json!({"accepted":1}),
        };
        assert_eq!(
            send(
                &batch,
                "https://gateway.example",
                &client,
                std::time::Duration::from_secs(1)
            )
            .await
            .unwrap_err()
            .code,
            InvalidEventTime
        );
        let mut changed = batch.clone();
        changed.path = "/other";
        assert_eq!(
            send(
                &changed,
                "https://gateway.example",
                &client,
                std::time::Duration::from_secs(1)
            )
            .await
            .unwrap_err()
            .code,
            InvalidBatch
        );
    }

    #[tokio::test]
    async fn send_bounds_stalled_custom_transport() {
        struct Stalled;
        impl crate::HttpClient for Stalled {
            fn send(
                &self,
                _: http::Request<bytes::Bytes>,
            ) -> crate::BoxFuture<
                '_,
                std::result::Result<http::Response<bytes::Bytes>, crate::BoxError>,
            > {
                Box::pin(std::future::pending())
            }
        }
        let batch = sign(
            &[],
            SignOptions {
                secret_key: "test-secret",
                now: Some(42),
                costs: None,
            },
        )
        .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            send(
                &batch,
                "https://gateway.example",
                &Stalled,
                std::time::Duration::from_millis(10),
            ),
        )
        .await
        .expect("analytics transport exceeded its deadline");
        let error = result.unwrap_err();
        assert_eq!(error.code, InvalidBatch);
        assert_eq!(
            error.message,
            "Event delivery timed out; retry the same signed batch."
        );
    }

    #[test]
    fn signing_inputs_and_limits() {
        let input = input(
            json!({"name":"report.exported","customer":"sub_1","dedupe_key":"retry","properties":{"a":true}}),
        );
        let batch = sign(
            &[input.clone(), input.clone()],
            SignOptions {
                secret_key: "secret",
                now: Some(42),
                costs: None,
            },
        )
        .unwrap();
        let body: Value = serde_json::from_str(&batch.body).unwrap();
        assert_eq!(body["events"][0]["id"], body["events"][1]["id"]);
        assert_eq!(body["issuedAt"], 42);
        assert!(!batch.headers.values().any(|v| v == "secret"));
        assert!(sign(
            &vec![input.clone(); 500],
            SignOptions {
                secret_key: "secret",
                now: Some(42),
                costs: None
            }
        )
        .is_ok());
        assert_eq!(
            sign(
                &vec![input; 501],
                SignOptions {
                    secret_key: "secret",
                    now: Some(42),
                    costs: None
                }
            )
            .unwrap_err()
            .to_string(),
            fail(TooManyEvents, "Split into batches of at most 500 events.").to_string()
        );
        assert_eq!(
            sign(
                &[self::input(json!({"name":"ok"}))],
                SignOptions {
                    secret_key: "secret",
                    now: Some(42),
                    costs: None
                }
            )
            .unwrap_err()
            .to_string()
            .split(':')
            .next()
            .unwrap(),
            MissingCustomer.as_str()
        );
    }
}
