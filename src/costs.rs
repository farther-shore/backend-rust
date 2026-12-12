//! Cost statements for unit economics. Amounts retain their reported currency.
#[doc(hidden)]
pub use crate::vocabulary::ProductCostErrorCode;
use crate::vocabulary::*;
use crate::{analytics_id, names};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use ProductCostErrorCode::*;
/// Named finite, nonnegative quantities, sorted by code point on the wire.
#[doc(hidden)]
pub type Quantities = BTreeMap<String, f64>;
/// Optional cost dimensions, exact amount, timestamp and retry deduplication key.
#[derive(Clone, Debug, Default)]
#[doc(hidden)]
pub struct CostOptions {
    /// Builder-selected provider label.
    #[doc(hidden)]
    pub provider: Option<String>,
    /// Builder-selected model label.
    #[doc(hidden)]
    pub model: Option<String>,
    /// One to four named quantities.
    #[doc(hidden)]
    pub quantities: Option<Quantities>,
    /// Exact nonnegative decimal, at most six fractional digits.
    #[doc(hidden)]
    pub amount: Option<String>,
    /// Three uppercase letters, required exactly with amount.
    #[doc(hidden)]
    pub currency: Option<String>,
    /// Epoch milliseconds.
    #[doc(hidden)]
    pub at: Option<u64>,
    /// Reuse with the category for retries.
    #[doc(hidden)]
    pub dedupe_key: Option<String>,
}
impl CostOptions {
    /// Sets a provider label.
    #[must_use]
    #[doc(hidden)]
    pub fn provider(mut self, value: impl Into<String>) -> Self {
        self.provider = Some(value.into());
        self
    }
    /// Sets a model label.
    #[must_use]
    #[doc(hidden)]
    pub fn model(mut self, value: impl Into<String>) -> Self {
        self.model = Some(value.into());
        self
    }
    /// Adds a named quantity; validation occurs when recording.
    #[must_use]
    #[doc(hidden)]
    pub fn quantity(mut self, name: impl Into<String>, value: f64) -> Self {
        self.quantities
            .get_or_insert_with(BTreeMap::new)
            .insert(name.into(), value);
        self
    }
    /// Sets all quantities.
    #[must_use]
    #[doc(hidden)]
    pub fn quantities(mut self, value: Quantities) -> Self {
        self.quantities = Some(value);
        self
    }
    /// Sets an exact amount and its currency.
    #[must_use]
    #[doc(hidden)]
    pub fn amount(mut self, value: impl Into<String>, currency: impl Into<String>) -> Self {
        self.amount = Some(value.into());
        self.currency = Some(currency.into());
        self
    }
    /// Sets epoch milliseconds.
    #[must_use]
    #[doc(hidden)]
    pub fn at(mut self, value: u64) -> Self {
        self.at = Some(value);
        self
    }
    /// Sets the retry deduplication key.
    #[must_use]
    #[doc(hidden)]
    pub fn dedupe_key(mut self, value: impl Into<String>) -> Self {
        self.dedupe_key = Some(value.into());
        self
    }
}
/// A typed cost error with a teaching message.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ProductCostError {
    /// Stable contract code.
    #[doc(hidden)]
    pub code: ProductCostErrorCode,
    /// How to correct the input.
    #[doc(hidden)]
    pub message: String,
}
impl fmt::Display for ProductCostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for ProductCostError {}
type Result<T> = std::result::Result<T, ProductCostError>;
pub(crate) fn fail(code: ProductCostErrorCode, message: &str) -> ProductCostError {
    ProductCostError {
        code,
        message: message.into(),
    }
}
pub(crate) fn trimmed(value: &str) -> &str {
    value.trim_matches(|c| matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'))
}
// JSON numbers use the platform's binary64 value, regardless of their spelling.
pub(crate) fn json_safe_integer(value: &Value) -> Option<u64> {
    let number = value.as_f64()?;
    if !number.is_finite()
        || number.fract() != 0.0
        || !(0.0..=9_007_199_254_740_991.0).contains(&number)
    {
        return None;
    }
    Some(number as u64)
}
fn key_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= PRODUCT_COST_QUANTITY_KEY_CHARS
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
fn category_valid(name: &str) -> Result<()> {
    if name.len() > PRODUCT_COST_CATEGORY_CHARS || !name.split('.').all(key_valid) {
        return Err(fail(InvalidCostCategory, "Cost category must use lowercase dotted segments, at most 64 UTF-16 characters; for example inference.tokens."));
    }
    Ok(())
}
/// Converts a decimal to integer micros exactly, rejecting syntax and unsafe integers.
#[doc(hidden)]
pub fn cost_amount_micros(amount: &str) -> Result<u64> {
    let invalid = || {
        fail(InvalidCostAmount, "Cost amount must be a nonnegative decimal string with at most six fractional digits; micros must fit in a safe integer. Split larger costs.")
    };
    let (whole, fraction) = amount.split_once('.').unwrap_or((amount, ""));
    if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || (amount.contains('.') && fraction.is_empty())
        || fraction.len() > 6
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let whole: u64 = whole.parse().map_err(|_| invalid())?;
    let fraction: u64 = format!("{fraction:0<6}").parse().map_err(|_| invalid())?;
    whole
        .checked_mul(1_000_000)
        .and_then(|n| n.checked_add(fraction))
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or_else(invalid)
}
/// Derives an ID using the cost domain and exact Unicode input.
#[doc(hidden)]
pub fn derive_product_cost_id(category: &str, key: &str) -> Result<String> {
    category_valid(category)?;
    Ok(analytics_id::derive(names::COST_ID_DOMAIN, category, key))
}
/// Declared pricing basis; sorted names identify quantity slots.
#[doc(hidden)]
pub fn cost_pricing_basis(amount: Option<&str>, quantities: Option<&Quantities>) -> String {
    let mut parts = Vec::new();
    if amount.is_some() {
        parts.push(crate::vocabulary::COST_PRICING_REPORTED.to_owned());
    }
    if let Some(q) = quantities {
        parts.push(format!(
            "{}{}",
            names::QUANTITIES_BASIS,
            q.keys().cloned().collect::<Vec<_>>().join(",")
        ));
    }
    parts.join(";")
}
/// Sorted quantities padded to four nullable slots.
#[doc(hidden)]
pub fn cost_quantity_slots(
    quantities: Option<&Quantities>,
) -> [Option<f64>; PRODUCT_COST_QUANTITY_COUNT] {
    let mut slots = [None; PRODUCT_COST_QUANTITY_COUNT];
    if let Some(q) = quantities {
        for (slot, value) in slots.iter_mut().zip(q.values()) {
            *slot = Some(*value);
        }
    }
    slots
}
pub(crate) fn exact_fields(value: &Value, allowed: &[&str]) -> Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| fail(InvalidBatch, "Each cost must be an object."))?;
    if object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(fail(InvalidBatch, "Use only the documented cost fields."));
    }
    Ok(())
}
/// Validates one cost against the shared contract.
#[doc(hidden)]
pub fn validate_cost(value: &Value, batch: bool) -> Result<()> {
    let mut keys = vec![
        names::ID,
        names::CATEGORY,
        names::PROVIDER,
        names::MODEL,
        names::QUANTITIES,
        names::AMOUNT,
        names::CURRENCY,
        names::AT,
    ];
    if batch {
        keys.extend([names::CUSTOMER, names::REQUEST_ID]);
    }
    exact_fields(value, &keys)?;
    let id = value[names::ID].as_str().unwrap_or_default();
    if id.len() != 26
        || !id
            .as_bytes()
            .first()
            .is_some_and(|b| (b'0'..=b'7').contains(b))
        || !id.bytes().all(|b| names::EVENT_BASE32.contains(&b))
    {
        return Err(fail(
            InvalidCostId,
            "Cost id must have ULID shape; use cost() or events::sign to generate it.",
        ));
    }
    category_valid(value[names::CATEGORY].as_str().unwrap_or_default())?;
    for key in [names::PROVIDER, names::MODEL] {
        if let Some(v) = value.get(key) {
            if !v.as_str().is_some_and(|s| {
                !s.is_empty()
                    && trimmed(s) == s
                    && s.encode_utf16().count()
                        <= if key == names::PROVIDER {
                            PRODUCT_COST_PROVIDER_CHARS
                        } else {
                            PRODUCT_COST_MODEL_CHARS
                        }
            }) {
                return Err(fail(InvalidBatch, "Cost provider and model must be nonempty trimmed strings, at most 128 UTF-16 characters."));
            }
        }
    }
    if let Some(at) = value.get(names::AT) {
        if json_safe_integer(at).is_none() {
            return Err(fail(
                InvalidCostTime,
                "Cost time must be a nonnegative safe integer in epoch milliseconds.",
            ));
        }
    }
    validate_economics(value)?;
    if batch
        && !value[names::CUSTOMER]
            .as_str()
            .is_some_and(|s| !s.is_empty() && trimmed(s) == s)
    {
        return Err(fail(
            MissingCustomer,
            "Batch costs require a nonempty trimmed customer subscriber ID.",
        ));
    }
    if batch {
        if let Some(id) = value.get(names::REQUEST_ID) {
            if id
                .as_str()
                .is_none_or(|s| s.encode_utf16().count() > PRODUCT_COST_REQUEST_ID_CHARS)
            {
                return Err(fail(
                    InvalidBatch,
                    "Cost requestId must be a string of at most 128 UTF-16 characters.",
                ));
            }
        }
    }
    Ok(())
}
fn validate_economics(value: &Value) -> Result<()> {
    if let Some(q) = value.get(names::QUANTITIES) {
        let q = q
            .as_object()
            .filter(|q| !q.is_empty() && q.len() <= PRODUCT_COST_QUANTITY_COUNT)
            .ok_or_else(|| {
                fail(
                    InvalidCostQuantity,
                    "Supply one to four named cost quantities.",
                )
            })?;
        if q.iter()
            .any(|(k, v)| !key_valid(k) || !v.as_f64().is_some_and(|v| v.is_finite() && v >= 0.0))
        {
            return Err(fail(
                InvalidCostQuantity,
                "Cost quantities require lowercase snake_case keys and finite nonnegative values.",
            ));
        }
    }
    if let Some(amount) = value.get(names::AMOUNT) {
        cost_amount_micros(
            amount
                .as_str()
                .ok_or_else(|| fail(InvalidCostAmount, "Cost amount must be a decimal string."))?,
        )?;
    }
    if value.get(names::AMOUNT).is_some() != value.get(names::CURRENCY).is_some()
        || value.get(names::CURRENCY).is_some_and(|v| {
            !v.as_str()
                .is_some_and(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase()))
        })
    {
        return Err(fail(
            InvalidCostCurrency,
            "Supply a three-letter uppercase currency exactly when supplying an amount.",
        ));
    }
    if value.get(names::AMOUNT).is_none() && value.get(names::QUANTITIES).is_none() {
        return Err(fail(
            InvalidCostQuantity,
            "Supply quantities, an amount with currency, or both.",
        ));
    }
    Ok(())
}
/// Validates a versioned in-band costs envelope.
#[doc(hidden)]
pub fn validate(value: &Value) -> Result<()> {
    exact_fields(value, &[names::COSTS_VERSION_FIELD, names::COSTS])?;
    validate_array(value, false)?;
    if crate::analytics_json::compact(&value[names::COSTS])
        .unwrap_or_default()
        .len()
        > PRODUCT_COST_IN_BAND_BYTES
    {
        return Err(fail(CostsTooLarge, "Response costs exceed 4096 serialized UTF-8 bytes; send a separate signed batch instead."));
    }
    Ok(())
}
pub(crate) fn validate_array(value: &Value, batch: bool) -> Result<()> {
    if json_safe_integer(&value[names::COSTS_VERSION_FIELD])
        != Some(u64::from(names::COSTS_VERSION))
    {
        return Err(fail(InvalidBatch, "Use costsVersion 1."));
    }
    let costs = value[names::COSTS]
        .as_array()
        .ok_or_else(|| fail(InvalidBatch, "Supply a costs array."))?;
    let limit = if batch {
        PRODUCT_COST_BATCH_COUNT
    } else {
        PRODUCT_COST_IN_BAND_COUNT
    };
    if costs.len() > limit {
        return Err(fail(TooManyCosts, "At most 20 response costs or 500 batch costs are allowed; split costs into smaller signed batches."));
    }
    for cost in costs {
        validate_cost(cost, batch)?;
    }
    Ok(())
}
pub(crate) fn create(
    category: &str,
    options: CostOptions,
    random_id: impl FnOnce() -> Result<String>,
) -> Result<Value> {
    // Reject nonfinite numbers before serde can replace them with null.
    if options
        .quantities
        .as_ref()
        .is_some_and(|q| q.values().any(|v| !v.is_finite() || *v < 0.0))
    {
        return Err(fail(
            InvalidCostQuantity,
            "Cost quantities require finite nonnegative values.",
        ));
    }
    let mut value = json!({names::ID: "00000000000000000000000000", names::CATEGORY: category});
    for (key, item) in [
        (names::PROVIDER, options.provider),
        (names::MODEL, options.model),
        (names::AMOUNT, options.amount),
        (names::CURRENCY, options.currency),
    ] {
        if let Some(item) = item {
            value[key] = json!(item);
        }
    }
    if let Some(q) = options.quantities {
        value[names::QUANTITIES] = Value::Object(
            q.into_iter()
                .map(|(k, v)| {
                    let number = if v.fract() == 0.0 && v <= 9_007_199_254_740_991.0 {
                        json!(v as u64)
                    } else {
                        json!(v)
                    };
                    (k, number)
                })
                .collect(),
        );
    }
    if let Some(at) = options.at {
        value[names::AT] = json!(at);
    }
    validate_cost(&value, false)?;
    let id = if let Some(key) = options.dedupe_key {
        derive_product_cost_id(category, &key)?
    } else {
        random_id()?
    };
    value[names::ID] = json!(id);
    Ok(value)
}
