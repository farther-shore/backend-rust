use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use http::{HeaderName, HeaderValue};
use serde::Serialize;
use tokio::sync::watch;

use crate::error::Error;
use crate::names;
use crate::vocabulary::{ErrorCode, Transport};
use crate::wire;

const MEASUREMENTS_VERSION: u8 = 1;

/// The most measurements one request's usage may carry, on either transport.
/// The platform refuses a longer list whole, so it is refused here first.
const MAX_MEASUREMENTS: usize = 50;

fn check_measurement_count(count: usize) -> Result<(), ReportError> {
    if count > MAX_MEASUREMENTS {
        return Err(ReportError::invalid(
            ErrorCode::InvalidMeterValue,
            format!(
                "a request reports at most {MAX_MEASUREMENTS} measurements, not {count}: add values to fewer meters, or use the stream meter"
            ),
        ));
    }
    Ok(())
}
const MAX_UNITS_ENTRIES: usize = 16;
const UNITS_SCALE: usize = 9;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

// Names every JSON object carries in JavaScript; the platform refuses them as
// unit keys.
const RESERVED_UNIT_KEYS: [&str; 13] = [
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
    "prototype",
];

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One report of what a request used. Report measurements, never money:
/// values are observed facts such as tokens or rows, and the platform owns
/// what they cost.
///
/// ```
/// use farthershore_backend::Usage;
///
/// let usage = Usage::meter("model_usage")
///     .value("input_tokens", 1200)
///     .value("output_tokens", 300)
///     .dim("model", "fast");
/// # let _ = usage;
/// ```
///
/// Usage that reports only what the request consumed of the business's
/// usage unit carries no meter:
///
/// ```
/// use farthershore_backend::Usage;
///
/// let usage = Usage::default().units_consumed("credits", "7.5");
/// # let _ = usage;
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct Usage {
    meter: String,
    values: BTreeMap<String, u64>,
    dims: BTreeMap<String, String>,
    units_consumed: BTreeMap<String, String>,
}

impl Usage {
    /// Usage on a meter, by the meter's key as declared in the business, such
    /// as `"model_usage"`. Add at least one [`value`](Self::value).
    pub fn meter(key: impl Into<String>) -> Self {
        Self {
            meter: key.into(),
            ..Self::default()
        }
    }

    /// Adds an observed measure, such as `("input_tokens", 1200)`.
    pub fn value(mut self, measure: impl Into<String>, quantity: u64) -> Self {
        self.values.insert(measure.into(), quantity);
        self
    }

    /// Selects the catalog entry the values were produced under, such as
    /// `("model", "fast")`. Every measurement on one request shares one set.
    pub fn dim(mut self, dimension: impl Into<String>, value: impl Into<String>) -> Self {
        self.dims.insert(dimension.into(), value.into());
        self
    }

    /// Adds what the request consumed of the business's usage unit, as an
    /// exact decimal string such as `"7.5"`: alongside a measurement, or on
    /// its own from `Usage::default()` when the backend reports the route's
    /// cost.
    pub fn units_consumed(mut self, unit: impl Into<String>, amount: impl Into<String>) -> Self {
        self.units_consumed.insert(unit.into(), amount.into());
        self
    }

    fn units_only(&self) -> bool {
        !self.units_consumed.is_empty()
            && self.meter.is_empty()
            && self.values.is_empty()
            && self.dims.is_empty()
    }
}

impl IntoIterator for Usage {
    type Item = Usage;
    type IntoIter = std::iter::Once<Usage>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self)
    }
}

/// A report that was recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportResult {
    /// How the usage reached the platform.
    pub transport: Transport,
}

/// Why usage was not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportError {
    /// The usage itself is malformed. Nothing was sent.
    Invalid {
        /// `invalid_meter_key`, `invalid_meter_value` or
        /// `invalid_units_consumed`.
        code: ErrorCode,
        /// What is wrong with it.
        message: String,
    },
    /// The usage was well formed but could not be recorded.
    NotRecorded {
        /// The transport that was tried.
        transport: Transport,
        /// Why it failed.
        reason: String,
        /// The platform's own error code, when it refused the delivery.
        platform_code: Option<String>,
        /// The HTTP status the platform answered with, when it answered.
        status: Option<http::StatusCode>,
    },
}

impl ReportError {
    fn invalid(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Invalid {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn not_recorded(reason: impl Into<String>) -> Self {
        Self::NotRecorded {
            transport: Transport::PostStream,
            reason: reason.into(),
            platform_code: None,
            status: None,
        }
    }
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { code, message } => write!(f, "farthershore: {code}: {message}"),
            Self::NotRecorded { reason, .. } => {
                write!(f, "farthershore: usage not recorded: {reason}")
            }
        }
    }
}

impl std::error::Error for ReportError {}

/// Usage that could not be recorded becomes a 500 `internal_error`, so a
/// handler can use `?` on [`Context::report`](crate::Context::report). The
/// reason is kept in [`Error::message`] and as the error's source, and is
/// never sent to the caller.
impl From<ReportError> for Error {
    fn from(error: ReportError) -> Self {
        Error::new(ErrorCode::InternalError, error.to_string())
            .caused_by(std::sync::Arc::new(error))
    }
}

fn is_key(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_dim_value(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn is_unit_key(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !RESERVED_UNIT_KEYS.contains(&value)
}

/// Parses a decimal with at most 9 whole and 9 fractional digits into
/// billionths.
fn parse_units(value: &str) -> Option<u128> {
    let (whole, fraction) = match value.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (value, None),
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || whole.len() > 9 || (whole.len() > 1 && whole.starts_with('0')) {
        return None;
    }
    let fraction = match fraction {
        Some(fraction) if digits(fraction) && fraction.len() <= UNITS_SCALE => fraction,
        Some(_) => return None,
        None => "",
    };
    format!("{whole}{fraction:0<UNITS_SCALE$}").parse().ok()
}

fn format_units(total: u128) -> Option<String> {
    let scale = 10u128.pow(UNITS_SCALE as u32);
    let whole = total / scale;
    if whole >= scale {
        return None;
    }
    let fraction = format!("{:09}", total % scale);
    let fraction = fraction.trim_end_matches('0');
    Some(if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Measurement {
    pub meter: String,
    pub values: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub dims: BTreeMap<String, String>,
}

pub(crate) type Units = BTreeMap<String, String>;

fn validate_measurement(usage: &Usage) -> Result<Measurement, ReportError> {
    let key_error = |what: &str, key: &str| {
        ReportError::invalid(
            ErrorCode::InvalidMeterKey,
            format!(
                "{what} key {key:?} must be 1-64 lowercase alphanumeric characters or underscores"
            ),
        )
    };
    if !is_key(&usage.meter) {
        return Err(key_error("meter", &usage.meter));
    }
    if usage.values.is_empty() {
        return Err(ReportError::invalid(
            ErrorCode::InvalidMeterKey,
            "a report requires at least one measure: add one with Usage::value",
        ));
    }
    for (measure, value) in &usage.values {
        if !is_key(measure) {
            return Err(key_error("measure", measure));
        }
        if *value > MAX_SAFE_INTEGER {
            return Err(ReportError::invalid(
                ErrorCode::InvalidMeterValue,
                format!("value {measure:?} must be no larger than 2^53-1"),
            ));
        }
    }
    for (dimension, value) in &usage.dims {
        if !is_key(dimension) {
            return Err(key_error("dimension", dimension));
        }
        if !is_dim_value(value) {
            return Err(ReportError::invalid(
                ErrorCode::InvalidMeterKey,
                format!("dimension {dimension:?} must have a 1-128 character selector value"),
            ));
        }
    }
    Ok(Measurement {
        meter: usage.meter.clone(),
        values: usage.values.clone(),
        dims: usage.dims.clone(),
    })
}

fn units_error(message: impl Into<String>) -> ReportError {
    ReportError::invalid(ErrorCode::InvalidUnitsConsumed, message)
}

fn validate_units(units: &Units) -> Result<(), ReportError> {
    if units.len() > MAX_UNITS_ENTRIES {
        return Err(units_error(format!(
            "units_consumed may name at most {MAX_UNITS_ENTRIES} usage units"
        )));
    }
    for (key, value) in units {
        if !is_unit_key(key) {
            return Err(units_error(format!(
                "units_consumed key {key:?} must be a usage unit key (1-128 letters, digits, underscores or hyphens)"
            )));
        }
        if parse_units(value).is_none() {
            return Err(units_error(format!(
                "units_consumed[{key:?}] must be a non-negative decimal string with at most 9 whole and 9 fractional digits, such as \"12.5\""
            )));
        }
    }
    Ok(())
}

/// Adds validated unit maps exactly, in fixed-point arithmetic.
fn sum_units<'a>(all: impl IntoIterator<Item = &'a Units>) -> Result<Option<Units>, ReportError> {
    let mut totals: BTreeMap<&str, u128> = BTreeMap::new();
    for units in all {
        for (key, value) in units {
            *totals.entry(key).or_default() += parse_units(value).unwrap_or(0);
        }
    }
    if totals.is_empty() {
        return Ok(None);
    }
    if totals.len() > MAX_UNITS_ENTRIES {
        return Err(units_error(format!(
            "one request may report at most {MAX_UNITS_ENTRIES} usage units"
        )));
    }
    totals
        .into_iter()
        .map(|(key, total)| {
            format_units(total)
                .map(|text| (key.to_owned(), text))
                .ok_or_else(|| {
                    units_error(format!(
                        "units_consumed[{key:?}] total exceeds 9 whole digits"
                    ))
                })
        })
        .collect::<Result<Units, _>>()
        .map(Some)
}

pub(crate) fn meter_totals(measurements: &[Measurement]) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    for measurement in measurements {
        let total: &mut u64 = totals.entry(measurement.meter.clone()).or_default();
        for value in measurement.values.values() {
            *total = total.saturating_add(*value);
        }
    }
    totals
}

/// The `x-fs-metering` value. Field order is part of the documented format.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeaderPayload<'a> {
    method: String,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_dims_units: Option<BTreeMap<String, u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    measurements_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    measurements: Option<&'a [Measurement]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    units_consumed: Option<&'a Units>,
}

/// The post-stream delivery body.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PostStreamEvent<'a> {
    pub request_id: &'a str,
    pub subscription_id: &'a str,
    pub nonce: String,
    pub meters: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub units_consumed: Option<&'a Units>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurements_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurements: Option<&'a [Measurement]>,
}

impl<'a> PostStreamEvent<'a> {
    pub(crate) fn new(
        request_id: &'a str,
        subscription_id: &'a str,
        nonce: String,
        measurements: &'a [Measurement],
        units: Option<&'a Units>,
    ) -> Self {
        let measured = !measurements.is_empty();
        Self {
            request_id,
            subscription_id,
            nonce,
            meters: meter_totals(measurements),
            units_consumed: units,
            measurements_version: measured.then_some(MEASUREMENTS_VERSION),
            measurements: measured.then_some(measurements),
        }
    }
}

/// The response headers of one request, while they can still be changed.
///
/// Usage reported before the response starts is written here as signed
/// headers, with no network call. The framework integrations create one per
/// request; create one yourself only when integrating a framework that has no
/// integration:
///
/// 1. pass it to [`Client::verify_request`](crate::Client::verify_request);
/// 2. run the handler;
/// 3. call [`close`](Self::close) and add what it returns to the response.
#[derive(Clone, Debug, Default)]
pub struct ResponseLane(Arc<Mutex<Lane>>);

#[derive(Debug, Default)]
struct Lane {
    closed: bool,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl ResponseLane {
    /// A lane for a response that has not started.
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks the response as started and returns the headers to send with
    /// it. Usage reported afterwards is delivered with a separate call.
    #[must_use = "the headers carry the usage and must be added to the response"]
    pub fn close(&self) -> Vec<(HeaderName, HeaderValue)> {
        let mut lane = lock(&self.0);
        lane.closed = true;
        std::mem::take(&mut lane.headers)
    }

    /// Closes the lane. Returns `false` when it was already closed, which
    /// means the response's headers were handed over to be sent.
    fn close_unsent(&self) -> bool {
        let mut lane = lock(&self.0);
        let was_open = !lane.closed;
        lane.closed = true;
        lane.headers.clear();
        was_open
    }

    /// Whether the response has not started yet.
    pub fn is_open(&self) -> bool {
        !lock(&self.0).closed
    }

    fn set(&self, headers: [(&'static str, &str); 3]) -> bool {
        let Ok(values) = headers
            .iter()
            .map(|(_, value)| HeaderValue::from_str(value))
            .collect::<Result<Vec<_>, _>>()
        else {
            return false;
        };
        let mut lane = lock(&self.0);
        if lane.closed {
            return false;
        }
        lane.headers = headers
            .iter()
            .zip(values)
            .map(|((name, _), value)| (HeaderName::from_static(name), value))
            .collect();
        true
    }
}

/// A boxed, sendable future: what [`HttpClient`](crate::HttpClient),
/// [`NonceStore`](crate::NonceStore) and
/// [`WebhookStore`](crate::webhooks::WebhookStore) methods return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub(crate) type Deliver = Box<
    dyn Fn(Vec<Measurement>, Option<Units>) -> BoxFuture<'static, Result<(), ReportError>>
        + Send
        + Sync,
>;

/// Carries one request's usage to the platform. A request uses exactly one
/// transport: response headers while they are still open, otherwise a single
/// post-stream delivery.
pub(crate) struct Reporter {
    pub secret_key: String,
    pub method: String,
    pub path: String,
    pub lane: Option<ResponseLane>,
    pub deliver: Deliver,
    state: Mutex<ReporterState>,
}

#[derive(Default)]
struct ReporterState {
    stamped: Vec<Measurement>,
    stamped_units: Option<Units>,
    // Usage that was stamped onto headers nobody sent. It is delivered after
    // the stream instead, with whatever is reported next.
    abandoned: Vec<Measurement>,
    abandoned_units: Option<Units>,
    delivered: bool,
}

impl Reporter {
    pub(crate) fn new(
        secret_key: String,
        method: String,
        path: String,
        lane: Option<ResponseLane>,
        deliver: Deliver,
    ) -> Self {
        Self {
            secret_key,
            method,
            path,
            lane,
            deliver,
            state: Mutex::default(),
        }
    }

    pub(crate) fn headers_open(&self) -> bool {
        self.lane.as_ref().is_some_and(ResponseLane::is_open)
    }

    pub(crate) async fn report(&self, usage: Vec<Usage>) -> Result<ReportResult, ReportError> {
        if usage.is_empty() {
            return Err(ReportError::invalid(
                ErrorCode::InvalidMeterKey,
                "report needs at least one Usage",
            ));
        }
        let mut measurements: Vec<Measurement> = Vec::new();
        let mut unit_maps = Vec::new();
        for entry in &usage {
            if !entry.units_consumed.is_empty() {
                validate_units(&entry.units_consumed)?;
                unit_maps.push(&entry.units_consumed);
            }
            if entry.units_only() {
                continue;
            }
            let measurement = validate_measurement(entry)?;
            if measurements
                .first()
                .is_some_and(|first| first.dims != measurement.dims)
            {
                return Err(ReportError::invalid(
                    ErrorCode::InvalidMeterValue,
                    "one report carries one set of dims: report each set on its own request",
                ));
            }
            measurements.push(measurement);
        }
        let mut units = sum_units(unit_maps)?;

        {
            let mut state = lock(&self.state);
            if self.stamp(&mut state, &measurements, units.as_ref())? {
                return Ok(ReportResult {
                    transport: Transport::ResponseHeaders,
                });
            }
            if state.delivered {
                return Err(ReportError::not_recorded(
                    "this request already delivered its usage after the response started; pass every Usage to one report call, or use the stream meter",
                ));
            }
            if !state.stamped.is_empty() || state.stamped_units.is_some() {
                return Err(ReportError::not_recorded(
                    "this request already reported on the response headers; report all of a request's usage before the response starts",
                ));
            }
            // Nothing is taken out of the state until the merged usage is
            // known to be valid, so a failure here loses nothing.
            check_measurement_count(state.abandoned.len() + measurements.len())?;
            units = sum_units(state.abandoned_units.iter().chain(units.iter()))?;
            state.delivered = true;
            state.abandoned_units = None;
            let mut all = std::mem::take(&mut state.abandoned);
            all.append(&mut measurements);
            measurements = all;
        }

        (self.deliver)(measurements, units).await?;
        Ok(ReportResult {
            transport: Transport::PostStream,
        })
    }

    /// Called when the response headers were never sent: the handler failed,
    /// or the caller went away first. Usage already stamped onto them moves
    /// to the post-stream delivery, and nothing more is stamped.
    pub(crate) fn abandon_headers(&self) {
        let mut state = lock(&self.state);
        // A lane that is already closed handed its headers over: that usage
        // went out with the response and must not be delivered again.
        if !self.lane.as_ref().is_some_and(ResponseLane::close_unsent) {
            return;
        }
        let mut stamped = std::mem::take(&mut state.stamped);
        state.abandoned.append(&mut stamped);
        if let Some(units) = state.stamped_units.take() {
            state.abandoned_units = Some(units);
        }
    }

    /// Whether usage is waiting for [`deliver_abandoned`](Self::deliver_abandoned).
    pub(crate) fn has_abandoned(&self) -> bool {
        let state = lock(&self.state);
        !state.delivered && (!state.abandoned.is_empty() || state.abandoned_units.is_some())
    }

    /// Delivers abandoned usage that no later report carried.
    pub(crate) async fn deliver_abandoned(&self) -> Result<(), ReportError> {
        let (measurements, units) = {
            let mut state = lock(&self.state);
            if state.delivered || (state.abandoned.is_empty() && state.abandoned_units.is_none()) {
                return Ok(());
            }
            state.delivered = true;
            (
                std::mem::take(&mut state.abandoned),
                state.abandoned_units.take(),
            )
        };
        (self.deliver)(measurements, units).await
    }

    /// Writes the request's whole usage so far onto the response headers.
    /// Returns `false` when the headers can no longer carry it.
    fn stamp(
        &self,
        state: &mut ReporterState,
        measurements: &[Measurement],
        units: Option<&Units>,
    ) -> Result<bool, ReportError> {
        let Some(lane) = &self.lane else {
            return Ok(false);
        };
        if state.delivered || self.secret_key.is_empty() {
            return Ok(false);
        }
        if let Some(first) = state.stamped.first() {
            if measurements.iter().any(|m| m.dims != first.dims) {
                return Ok(false);
            }
        }
        // Checked before anything is replaced: the headers keep the usage
        // already stamped, and the report that would overflow them fails.
        check_measurement_count(state.stamped.len() + measurements.len())?;
        let mut all = state.stamped.clone();
        all.extend_from_slice(measurements);
        let all_units = sum_units(state.stamped_units.iter().chain(units))?;
        let measured = !all.is_empty();
        let payload = HeaderPayload {
            method: self.method.to_ascii_uppercase(),
            path: &self.path,
            raw_dims_units: measured.then(|| meter_totals(&all)),
            measurements_version: measured.then_some(MEASUREMENTS_VERSION),
            measurements: measured.then_some(&all),
            units_consumed: all_units.as_ref(),
        };
        let Ok(body) = serde_json::to_string(&payload) else {
            return Ok(false);
        };
        let signature = wire::hmac_base64url(body.as_bytes(), &self.secret_key);
        if !lane.set([
            (names::HEADER_METERING, &body),
            (names::HEADER_METERING_SIGNATURE, &signature),
            (names::HEADER_METERING_TOKEN, &self.secret_key),
        ]) {
            return Ok(false);
        }
        state.stamped = all;
        state.stamped_units = all_units;
        Ok(true)
    }
}

type Spawn = Arc<dyn Fn(BoxFuture<'static, ()>) + Send + Sync>;
type Outcome = Option<Result<ReportResult, ReportError>>;

/// Accumulates the usage of a response produced over time.
///
/// Get the request's meter from
/// [`Context::meter_stream`](crate::Context::meter_stream), add to it as
/// output is produced, and end it when the stream ends. If the response
/// closes first, the framework integration ends the meter, so a caller that
/// disconnects is still billed for what it received.
///
/// Clones share one meter.
#[derive(Clone)]
pub struct StreamMeter {
    reporter: Arc<Reporter>,
    spawn: Spawn,
    warning: Option<&'static str>,
    state: Arc<Mutex<MeterState>>,
}

#[derive(Default)]
struct MeterState {
    totals: Vec<(String, BTreeMap<String, u64>)>,
    dims: Option<BTreeMap<String, String>>,
    units: Option<Units>,
    outcome: Option<watch::Receiver<Outcome>>,
}

impl StreamMeter {
    pub(crate) fn new(
        reporter: Arc<Reporter>,
        spawn: Spawn,
        warning: Option<&'static str>,
    ) -> Self {
        Self {
            reporter,
            spawn,
            warning,
            state: Arc::default(),
        }
    }

    /// Accumulates usage. Fails when the usage is malformed, when its dims
    /// differ from usage added earlier, or when the meter has already ended.
    pub fn add(&self, usage: Usage) -> Result<(), ReportError> {
        let mut state = lock(&self.state);
        if state.outcome.is_some() {
            return Err(ReportError::invalid(
                ErrorCode::InvalidMeterValue,
                "add was called after the stream meter ended; this request's usage has already been reported",
            ));
        }
        if !usage.units_consumed.is_empty() {
            validate_units(&usage.units_consumed)?;
        }
        let measured = (!usage.units_only())
            .then(|| validate_measurement(&usage))
            .transpose()?;
        let units = if usage.units_consumed.is_empty() {
            None
        } else {
            Some(sum_units(
                state.units.iter().chain([&usage.units_consumed]),
            )?)
        };
        if let Some(measured) = measured {
            if state
                .dims
                .as_ref()
                .is_some_and(|dims| *dims != measured.dims)
            {
                return Err(ReportError::invalid(
                    ErrorCode::InvalidMeterValue,
                    "every measurement on one request carries the same dims",
                ));
            }
            let index = match state.totals.iter().position(|(m, _)| *m == measured.meter) {
                Some(index) => index,
                None => {
                    state.totals.push((measured.meter.clone(), BTreeMap::new()));
                    state.totals.len() - 1
                }
            };
            let totals = &state.totals[index].1;
            for (measure, value) in &measured.values {
                let current = totals.get(measure).copied().unwrap_or(0);
                if current > MAX_SAFE_INTEGER - value {
                    return Err(ReportError::invalid(
                        ErrorCode::InvalidMeterValue,
                        format!("the running total of {measure:?} exceeds 2^53-1"),
                    ));
                }
            }
            for (measure, value) in measured.values {
                *state.totals[index].1.entry(measure).or_default() += value;
            }
            state.dims = Some(measured.dims);
        }
        if let Some(units) = units {
            state.units = units;
        }
        Ok(())
    }

    /// Reports everything added so far, once. Later calls return the first
    /// call's result. Returning from the handler without calling it is fine:
    /// the framework integration ends the meter when the response closes.
    pub async fn end(&self) -> Result<ReportResult, ReportError> {
        let mut outcome = self.start_end();
        let settled = outcome.wait_for(Option::is_some).await;
        match settled.as_deref() {
            Ok(Some(result)) => result.clone(),
            _ => Err(ReportError::not_recorded(
                "the runtime shut down before the stream usage was reported",
            )),
        }
    }

    /// Ends the meter when the stream stops early. Usage already added is
    /// still reported: the caller received that output.
    pub async fn abort(&self) -> Result<ReportResult, ReportError> {
        self.end().await
    }

    /// Whether a clone of this meter is held outside the request context: by
    /// a response stream or a task that may still add to it.
    pub(crate) fn is_held_elsewhere(&self, known_holders: usize) -> bool {
        Arc::strong_count(&self.state) > known_holders
    }

    /// Whether the meter has ended.
    pub fn is_ended(&self) -> bool {
        lock(&self.state).outcome.is_some()
    }

    /// Set when the route does not declare post-stream billing, so usage
    /// reported after the response starts would not be recorded.
    pub fn warning(&self) -> Option<&'static str> {
        self.warning
    }

    /// Starts the one report without waiting for it. The report runs as its
    /// own task so that dropping the caller cannot interrupt it.
    pub(crate) fn start_end(&self) -> watch::Receiver<Outcome> {
        let mut state = lock(&self.state);
        if let Some(outcome) = &state.outcome {
            return outcome.clone();
        }
        let mut usage: Vec<Usage> = std::mem::take(&mut state.totals)
            .into_iter()
            .map(|(meter, values)| Usage {
                meter,
                values,
                dims: state.dims.clone().unwrap_or_default(),
                units_consumed: BTreeMap::new(),
            })
            .collect();
        if let Some(units) = state.units.take() {
            usage.push(Usage {
                units_consumed: units,
                ..Usage::default()
            });
        }
        let (sender, receiver) = watch::channel(None);
        state.outcome = Some(receiver.clone());
        drop(state);
        if usage.is_empty() {
            sender.send_replace(Some(Ok(ReportResult {
                transport: Transport::PostStream,
            })));
            return receiver;
        }
        let reporter = Arc::clone(&self.reporter);
        (self.spawn)(Box::pin(async move {
            sender.send_replace(Some(reporter.report(usage).await));
        }));
        receiver
    }
}

impl fmt::Debug for StreamMeter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamMeter")
            .field("ended", &self.is_ended())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Delivered = Arc<Mutex<Vec<(Vec<Measurement>, Option<Units>)>>>;

    fn reporter(lane: Option<ResponseLane>) -> (Arc<Reporter>, Delivered) {
        let delivered = Delivered::default();
        let sink = Arc::clone(&delivered);
        let deliver: Deliver = Box::new(move |measurements, units| {
            lock(&sink).push((measurements, units));
            Box::pin(async { Ok(()) })
        });
        let reporter = Reporter::new(
            "fsrt_test_key".into(),
            "post".into(),
            "/v1/runs".into(),
            lane,
            deliver,
        );
        (Arc::new(reporter), delivered)
    }

    fn meter(reporter: &Arc<Reporter>) -> StreamMeter {
        let spawn: Spawn = Arc::new(|future| {
            tokio::spawn(future);
        });
        StreamMeter::new(Arc::clone(reporter), spawn, None)
    }

    fn header(lane: &ResponseLane, name: &str) -> String {
        lane.close()
            .into_iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.to_str().unwrap().to_owned())
            .unwrap_or_default()
    }

    fn code_of(error: ReportError) -> ErrorCode {
        match error {
            ReportError::Invalid { code, .. } => code,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stamps_the_documented_header_payload() {
        let lane = ResponseLane::new();
        let (reporter, delivered) = reporter(Some(lane.clone()));
        let usage = Usage::meter("model_usage")
            .value("output_tokens", 300)
            .value("input_tokens", 1200)
            .dim("model", "acme-4")
            .units_consumed("credits", "7.5");
        let result = reporter.report(vec![usage]).await.unwrap();
        assert_eq!(result.transport, Transport::ResponseHeaders);
        assert!(lock(&delivered).is_empty());

        let headers = lane.close();
        let value = |name: &str| {
            headers
                .iter()
                .find(|(header, _)| header == name)
                .map(|(_, value)| value.to_str().unwrap())
                .unwrap()
        };
        let payload = value("x-fs-metering");
        assert_eq!(
            payload,
            r#"{"method":"POST","path":"/v1/runs","rawDimsUnits":{"model_usage":1500},"measurementsVersion":1,"measurements":[{"meter":"model_usage","values":{"input_tokens":1200,"output_tokens":300},"dims":{"model":"acme-4"}}],"unitsConsumed":{"credits":"7.5"}}"#
        );
        assert_eq!(
            value("x-fs-metering-sig"),
            wire::hmac_base64url(payload.as_bytes(), "fsrt_test_key")
        );
        assert_eq!(value("x-fs-metering-token"), "fsrt_test_key");
    }

    fn many(count: usize) -> Vec<Usage> {
        (0..count)
            .map(|i| Usage::meter(format!("meter_{i}")).value("n", 1))
            .collect()
    }

    fn is_too_many(result: Result<ReportResult, ReportError>) -> bool {
        matches!(
            result,
            Err(ReportError::Invalid { code: ErrorCode::InvalidMeterValue, message })
                if message.contains("at most 50 measurements")
        )
    }

    #[tokio::test]
    async fn a_report_of_more_than_fifty_measurements_is_refused_whole() {
        let lane = ResponseLane::new();
        let (on_headers, _) = reporter(Some(lane.clone()));
        assert!(is_too_many(on_headers.report(many(51)).await));
        assert!(header(&lane, "x-fs-metering").is_empty());

        let (after_response, delivered) = reporter(None);
        assert!(is_too_many(after_response.report(many(51)).await));
        assert!(lock(&delivered).is_empty());

        let (at_the_limit, _) = reporter(Some(ResponseLane::new()));
        let fifty = at_the_limit.report(many(50)).await.unwrap();
        assert_eq!(fifty.transport, Transport::ResponseHeaders);
    }

    #[tokio::test]
    async fn reports_that_add_up_past_fifty_keep_what_was_stamped() {
        let lane = ResponseLane::new();
        let (reporter, _) = reporter(Some(lane.clone()));
        reporter.report(many(30)).await.unwrap();
        assert!(is_too_many(reporter.report(many(21)).await));
        let payload = header(&lane, "x-fs-metering");
        assert!(payload.contains("meter_29") && !payload.contains("meter_30"));
    }

    #[tokio::test]
    async fn abandoned_usage_and_a_later_report_share_the_limit() {
        let lane = ResponseLane::new();
        let (reporter, delivered) = reporter(Some(lane));
        reporter.report(many(30)).await.unwrap();
        reporter.abandon_headers();
        assert!(is_too_many(reporter.report(many(21)).await));
        reporter.deliver_abandoned().await.unwrap();
        let delivered = lock(&delivered);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0.len(), 30);
    }

    #[tokio::test]
    async fn a_second_report_before_the_response_restamps_the_whole_usage() {
        let lane = ResponseLane::new();
        let (reporter, _) = reporter(Some(lane.clone()));
        reporter
            .report(vec![Usage::meter("calls").value("calls", 1)])
            .await
            .unwrap();
        reporter
            .report(vec![
                Usage::meter("tokens").value("out", 4),
                Usage::default().units_consumed("usd", "0.25"),
            ])
            .await
            .unwrap();
        reporter
            .report(vec![Usage::default().units_consumed("usd", "0.75")])
            .await
            .unwrap();
        let payload = header(&lane, "x-fs-metering");
        assert!(
            payload.contains(r#""rawDimsUnits":{"calls":1,"tokens":4}"#),
            "{payload}"
        );
        assert!(
            payload.contains(r#""unitsConsumed":{"usd":"1"}"#),
            "{payload}"
        );
    }

    #[tokio::test]
    async fn one_request_uses_one_transport() {
        let lane = ResponseLane::new();
        let (reporter, delivered) = reporter(Some(lane.clone()));
        let call = || vec![Usage::meter("calls").value("calls", 1)];
        assert_eq!(
            reporter.report(call()).await.unwrap().transport,
            Transport::ResponseHeaders
        );
        let _ = lane.close();
        let after_headers = reporter.report(call()).await.unwrap_err();
        assert!(after_headers
            .to_string()
            .contains("already reported on the response headers"));
        assert!(lock(&delivered).is_empty());

        let (reporter, delivered) = reporter_closed();
        assert_eq!(
            reporter.report(call()).await.unwrap().transport,
            Transport::PostStream
        );
        let twice = reporter.report(call()).await.unwrap_err();
        assert!(twice.to_string().contains("already delivered"));
        assert_eq!(lock(&delivered).len(), 1);
    }

    fn reporter_closed() -> (Arc<Reporter>, Delivered) {
        let lane = ResponseLane::new();
        let _ = lane.close();
        reporter(Some(lane))
    }

    #[tokio::test]
    async fn without_a_lane_usage_is_delivered() {
        let (reporter, delivered) = reporter(None);
        let result = reporter
            .report(vec![
                Usage::meter("calls").value("calls", 2),
                Usage::default().units_consumed("credits", "1.5"),
            ])
            .await
            .unwrap();
        assert_eq!(result.transport, Transport::PostStream);
        let delivered = lock(&delivered);
        assert_eq!(delivered[0].0[0].meter, "calls");
        assert_eq!(delivered[0].1.as_ref().unwrap()["credits"], "1.5");
    }

    #[tokio::test]
    async fn refuses_malformed_usage() {
        let (reporter, delivered) = reporter(None);
        let cases: Vec<(Vec<Usage>, ErrorCode)> = vec![
            (vec![], ErrorCode::InvalidMeterKey),
            (
                vec![Usage::meter("Calls").value("n", 1)],
                ErrorCode::InvalidMeterKey,
            ),
            (
                vec![Usage::meter("").value("n", 1)],
                ErrorCode::InvalidMeterKey,
            ),
            (vec![Usage::meter("calls")], ErrorCode::InvalidMeterKey),
            (
                vec![Usage::meter("calls").value("bad key", 1)],
                ErrorCode::InvalidMeterKey,
            ),
            (
                vec![Usage::meter("calls").value("k".repeat(65), 1)],
                ErrorCode::InvalidMeterKey,
            ),
            (
                vec![Usage::meter("calls").value("n", 1 << 53)],
                ErrorCode::InvalidMeterValue,
            ),
            (
                vec![Usage::meter("calls").value("n", 1).dim("Model", "x")],
                ErrorCode::InvalidMeterKey,
            ),
            (
                vec![Usage::meter("calls").value("n", 1).dim("model", "a b")],
                ErrorCode::InvalidMeterKey,
            ),
            (
                vec![
                    Usage::meter("a").value("n", 1).dim("model", "x"),
                    Usage::meter("b").value("n", 1).dim("model", "y"),
                ],
                ErrorCode::InvalidMeterValue,
            ),
            (
                vec![Usage::default().units_consumed("__proto__", "1")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![Usage::default().units_consumed("bad key", "1")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![Usage::default().units_consumed("usd", "1.")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![Usage::default().units_consumed("usd", "01")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![Usage::default().units_consumed("usd", "-1")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![Usage::default().units_consumed("usd", "1.0000000001")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![Usage::default().units_consumed("usd", "1234567890")],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![
                    Usage::default().units_consumed("usd", "999999999"),
                    Usage::default().units_consumed("usd", "1"),
                ],
                ErrorCode::InvalidUnitsConsumed,
            ),
            (
                vec![(0..17).fold(Usage::default(), |usage, i| {
                    usage.units_consumed(format!("u{i}"), "1")
                })],
                ErrorCode::InvalidUnitsConsumed,
            ),
        ];
        for (usage, expected) in cases {
            let label = format!("{usage:?}");
            assert_eq!(
                code_of(reporter.report(usage).await.unwrap_err()),
                expected,
                "{label}"
            );
        }
        assert!(lock(&delivered).is_empty());
    }

    #[test]
    fn units_are_summed_exactly() {
        let sum = |values: &[&str]| {
            let maps: Vec<Units> = values
                .iter()
                .map(|value| Units::from([("usd".to_owned(), (*value).to_owned())]))
                .collect();
            sum_units(&maps).unwrap().unwrap()["usd"].clone()
        };
        assert_eq!(sum(&["0.1", "0.2"]), "0.3");
        assert_eq!(sum(&["0.000000001", "0.999999999"]), "1");
        assert_eq!(sum(&["12", "0.50"]), "12.5");
        assert_eq!(sum(&["0", "0.0"]), "0");
        assert_eq!(sum(&["999999998.999999999", "0.000000001"]), "999999999");
    }

    #[tokio::test]
    async fn the_stream_meter_reports_the_sum_once() {
        let (reporter, delivered) = reporter(None);
        let meter = meter(&reporter);
        for _ in 0..3 {
            meter
                .add(
                    Usage::meter("tokens")
                        .value("output_tokens", 2)
                        .dim("model", "fast"),
                )
                .unwrap();
        }
        meter
            .add(Usage::meter("calls").value("calls", 1).dim("model", "fast"))
            .unwrap();
        meter
            .add(Usage::default().units_consumed("credits", "0.5"))
            .unwrap();
        meter
            .add(Usage::default().units_consumed("credits", "0.25"))
            .unwrap();
        assert!(!meter.is_ended());

        let first = meter.end().await.unwrap();
        let again = meter.abort().await.unwrap();
        assert_eq!(first, again);
        assert!(meter.is_ended());

        let delivered = lock(&delivered);
        assert_eq!(delivered.len(), 1);
        let (measurements, units) = &delivered[0];
        assert_eq!(measurements[0].meter, "tokens");
        assert_eq!(measurements[0].values["output_tokens"], 6);
        assert_eq!(measurements[0].dims["model"], "fast");
        assert_eq!(measurements[1].meter, "calls");
        assert_eq!(units.as_ref().unwrap()["credits"], "0.75");
    }

    #[tokio::test]
    async fn the_stream_meter_refuses_bad_adds() {
        let (reporter, delivered) = reporter(None);
        let meter = meter(&reporter);
        meter
            .add(Usage::meter("tokens").value("n", 1).dim("model", "a"))
            .unwrap();
        let mixed = meter.add(Usage::meter("tokens").value("n", 1).dim("model", "b"));
        assert_eq!(code_of(mixed.unwrap_err()), ErrorCode::InvalidMeterValue);
        let malformed = meter.add(Usage::meter("BAD").value("n", 1));
        assert_eq!(code_of(malformed.unwrap_err()), ErrorCode::InvalidMeterKey);
        meter
            .add(
                Usage::meter("tokens")
                    .value("n", MAX_SAFE_INTEGER - 1)
                    .dim("model", "a"),
            )
            .unwrap();
        let overflow = meter.add(Usage::meter("tokens").value("n", 1).dim("model", "a"));
        assert_eq!(code_of(overflow.unwrap_err()), ErrorCode::InvalidMeterValue);

        meter.end().await.unwrap();
        let late = meter.add(Usage::meter("tokens").value("n", 1).dim("model", "a"));
        assert_eq!(code_of(late.unwrap_err()), ErrorCode::InvalidMeterValue);
        assert_eq!(lock(&delivered)[0].0[0].values["n"], MAX_SAFE_INTEGER);
    }

    #[tokio::test]
    async fn an_empty_meter_ends_without_reporting() {
        let (reporter, delivered) = reporter(None);
        let meter = meter(&reporter);
        assert_eq!(meter.end().await.unwrap().transport, Transport::PostStream);
        assert!(lock(&delivered).is_empty());
    }

    #[tokio::test]
    async fn dropping_end_does_not_lose_or_repeat_the_report() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let deliver: Deliver = Box::new(move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                Ok(())
            })
        });
        let reporter = Arc::new(Reporter::new(
            "fsrt_test_key".into(),
            "GET".into(),
            "/".into(),
            None,
            deliver,
        ));
        let meter = meter(&reporter);
        meter.add(Usage::meter("tokens").value("n", 1)).unwrap();
        let cancelled =
            tokio::time::timeout(std::time::Duration::from_millis(1), meter.end()).await;
        assert!(cancelled.is_err());
        assert_eq!(meter.end().await.unwrap().transport, Transport::PostStream);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_meter_ends_on_the_headers_while_they_are_open() {
        let lane = ResponseLane::new();
        let (reporter, delivered) = reporter(Some(lane.clone()));
        let meter = meter(&reporter);
        meter
            .add(Usage::meter("tokens").value("output_tokens", 5))
            .unwrap();
        assert_eq!(
            meter.end().await.unwrap().transport,
            Transport::ResponseHeaders
        );
        assert!(header(&lane, "x-fs-metering").contains(r#""tokens":5"#));
        assert!(lock(&delivered).is_empty());
    }
}
