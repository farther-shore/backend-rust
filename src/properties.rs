//! Values that describe a measurement or an event for analytics only.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::names;
use crate::warning::{quoted_list, safe_warn, Warn};

pub(crate) type Properties = BTreeMap<String, PropertyValue>;

/// The value of a `Usage::property`: text or a boolean.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum PropertyValue {
    /// Up to 64 bytes of text on one line.
    Text(String),
    /// A boolean.
    Bool(bool),
}

impl From<&str> for PropertyValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<String> for PropertyValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<bool> for PropertyValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

const MAX_PROPERTIES: usize = 3;
/// The most properties one tracked event carries.
pub(crate) const MAX_EVENT_PROPERTIES: usize = 8;
const MAX_PROPERTY_BYTES: usize = 64;

/// The properties analytics can store, taken in name order. Warns about the
/// others.
pub(crate) fn storable(given: &Properties, warn: &Warn) -> Properties {
    let mut kept = Properties::new();
    let mut dropped = Vec::new();
    for (name, value) in given {
        if kept.len() < MAX_PROPERTIES && is_storable(name, value) {
            kept.insert(name.clone(), value.clone());
        } else {
            dropped.push(name.as_str());
        }
    }
    if !dropped.is_empty() {
        safe_warn(
            warn,
            &format!(
                "a usage report left out what analytics cannot store: properties {}. A measurement carries up to {MAX_PROPERTIES}; a name is lowercase letters, digits and \"_\", a value is a boolean or up to {MAX_PROPERTY_BYTES} bytes of text on one line. The usage was reported.",
                quoted_list(&dropped)
            ),
        );
    }
    kept
}

const UNMEASURED: &str = "a usage report left out its properties: they describe a measurement, so they need a meter and values. The usage was reported.";

/// Warns about the properties of usage that measures nothing: there is no
/// measurement to keep them on.
pub(crate) fn warn_unmeasured(given: &Properties, warn: &Warn) {
    if !given.is_empty() {
        safe_warn(warn, UNMEASURED);
    }
}

fn is_storable(name: &str, value: &PropertyValue) -> bool {
    is_name(name)
        && match value {
            PropertyValue::Bool(_) => true,
            PropertyValue::Text(text) => is_text(text),
        }
}

/// A property name: a lowercase letter, then up to 63 lowercase letters,
/// digits or `_`.
fn is_name(name: &str) -> bool {
    names::is_key(name) && name.starts_with(|first: char| first.is_ascii_lowercase())
}

/// Text a property can hold: 1 to 64 bytes on one line, so with no control
/// character.
fn is_text(text: &str) -> bool {
    (1..=MAX_PROPERTY_BYTES).contains(&text.len()) && !text.bytes().any(|b| b.is_ascii_control())
}

/// The value of an event property: text, a number or a boolean.
///
/// Every integer and float type converts into one, so
/// [`EventProperties::set`] takes `"pdf"`, `12`, `0.25` or `true` as they
/// are.
///
/// ```
/// use farthershore_backend::EventValue;
///
/// assert_eq!(EventValue::from("pdf"), EventValue::Text("pdf".to_owned()));
/// assert_eq!(EventValue::from(12), EventValue::Number(12.0));
/// assert_eq!(EventValue::from(true), EventValue::Bool(true));
/// ```
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum EventValue {
    /// Up to 64 bytes of text on one line.
    Text(String),
    /// A finite number. A whole number is exact up to 2^53.
    Number(f64),
    /// A boolean.
    Bool(bool),
}

impl From<&str> for EventValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<String> for EventValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<bool> for EventValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<f64> for EventValue {
    fn from(value: f64) -> Self {
        Self::Number(value)
    }
}

macro_rules! number_from {
    ($($number:ty),+) => {$(
        impl From<$number> for EventValue {
            fn from(value: $number) -> Self {
                Self::Number(value as f64)
            }
        }
    )+};
}
number_from!(f32, i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

/// What describes a tracked event, for
/// [`Context::track`](crate::Context::track) and
/// [`AnalyticsEvent`](crate::AnalyticsEvent).
///
/// An event carries up to 8 properties. A name is a lowercase letter followed
/// by lowercase letters, digits or `_`, and a value is a number, a boolean or
/// up to 64 bytes of text on one line. One that does not fit is left out with
/// a logged warning, and the event is still tracked.
///
/// ```
/// use farthershore_backend::{EventProperties, EventValue};
///
/// let properties = EventProperties::new()
///     .set("format", "pdf")
///     .set("pages", 12)
///     .set("shared", true);
/// assert_eq!(properties.get("pages"), Some(&EventValue::Number(12.0)));
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
#[must_use]
pub struct EventProperties(BTreeMap<String, EventValue>);

impl EventProperties {
    /// No properties: an event may have none.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a property, such as `("format", "pdf")`, `("pages", 12)` or
    /// `("shared", true)`. A name set twice keeps the last value.
    pub fn set(mut self, name: impl Into<String>, value: impl Into<EventValue>) -> Self {
        self.0.insert(name.into(), value.into());
        self
    }

    /// The value set under `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&EventValue> {
        self.0.get(name)
    }

    /// Whether no property is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The properties as JSON, or `None` when there are none. A number that
    /// is not finite becomes `null`, which analytics does not store.
    pub(crate) fn to_json(&self) -> Option<Value> {
        if self.0.is_empty() {
            return None;
        }
        let properties = self.0.iter().map(|(name, value)| {
            let value = match value {
                EventValue::Text(text) => Value::from(text.as_str()),
                EventValue::Number(number) => Value::from(*number),
                EventValue::Bool(flag) => Value::from(*flag),
            };
            (name.clone(), value)
        });
        Some(Value::Object(properties.collect()))
    }

    /// The properties of an event as they were sent.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from_json(sent: &Value) -> Self {
        let properties = sent.as_object().into_iter().flatten();
        Self(
            properties
                .filter_map(|(name, value)| {
                    let value = match value {
                        Value::String(text) => EventValue::Text(text.clone()),
                        Value::Bool(flag) => EventValue::Bool(*flag),
                        other => EventValue::Number(other.as_f64()?),
                    };
                    Some((name.clone(), value))
                })
                .collect(),
        )
    }
}

impl<N: Into<String>, V: Into<EventValue>> FromIterator<(N, V)> for EventProperties {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(properties: I) -> Self {
        properties
            .into_iter()
            .fold(Self::new(), |all, (name, value)| all.set(name, value))
    }
}

/// What an event keeps of its properties, and the names of those it leaves
/// out, both in name order. `tests/data/event-properties.json` holds the
/// cases every backend SDK passes. Nothing here fails.
pub(crate) fn storable_event(
    given: Option<&Value>,
) -> (Option<serde_json::Map<String, Value>>, Vec<String>) {
    let properties = match given {
        None | Some(Value::Null) => return (None, Vec::new()),
        Some(Value::Object(properties)) => properties,
        Some(_) => return (None, vec![names::PROPERTIES.to_owned()]),
    };
    let mut named: Vec<_> = properties.iter().collect();
    // Every SDK orders names by UTF-16 code unit: the order decides which
    // eight are kept.
    named.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    let mut kept = serde_json::Map::new();
    let mut dropped = Vec::new();
    for (name, value) in named {
        let storable = match value {
            Value::Bool(_) => true,
            Value::Number(number) => number.as_f64().is_some_and(f64::is_finite),
            Value::String(text) => is_text(text),
            _ => false,
        };
        if kept.len() < MAX_EVENT_PROPERTIES && is_name(name) && storable {
            kept.insert(name.clone(), value.clone());
        } else {
            dropped.push(name.clone());
        }
    }
    ((!kept.is_empty()).then_some(kept), dropped)
}

/// What a warning says about the properties an event left out.
pub(crate) fn left_out(dropped: &[String]) -> String {
    format!(
        "left out what analytics cannot store: properties {}. An event carries up to {MAX_EVENT_PROPERTIES}; a name is lowercase letters, digits and \"_\", a value is a number, a boolean or up to {MAX_PROPERTY_BYTES} bytes of text on one line. The event keeps the rest.",
        quoted_list(dropped)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `packages/backend/conformance/event-properties.json`, the cases every
    /// backend SDK passes.
    fn cases() -> Vec<Value> {
        let shared: Value =
            serde_json::from_str(include_str!("../tests/data/event-properties.json")).unwrap();
        let cases = shared["cases"].as_array().unwrap().clone();
        assert!(!cases.is_empty(), "no shared cases");
        cases
    }

    fn names_of(list: &Value) -> Vec<String> {
        serde_json::from_value(list.clone()).unwrap()
    }

    #[test]
    fn an_event_keeps_the_shared_properties() {
        for case in cases() {
            let (stored, dropped) = storable_event(case.get("properties"));
            let stored = stored.map_or(Value::Null, Value::Object);
            assert_eq!(stored, case["stored"], "{}", case["name"]);
            assert_eq!(dropped, names_of(&case["dropped"]), "{}", case["name"]);
        }
    }

    #[test]
    fn names_are_taken_in_utf16_order() {
        // U+FF5E sorts before U+1F600 by code point and after it by UTF-16
        // code unit, where the second is a surrogate pair.
        let given = serde_json::json!({ "\u{ff5e}": 1, "\u{1f600}": 1, "b": 1, "a": 1 });
        let (stored, dropped) = storable_event(Some(&given));
        assert_eq!(
            stored.map(Value::Object),
            Some(serde_json::json!({ "a": 1, "b": 1 }))
        );
        assert_eq!(dropped, ["\u{1f600}", "\u{ff5e}"]);
    }

    #[test]
    fn numbers_that_are_not_finite_are_left_out() {
        let given = EventProperties::new()
            .set("nan", f64::NAN)
            .set("up", f64::INFINITY)
            .set("down", f64::NEG_INFINITY)
            .set("zero", 0);
        let (stored, dropped) = storable_event(given.to_json().as_ref());
        assert_eq!(
            stored.map(Value::Object),
            Some(serde_json::json!({ "zero": 0.0 }))
        );
        assert_eq!(dropped, ["down", "nan", "up"]);
    }

    #[test]
    fn typed_properties_are_the_shared_ones() {
        // Every case the type can hold gives the same answer through it.
        let mut checked = 0;
        for case in cases() {
            let Some(given) = case["properties"].as_object() else {
                continue;
            };
            if given.values().any(|value| !is_scalar(value)) {
                continue;
            }
            let typed = EventProperties::from_json(&case["properties"]);
            let (stored, dropped) = storable_event(typed.to_json().as_ref());
            let stored = stored.map_or(Value::Null, Value::Object);
            // As sent: the type holds every number as a float.
            assert_eq!(
                crate::analytics_json::compact(&stored).unwrap(),
                crate::analytics_json::compact(&case["stored"]).unwrap(),
                "{}",
                case["name"]
            );
            assert_eq!(dropped, names_of(&case["dropped"]), "{}", case["name"]);
            checked += 1;
        }
        assert!(checked >= 7, "only {checked} cases fit the type");
    }

    fn is_scalar(value: &Value) -> bool {
        value.is_string() || value.is_number() || value.is_boolean()
    }

    #[test]
    fn an_event_stores_what_the_platforms_row_holds() {
        assert_eq!(MAX_EVENT_PROPERTIES, 8);
        assert_eq!(MAX_PROPERTIES, 3);
    }

    #[test]
    fn the_warning_names_what_was_left_out() {
        assert_eq!(
            left_out(&["Title".to_owned(), "note".to_owned()]),
            "left out what analytics cannot store: properties \"Title\", \"note\". An event carries up to 8; a name is lowercase letters, digits and \"_\", a value is a number, a boolean or up to 64 bytes of text on one line. The event keeps the rest."
        );
    }

    #[test]
    fn a_usage_report_says_what_it_left_out() {
        let warnings = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let heard = std::sync::Arc::clone(&warnings);
        let warn: Warn = std::sync::Arc::new(move |text| {
            crate::wire::lock(&heard).push(text.to_owned());
        });
        let given: Properties = [
            ("region".to_owned(), PropertyValue::from("eu")),
            ("note".to_owned(), PropertyValue::from("two\nlines")),
        ]
        .into();
        let kept = storable(&given, &warn);
        assert_eq!(kept.keys().collect::<Vec<_>>(), ["region"]);
        assert_eq!(
            *crate::wire::lock(&warnings),
            ["a usage report left out what analytics cannot store: properties \"note\". A measurement carries up to 3; a name is lowercase letters, digits and \"_\", a value is a boolean or up to 64 bytes of text on one line. The usage was reported."]
        );
    }

    #[test]
    fn properties_collect_from_pairs() {
        let collected: EventProperties = [("format", "pdf"), ("size", "a4")].into_iter().collect();
        assert_eq!(
            collected,
            EventProperties::new()
                .set("format", "pdf")
                .set("size", "a4")
        );
        assert!(EventProperties::new().is_empty());
        assert!(!collected.is_empty());
    }
}
