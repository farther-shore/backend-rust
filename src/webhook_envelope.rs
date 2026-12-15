//! The shape of a platform event envelope.

use serde_json::{Map, Value};

use crate::platform::Environment;
use crate::vocabulary::{EnvironmentKind, WebhookEventType};

pub(crate) fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

/// Parses an environment label: exactly `id`, `slug`, `name`, `kind` and
/// `branch`, with production named by a null id.
pub(crate) fn environment_label(value: &Value) -> Option<Environment> {
    let object = value.as_object()?;
    let nullable = |key: &str| match object.get(key)? {
        Value::Null => Some(None),
        Value::String(text) => Some(Some(text.clone())),
        _ => None,
    };
    let kind = EnvironmentKind::parse(text(object, "kind")?)?;
    let label = Environment {
        id: nullable("id")?,
        slug: text(object, "slug")
            .filter(|slug| !slug.is_empty())?
            .to_owned(),
        name: text(object, "name")
            .filter(|name| !name.is_empty())?
            .to_owned(),
        kind,
        branch: nullable("branch")?,
    };
    let consistent = (kind == EnvironmentKind::Production) == label.id.is_none();
    (object.len() == 5 && consistent).then_some(label)
}

#[derive(Clone, Copy)]
enum Field {
    Text,
    Number,
    NullableText,
    NullableNumber,
    TextList,
}

impl Field {
    fn accepts(self, value: &Value) -> bool {
        match self {
            Self::Text => value.is_string(),
            Self::Number => value.is_number(),
            Self::NullableText => value.is_null() || value.is_string(),
            Self::NullableNumber => value.is_null() || value.is_number(),
            Self::TextList => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)),
        }
    }
}

/// The typed keys of each event's data. A key may be absent, but when present
/// it has this type.
fn data_fields(event_type: WebhookEventType) -> &'static [(&'static str, Field)] {
    use Field::{NullableNumber, NullableText, Number, Text, TextList};
    const PAYMENT: &[(&str, Field)] = &[
        ("subscriptionId", Text),
        ("invoiceId", Text),
        ("amount", NullableNumber),
        ("currency", NullableText),
        ("reason", Text),
    ];
    const BALANCE: &[(&str, Field)] = &[
        ("customerId", Text),
        ("unitKind", Text),
        ("unitCode", Text),
        ("unitName", Text),
        ("available", Text),
        ("threshold", Text),
        ("occurredAt", Text),
    ];
    const MEMBER: &[(&str, Field)] = &[
        ("customerId", Text),
        ("memberId", Text),
        ("email", NullableText),
        ("role", Text),
        ("roles", TextList),
        ("permissions", TextList),
        ("revision", Number),
        ("addedAt", Text),
        ("updatedAt", Text),
        ("removedAt", Text),
    ];
    match event_type {
        WebhookEventType::SubscriptionCreated => {
            &[("subscriptionId", Text), ("compiledPlanId", NullableText)]
        }
        WebhookEventType::SubscriptionUpdated => &[
            ("subscriptionId", Text),
            ("reason", Text),
            ("lifecycle", Text),
            ("compiledPlanId", NullableText),
        ],
        WebhookEventType::SubscriptionCanceled => &[
            ("subscriptionId", Text),
            ("reason", Text),
            ("lifecycle", Text),
        ],
        WebhookEventType::PaymentSucceeded | WebhookEventType::PaymentFailed => PAYMENT,
        WebhookEventType::EntitlementChanged => &[
            ("compiledPlanId", Text),
            ("lineageId", NullableText),
            ("status", Text),
        ],
        WebhookEventType::UsageThresholdReached => &[
            ("subscriptionId", Text),
            ("subscriberId", Text),
            ("limitId", Text),
            ("threshold", Text),
            ("windowStartMs", Number),
            ("windowEndMs", Number),
        ],
        WebhookEventType::BalanceLow | WebhookEventType::BalanceExhausted => BALANCE,
        WebhookEventType::CustomerCreated => &[
            ("customerId", Text),
            ("email", NullableText),
            ("createdAt", Text),
        ],
        WebhookEventType::CustomerDeleted => &[
            ("customerId", Text),
            ("email", NullableText),
            ("deletedAt", Text),
        ],
        WebhookEventType::CustomerMemberAdded
        | WebhookEventType::CustomerMemberUpdated
        | WebhookEventType::CustomerMemberRemoved => MEMBER,
        _ => &[],
    }
}

/// A known event type must carry the full envelope its handler is promised.
pub(crate) fn envelope_is_well_formed(
    envelope: &Map<String, Value>,
    event_type: WebhookEventType,
) -> bool {
    let created = text(envelope, "createdAt").is_some_and(|at| parse_rfc3339(at).is_some());
    let business = text(envelope, "businessId").is_some_and(|id| !id.is_empty());
    let environment_id = match envelope.get("environmentId") {
        Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.as_str()),
        _ => return false,
    };
    let Some(data) = envelope.get("data").and_then(Value::as_object) else {
        return false;
    };
    let environment = envelope
        .get("environment")
        .and_then(environment_label)
        .is_some_and(|label| label.id.as_deref() == environment_id);
    if !(created && business && environment) {
        return false;
    }
    if event_type == WebhookEventType::WebhookTest {
        return text(data, "businessId").is_some() && text(data, "sentAt").is_some();
    }
    data_fields(event_type)
        .iter()
        .all(|(key, field)| data.get(*key).is_none_or(|value| field.accepts(value)))
}

/// Parses an RFC 3339 timestamp into unix milliseconds.
pub(crate) fn parse_rfc3339(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = value.get(range)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let separator =
        |index: usize, expected: &[u8]| bytes.get(index).is_some_and(|b| expected.contains(b));
    if !(separator(4, b"-")
        && separator(7, b"-")
        && separator(10, b"Tt ")
        && separator(13, b":")
        && separator(16, b":"))
    {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let days_in_month = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut rest = value.get(19..)?;
    let mut millis = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        millis = format!("{:0<3}", &fraction[..digits.min(3)]).parse().ok()?;
        rest = &fraction[digits..];
    }
    let offset_minutes = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let zone = &rest[1..];
            if zone.len() != 5
                || !zone.is_ascii()
                || zone.as_bytes()[2] != b':'
                || !zone[..2].bytes().all(|byte| byte.is_ascii_digit())
                || !zone[3..].bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let hours: i64 = zone[..2].parse().ok()?;
            let minutes: i64 = zone[3..].parse().ok()?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            sign * (hours * 60 + minutes)
        }
    };
    // Days since the unix epoch, by the civil-from-days algorithm.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds * 1000 + millis)
}
