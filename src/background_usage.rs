//! Usage that no request caused: a running sandbox, stored data, a nightly
//! job.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::instant::format_rfc3339;
use crate::properties::{storable, warn_unmeasured};
use crate::shared::is_safe_address;
use crate::usage::{
    validate_measurement, validate_units, Measurement, ReportError, Units, Usage, Warn,
};
use crate::vocabulary::{BackgroundUsageStopReason, ErrorCode};

/// One report of usage that no request caused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundUsage {
    /// The key declared with `fs.backgroundUsage` in the business.
    pub source: String,
    /// The customer: [`SignedContext`](crate::SignedContext)'s
    /// `subscriber_id` from one of their requests.
    pub subscriber_id: String,
    /// Where to report:
    /// [`Context::report_url`](crate::Context::report_url) from one of their
    /// requests.
    pub report_url: String,
    /// Your id for this usage, the same on every retry. A repeated id is
    /// counted once, so derive it from the work and the period it covers.
    pub event_id: String,
    /// When the usage happened, at most 7 days ago.
    pub occurred_at: SystemTime,
    /// The amount, as [`Context::report`](crate::Context::report) takes it.
    pub usage: Usage,
}

/// The answer to a report that was counted, now or by an earlier try with
/// the same event id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
#[must_use]
pub struct BackgroundUsageResult {
    /// Whether this customer's work should end now.
    pub stop: bool,
    /// Why, when `stop` is true. `None` for a reason this version does not
    /// know.
    pub stop_reason: Option<BackgroundUsageStopReason>,
    /// What is left, for usage drawn from a balance.
    pub balance: Option<Balance>,
}

/// What a customer has left of the unit their usage is drawn in.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct Balance {
    /// The unit's key, such as `"compute_ms"`.
    pub unit: String,
    /// An exact decimal string. It is never below zero.
    pub remaining: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Event<'a> {
    source: &'a str,
    subscriber_id: &'a str,
    event_id: &'a str,
    occurred_at: String,
    #[serde(skip_serializing_if = "Units::is_empty")]
    units_consumed: &'a Units,
    #[serde(skip_serializing_if = "Option::is_none")]
    measurement: Option<Measurement>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Answer {
    accepted: bool,
    stop: bool,
    stop_reason: Option<String>,
    balance: Option<Balance>,
}

impl Client {
    /// Reports usage that no request caused, such as a running sandbox.
    ///
    /// The usage is drawn from the customer's balance and counted against
    /// their limits together with their requests, and the result says
    /// whether their work should stop. The work has already happened, so a
    /// report is counted even when nothing is left. The work can only stop
    /// when a report is answered, so report often.
    ///
    /// It needs no startup call, so a worker that serves no requests can
    /// report too. Dropping the future does not interrupt a report it has
    /// started: [`shutdown`](Self::shutdown) waits for it.
    ///
    /// # Errors
    ///
    /// [`ReportError::Invalid`] when the report is malformed, and nothing was
    /// sent. [`ReportError::NotRecorded`] when it is not confirmed. When its
    /// `status` is `None`, 429 or 5xx, report it again later with the same
    /// `event_id`, which never counts twice. Any other status is a refusal:
    /// fix its cause first.
    pub async fn report_background_usage(
        &self,
        report: BackgroundUsage,
    ) -> Result<BackgroundUsageResult, ReportError> {
        let body = report.body(&self.shared.warn)?;
        // Its own task: the usage has happened, so a caller that goes away
        // must not cancel the report half-way.
        let (done, outcome) = tokio::sync::oneshot::channel();
        let shared = Arc::clone(&self.shared);
        self.shared.spawn(Box::pin(async move {
            let result = shared
                .deliver_usage(&report.report_url, &shared.secret_key, body, read_answer)
                .await;
            let _ = done.send(result);
        }));
        outcome
            .await
            .unwrap_or_else(|_| Err(ReportError::not_recorded("the report did not finish")))
    }
}

fn read_answer(body: &[u8]) -> Option<BackgroundUsageResult> {
    let answer = serde_json::from_slice::<Answer>(body).ok()?;
    answer.accepted.then(|| BackgroundUsageResult {
        stop: answer.stop,
        stop_reason: answer
            .stop_reason
            .as_deref()
            .and_then(BackgroundUsageStopReason::parse),
        balance: answer.balance,
    })
}

impl BackgroundUsage {
    fn body(&self, warn: &Warn) -> Result<Bytes, ReportError> {
        for (name, value) in [
            ("source", &self.source),
            ("subscriber_id", &self.subscriber_id),
            ("event_id", &self.event_id),
        ] {
            if value.trim().is_empty() {
                return Err(invalid(format!("background usage needs {name}")));
            }
        }
        if !is_safe_address(&self.report_url) {
            return Err(invalid("report_url must be an https address"));
        }
        let since_epoch = self
            .occurred_at
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("occurred_at must be after 1970"))?;
        let units = &self.usage.units_consumed;
        validate_units(units)?;
        let mut measurement = None;
        if self.usage.units_only() {
            warn_unmeasured(&self.usage.properties, warn);
        } else {
            let mut measured = within_platform_limits(validate_measurement(&self.usage)?)?;
            measured.properties = storable(&self.usage.properties, warn);
            measurement = Some(measured);
        }
        let event = Event {
            source: &self.source,
            subscriber_id: &self.subscriber_id,
            event_id: &self.event_id,
            occurred_at: format_rfc3339(since_epoch),
            units_consumed: units,
            measurement,
        };
        serde_json::to_vec(&event)
            .map(Bytes::from)
            .map_err(|error| ReportError::not_recorded(error.to_string()))
    }
}

/// The most one measured value may be in a background usage report.
const MAX_VALUE: u64 = 1_000_000_000;
/// The most dims one background usage report may carry.
const MAX_DIMENSIONS: usize = 20;

/// Refuses a measurement the platform would refuse, so it is not sent.
fn within_platform_limits(measurement: Measurement) -> Result<Measurement, ReportError> {
    let over = |message: String| ReportError::Invalid {
        code: ErrorCode::InvalidMeterValue,
        message,
    };
    for (measure, value) in &measurement.values {
        if *value > MAX_VALUE {
            return Err(over(format!(
                "values[{measure:?}] must be at most {MAX_VALUE} in one background usage report"
            )));
        }
    }
    if measurement.dims.len() > MAX_DIMENSIONS {
        return Err(over(format!(
            "a background usage report carries at most {MAX_DIMENSIONS} dims"
        )));
    }
    Ok(measurement)
}

fn invalid(message: impl Into<String>) -> ReportError {
    ReportError::Invalid {
        code: ErrorCode::InvalidBackgroundUsage,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Mutex;

    use serde_json::Value;

    use super::*;
    use crate::http_client::{BoxError, HttpClient};
    use crate::usage::{lock, BoxFuture};
    use crate::{names, wire};
    use std::time::Duration;

    const KEY: &str = "fsrt_test_background";
    const COUNTED: &str = r#"{"accepted":true,"stop":false}"#;

    /// `packages/backend/conformance/background-usage.json`, the cases every
    /// backend SDK passes.
    fn cases() -> Value {
        serde_json::from_str(include_str!("../tests/data/background-usage.json")).unwrap()
    }

    fn list<'a>(cases: &'a Value, name: &str) -> &'a Vec<Value> {
        let list = cases[name].as_array().unwrap();
        assert!(!list.is_empty(), "no shared {name}");
        list
    }

    /// Answers each call with the next response, and refuses any other call.
    #[derive(Clone, Default)]
    struct Gateway {
        answers: Arc<Mutex<VecDeque<(u16, String)>>>,
        sent: Arc<Mutex<Vec<http::Request<Bytes>>>>,
    }

    impl HttpClient for Gateway {
        fn send(
            &self,
            request: http::Request<Bytes>,
        ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
            lock(&self.sent).push(request);
            let answer = lock(&self.answers).pop_front();
            Box::pin(async move {
                let (status, body) = answer.ok_or("unexpected call")?;
                Ok(http::Response::builder()
                    .status(status)
                    .body(Bytes::from(body))?)
            })
        }
    }

    fn client(answers: Vec<(u16, String)>) -> (Client, Gateway) {
        let gateway = Gateway::default();
        lock(&gateway.answers).extend(answers);
        let mut builder = Client::builder()
            .secret_key(KEY)
            .http_client(gateway.clone());
        builder.retry_delays = Some(vec![Duration::ZERO; 3]);
        (builder.build().unwrap(), gateway)
    }

    fn counted() -> Vec<(u16, String)> {
        vec![(200, COUNTED.to_owned())]
    }

    /// Builds the Rust input from the shared wire names.
    fn report(cases: &Value, change: &Value) -> BackgroundUsage {
        let mut fields = list(cases, "reports")[0]["input"].clone();
        fields["reportUrl"] = cases["reportUrl"].clone();
        for (name, value) in change.as_object().unwrap() {
            fields[name] = value.clone();
        }
        input(&fields)
    }

    fn input(fields: &Value) -> BackgroundUsage {
        let text = |name: &str| fields[name].as_str().unwrap_or_default().to_owned();
        let strings = |name: &str| -> BTreeMap<String, String> {
            serde_json::from_value::<Option<_>>(fields[name].clone())
                .unwrap()
                .unwrap_or_default()
        };
        let mut usage = Usage::meter(text("meter"));
        for (unit, amount) in strings("unitsConsumed") {
            usage = usage.units_consumed(unit, amount);
        }
        for (dimension, value) in strings("dims") {
            usage = usage.dim(dimension, value);
        }
        for (measure, value) in fields["values"].as_object().into_iter().flatten() {
            usage = usage.value(measure, value.as_u64().unwrap());
        }
        // The type refuses what is neither text nor a boolean.
        for (name, value) in fields["properties"].as_object().into_iter().flatten() {
            if let Some(text) = value.as_str() {
                usage = usage.property(name, text);
            } else if let Some(flag) = value.as_bool() {
                usage = usage.property(name, flag);
            }
        }
        BackgroundUsage {
            source: text("source"),
            subscriber_id: text("subscriberId"),
            report_url: text("reportUrl"),
            event_id: text("eventId"),
            occurred_at: instant(&text("occurredAt")),
            usage,
        }
    }

    fn instant(text: &str) -> SystemTime {
        let millis = crate::webhook_envelope::parse_rfc3339(text).unwrap();
        UNIX_EPOCH + Duration::from_millis(millis.try_into().unwrap())
    }

    #[tokio::test]
    async fn sends_the_shared_bodies() {
        let cases = cases();
        for case in list(&cases, "reports") {
            let (fs, gateway) = client(counted());
            let mut fields = case["input"].clone();
            fields["reportUrl"] = cases["reportUrl"].clone();
            let result = fs.report_background_usage(input(&fields)).await;
            assert_eq!(result, Ok(BackgroundUsageResult::default()), "{case}");

            let sent = lock(&gateway.sent);
            assert_eq!(sent.len(), 1, "only the gateway is called");
            assert_eq!(sent[0].uri(), cases["reportUrl"].as_str().unwrap());
            let body: Value = serde_json::from_slice(sent[0].body()).unwrap();
            assert_eq!(body, case["body"]);
            assert_eq!(sent[0].headers()["authorization"], format!("Bearer {KEY}"));
            assert_eq!(
                sent[0].headers()[names::HEADER_METERING_SIGNATURE],
                wire::hmac_base64url(sent[0].body(), KEY)
            );
        }
    }

    #[tokio::test]
    async fn refuses_malformed_input() {
        let cases = cases();
        for case in list(&cases, "refused") {
            let (fs, gateway) = client(counted());
            let result = fs
                .report_background_usage(report(&cases, &case["change"]))
                .await;
            let Err(ReportError::Invalid { code, .. }) = result else {
                panic!("{case}: {result:?}");
            };
            assert_eq!(code.as_str(), case["code"], "{case}");
            assert!(lock(&gateway.sent).is_empty());
        }
    }

    /// Units alone have no measurement to keep properties on.
    #[tokio::test]
    async fn properties_beside_units_alone_are_one_warning() {
        let cases = cases();
        let units = || Usage::default().units_consumed("credits", "7.5");
        let mut bodies = Vec::new();
        for (usage, warned) in [(units(), 0), (units().property("region", "eu"), 1)] {
            let (mut fs, gateway) = client(counted());
            let warnings = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&warnings);
            Arc::get_mut(&mut fs.shared).unwrap().warn =
                Arc::new(move |message: &str| lock(&sink).push(message.to_owned()));
            let mut given = report(&cases, &serde_json::json!({}));
            given.usage = usage;
            let result = fs.report_background_usage(given).await;
            assert_eq!(result, Ok(BackgroundUsageResult::default()));
            bodies.push(lock(&gateway.sent)[0].body().clone());
            let expected = "a usage report left out its properties: they describe a measurement, so they need a meter and values. The usage was reported.";
            assert_eq!(*lock(&warnings), vec![expected; warned]);
        }
        assert_eq!(bodies[0], bodies[1], "the report is unchanged");
    }

    #[tokio::test]
    async fn refuses_a_time_before_1970() {
        let (fs, gateway) = client(counted());
        let mut given = report(&cases(), &serde_json::json!({}));
        given.occurred_at = UNIX_EPOCH - Duration::from_secs(1);
        let result = fs.report_background_usage(given).await;
        assert!(matches!(
            result,
            Err(ReportError::Invalid {
                code: ErrorCode::InvalidBackgroundUsage,
                ..
            })
        ));
        assert!(lock(&gateway.sent).is_empty());
    }

    #[tokio::test]
    async fn reads_the_shared_answers() {
        let cases = cases();
        for case in list(&cases, "answers") {
            let responses = case["responses"].as_array().unwrap();
            let (fs, gateway) = client(
                responses
                    .iter()
                    .map(|response| {
                        let status = response["status"].as_u64().unwrap();
                        (u16::try_from(status).unwrap(), response["body"].to_string())
                    })
                    .collect(),
            );
            let expected = &case["result"];
            let given = report(&cases, &serde_json::json!({}));
            match fs.report_background_usage(given).await {
                Ok(result) => {
                    assert_eq!(expected["ok"], true, "{case}");
                    assert_eq!(expected["stop"], result.stop, "{case}");
                    assert_eq!(
                        expected["stopReason"].as_str(),
                        result.stop_reason.map(BackgroundUsageStopReason::as_str),
                        "{case}"
                    );
                    let balance = expected["balance"].as_object().map(|left| {
                        (
                            left["unit"].as_str().unwrap().to_owned(),
                            left["remaining"].as_str().unwrap().to_owned(),
                        )
                    });
                    let ours = result.balance.map(|left| (left.unit, left.remaining));
                    assert_eq!(ours, balance, "{case}");
                }
                Err(ReportError::NotRecorded {
                    platform_code,
                    status,
                    ..
                }) => {
                    assert_eq!(expected["ok"], false, "{case}");
                    assert_eq!(
                        expected["code"].as_str(),
                        platform_code.as_deref(),
                        "{case}"
                    );
                    let status = status.map(|status| u64::from(status.as_u16()));
                    assert_eq!(expected["status"].as_u64(), status, "{case}");
                }
                Err(error) => panic!("{case}: {error}"),
            }
            let sent = lock(&gateway.sent);
            assert_eq!(sent.len(), responses.len(), "{case}");
            assert!(sent.iter().all(|call| call.body() == sent[0].body()));
        }
    }

    #[test]
    fn the_secret_key_travels_in_the_clear_only_to_this_machine() {
        for address in [
            "http://localhost:8787/_fs/usage/reports",
            "http://127.0.0.1/x",
            "http://[::1]:80/x",
            "https://api.example.com/x",
        ] {
            assert!(is_safe_address(address), "{address}");
        }
        for address in [
            "http://localhost.example.com/x",
            "ftp://localhost/x",
            "https://",
            "/x",
        ] {
            assert!(!is_safe_address(address), "{address}");
        }
    }
}
