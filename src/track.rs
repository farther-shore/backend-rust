//! Analytics events that no request caused: a nightly export finished, a
//! sandbox started, an import failed.

use std::time::SystemTime;

use bytes::Bytes;
use serde_json::Value;

use crate::client::Client;
use crate::events::{Factory, TrackOptions};
use crate::events_report::{EventsReport, Sending};
use crate::properties::EventProperties;
use crate::request_analytics::{not_recorded_reason, TrackWarnings};
use crate::shared::is_safe_address;

/// An analytics event with no request behind it, for [`Client::track`].
///
/// ```
/// use std::time::{Duration, SystemTime};
///
/// use farthershore_backend::{AnalyticsEvent, EventProperties};
///
/// let event = AnalyticsEvent {
///     subscriber_id: "sub_1".to_owned(),
///     report_url: "https://api.example.com/_fs/usage/reports".to_owned(),
///     name: "export.finished".to_owned(),
///     properties: EventProperties::new().set("format", "csv").set("rows", 1200),
///     dedupe_key: Some("export-41".to_owned()),
///     at: Some(SystemTime::now() - Duration::from_secs(90)),
/// };
/// # let _ = event;
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnalyticsEvent {
    /// The customer: [`SignedContext`](crate::SignedContext)'s
    /// `subscriber_id` from one of their requests.
    pub subscriber_id: String,
    /// Where to send it:
    /// [`Context::report_url`](crate::Context::report_url) from one of their
    /// requests.
    pub report_url: String,
    /// What happened, in lowercase words joined by dots, such as
    /// `export.finished`.
    pub name: String,
    /// Up to 8 values that describe it.
    pub properties: EventProperties,
    /// When it happened, if not now. Set it with a dedupe key, so a retry on
    /// a later day is not counted again on that day.
    pub at: Option<SystemTime>,
    /// The same on every retry, so that a repeat is recorded once: the same
    /// name and key for the same customer records it once, and two customers
    /// can use the same key. Derive it from the work that caused the event,
    /// such as a job's id. An empty key is no key. With a key, also set
    /// `at`.
    pub dedupe_key: Option<String>,
}

impl Client {
    /// Records an analytics event that no request caused: a nightly job
    /// finished, a sandbox started, an import failed. Inside a request, use
    /// [`Context::track`](crate::Context::track), which needs no customer or
    /// address.
    ///
    /// Events are analytics only. They are never billed and need no
    /// declaration in your business. This never fails and never panics: an
    /// event that cannot be recorded is dropped, and a warning in your logs
    /// says why ([`ClientBuilder::on_warning`](crate::ClientBuilder::on_warning)).
    ///
    /// Save the customer's `subscriber_id` and
    /// [`Context::report_url`](crate::Context::report_url) from one of their
    /// requests, as for
    /// [`report_background_usage`](Self::report_background_usage). A property
    /// that cannot be stored is left out with a warning, and the event keeps
    /// the rest. Only events from production are kept: an event from a
    /// preview is discarded, with no warning.
    ///
    /// Await it: nothing is sent until you do. It needs no startup call, and
    /// returns once the platform has answered: a busy platform is tried
    /// again with the same event. A send that has started is not interrupted
    /// when the future is dropped, and [`flush`](Self::flush) and
    /// [`shutdown`](Self::shutdown) wait for it.
    ///
    /// ```no_run
    /// use std::time::SystemTime;
    ///
    /// use farthershore_backend::{AnalyticsEvent, Client, EventProperties};
    ///
    /// struct Export {
    ///     id: String,
    ///     subscriber_id: String,
    ///     report_url: String,
    ///     rows: u64,
    ///     finished_at: SystemTime,
    /// }
    ///
    /// async fn export_finished(fs: &Client, job: Export) {
    ///     fs.track(AnalyticsEvent {
    ///         subscriber_id: job.subscriber_id,
    ///         report_url: job.report_url,
    ///         name: "export.finished".to_owned(),
    ///         properties: EventProperties::new().set("format", "csv").set("rows", job.rows),
    ///         // The same on every retry, so a retried job records it once.
    ///         dedupe_key: Some(job.id),
    ///         at: Some(job.finished_at),
    ///     })
    ///     .await;
    /// }
    /// ```
    pub async fn track(&self, event: AnalyticsEvent) {
        let warnings = TrackWarnings {
            warn: &self.shared.warn,
            name: &event.name,
        };
        let stored = warnings.stored(&event.properties);
        let body = match event.body(stored) {
            Ok(body) => body,
            Err(reason) => return warnings.not_recorded(&reason),
        };
        // Its own task: a caller that goes away must not cut the send off
        // half-way, and `flush` waits for it.
        let (done, answered) = tokio::sync::oneshot::channel();
        let sending = Sending::new(&self.shared, &event.name);
        self.shared.start(Box::pin(async move {
            sending.send(&event.report_url, body).await;
            let _ = done.send(());
            None
        }));
        // An error means the send was dropped: it did not start, or its
        // runtime stopped. It said so itself.
        let _ = answered.await;
    }
}

impl AnalyticsEvent {
    /// The call's body, or why the event cannot be sent.
    fn body(&self, properties: Option<Value>) -> Result<Bytes, String> {
        if self.subscriber_id.trim().is_empty() {
            return Err(
                "it needs the customer: `subscriber_id`, from the signed context of one of their requests"
                    .to_owned(),
            );
        }
        if !is_safe_address(&self.report_url) {
            return Err(
                "`report_url` must be an https address: `Context::report_url` of one of the customer's requests"
                    .to_owned(),
            );
        }
        let options = TrackOptions {
            dedupe_key: self.dedupe_key.clone(),
            at: self.at,
        };
        // Each call makes its own id, so nothing is remembered between them.
        // A dedupe key is this customer's own.
        let event = Factory::default()
            .create(&self.name, properties, options, Some(&self.subscriber_id))
            .map_err(|error| not_recorded_reason(&error))?;
        let report = EventsReport {
            subscriber_id: &self.subscriber_id,
            request_id: None,
            events: &[event],
        };
        report.body()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::http_client::{BoxError, HttpClient};
    use crate::names;
    use crate::usage::{lock, BoxFuture};

    /// `packages/backend/conformance/events-report.json`, the cases every
    /// backend SDK passes.
    fn cases() -> Value {
        serde_json::from_str(include_str!("../tests/data/events-report.json")).unwrap()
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
        latency: Duration,
    }

    impl HttpClient for Gateway {
        fn send(
            &self,
            request: http::Request<Bytes>,
        ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
            lock(&self.sent).push(request);
            let answer = lock(&self.answers).pop_front();
            let latency = self.latency;
            Box::pin(async move {
                tokio::time::sleep(latency).await;
                let (status, body) = answer.ok_or("unexpected call")?;
                Ok(http::Response::builder()
                    .status(status)
                    .header(http::header::RETRY_AFTER, "0")
                    .body(Bytes::from(body))?)
            })
        }
    }

    type Warnings = Arc<Mutex<Vec<String>>>;

    fn client_on(gateway: &Gateway, cases: &Value) -> (Client, Warnings) {
        let warnings = Warnings::default();
        let sink = Arc::clone(&warnings);
        let mut builder = Client::builder()
            .secret_key(cases["secret"].as_str().unwrap())
            .http_client(gateway.clone())
            .on_warning(move |message| lock(&sink).push(message.to_owned()));
        builder.retry_delays = Some(vec![Duration::ZERO; 3]);
        (builder.build().unwrap(), warnings)
    }

    fn client(cases: &Value, answers: Vec<(u16, String)>) -> (Client, Gateway, Warnings) {
        let gateway = Gateway::default();
        lock(&gateway.answers).extend(answers);
        let (fs, warnings) = client_on(&gateway, cases);
        (fs, gateway, warnings)
    }

    fn accepted() -> Vec<(u16, String)> {
        vec![(202, r#"{"accepted":true}"#.to_owned())]
    }

    /// Builds the Rust input from the shared wire names. A `null` in `change`
    /// leaves the field out.
    fn input(cases: &Value, change: &Value) -> AnalyticsEvent {
        let mut fields = serde_json::json!({
            "subscriberId": cases["subscriberId"],
            "reportUrl": cases["reportUrl"],
            "name": "export.finished",
            "dedupeKey": "job-1",
        });
        for (name, value) in change.as_object().unwrap() {
            fields[name] = value.clone();
        }
        let text = |name: &str| fields[name].as_str().unwrap_or_default().to_owned();
        AnalyticsEvent {
            subscriber_id: text("subscriberId"),
            report_url: text("reportUrl"),
            name: text("name"),
            properties: EventProperties::from_json(&fields["properties"]),
            at: fields["at"].as_i64().map(instant),
            dedupe_key: fields["dedupeKey"].as_str().map(str::to_owned),
        }
    }

    fn instant(millis: i64) -> SystemTime {
        let offset = Duration::from_millis(millis.unsigned_abs());
        if millis < 0 {
            return UNIX_EPOCH - offset;
        }
        UNIX_EPOCH + offset
    }

    #[tokio::test]
    async fn sends_the_shared_bodies() {
        let cases = cases();
        for case in list(&cases, "tracked") {
            let (fs, gateway, warnings) = client(&cases, accepted());
            fs.track(input(&cases, &case["input"])).await;

            let sent = lock(&gateway.sent);
            assert_eq!(
                sent.len(),
                1,
                "{}: only the gateway is called",
                case["name"]
            );
            assert_eq!(sent[0].method(), http::Method::POST);
            assert_eq!(sent[0].uri(), cases["reportUrl"].as_str().unwrap());
            let body: Value = serde_json::from_slice(sent[0].body()).unwrap();
            assert_eq!(body, case["body"], "{}", case["name"]);
            let header = |name: &str| sent[0].headers()[name].to_str().unwrap().to_owned();
            let secret = cases["secret"].as_str().unwrap();
            assert_eq!(header("authorization"), format!("Bearer {secret}"));
            assert_eq!(header("content-type"), names::JSON);
            assert_eq!(header("accept"), names::JSON);
            // The signature is over the exact bytes, so it also pins the
            // order of the fields and how a number is written.
            assert_eq!(
                header(names::HEADER_METERING_SIGNATURE),
                case["signature"].as_str().unwrap(),
                "{}",
                case["name"]
            );
            assert_eq!(
                header(names::HEADER_METERING_SIGNATURE),
                crate::wire::hmac_base64url(sent[0].body(), secret)
            );

            // One warning names everything that was left out.
            let left_out = case["leftOut"].as_array().unwrap();
            let warnings = lock(&warnings);
            assert_eq!(warnings.len(), left_out.len().min(1), "{}", case["name"]);
            for name in left_out {
                assert!(warnings[0].contains(name.as_str().unwrap()), "{warnings:?}");
            }
        }
    }

    #[tokio::test]
    async fn drops_what_cannot_be_sent_and_says_why() {
        let cases = cases();
        for case in list(&cases, "dropped") {
            let (fs, gateway, warnings) = client(&cases, accepted());
            fs.track(input(&cases, &case["change"])).await;
            assert!(lock(&gateway.sent).is_empty(), "{}", case["name"]);
            let warnings = lock(&warnings);
            assert_eq!(warnings.len(), 1, "{}: {warnings:?}", case["name"]);
            let name = input(&cases, &case["change"]).name;
            let start = format!("track({}) was not recorded: ", Value::from(name));
            assert!(warnings[0].starts_with(&start), "{warnings:?}");
        }
    }

    #[tokio::test]
    async fn returns_normally_whatever_the_platform_answers() {
        let cases = cases();
        for case in list(&cases, "answers") {
            let responses = case["responses"].as_array().unwrap();
            let answers = responses.iter().map(|response| {
                let status = response["status"].as_u64().unwrap();
                (u16::try_from(status).unwrap(), response["body"].to_string())
            });
            let (fs, gateway, warnings) = client(&cases, answers.collect());
            fs.track(input(&cases, &serde_json::json!({}))).await;

            let sent = lock(&gateway.sent);
            assert_eq!(sent.len(), responses.len(), "{}", case["name"]);
            // Every try sends the same bytes.
            assert!(sent.iter().all(|call| call.body() == sent[0].body()));
            let warnings = lock(&warnings);
            assert_eq!(warnings.is_empty(), case["recorded"], "{warnings:?}");
            assert!(warnings.len() <= 1, "{warnings:?}");
            if let Some(reason) = case["reason"].as_str() {
                let warning = format!("track(\"export.finished\") was not recorded: {reason}");
                assert_eq!(*warnings, [warning], "{}", case["name"]);
            }
        }
    }

    #[tokio::test]
    async fn says_why_the_platform_refused_an_event() {
        let cases = cases();
        let refused = (422, r#"{"error":{"code":"report_invalid"}}"#.to_owned());
        let (fs, _, warnings) = client(&cases, vec![refused]);
        fs.track(input(&cases, &serde_json::json!({}))).await;
        assert_eq!(
            *lock(&warnings),
            ["track(\"export.finished\") was not recorded: the platform returned HTTP 422 report_invalid"]
        );
    }

    #[tokio::test]
    async fn gives_up_on_a_platform_that_stays_busy() {
        let cases = cases();
        let busy = vec![(503, "{}".to_owned()); 4];
        let (fs, gateway, warnings) = client(&cases, busy);
        fs.track(input(&cases, &serde_json::json!({}))).await;
        // The first try and one for each retry delay.
        assert_eq!(lock(&gateway.sent).len(), 4);
        assert_eq!(
            *lock(&warnings),
            ["track(\"export.finished\") was not recorded: the platform returned HTTP 503"]
        );
    }

    #[tokio::test]
    async fn each_event_without_a_dedupe_key_gets_a_new_id() {
        let cases = cases();
        let (fs, gateway, _) = client(&cases, [accepted(), accepted(), accepted()].concat());
        let fresh = serde_json::json!({ "dedupeKey": null });
        fs.track(input(&cases, &fresh)).await;
        fs.track(input(&cases, &fresh)).await;
        // The same key gives the id every SDK derives from it.
        fs.track(input(&cases, &serde_json::json!({}))).await;
        let ids: Vec<String> = lock(&gateway.sent)
            .iter()
            .map(|call| serde_json::from_slice::<Value>(call.body()).unwrap())
            .map(|body| body["events"][0]["id"].as_str().unwrap().to_owned())
            .collect();
        assert_ne!(ids[0], ids[1]);
        assert_eq!(
            ids[2],
            list(&cases, "tracked")[0]["body"]["events"][0]["id"]
        );
    }

    /// The id of the one event each call sent.
    fn sent_ids(gateway: &Gateway) -> Vec<String> {
        let sent = lock(&gateway.sent);
        let bodies = sent
            .iter()
            .map(|call| serde_json::from_slice::<Value>(call.body()).unwrap());
        bodies
            .map(|body| body["events"][0]["id"].as_str().unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn a_dedupe_key_is_the_customers_own() {
        let cases = cases();
        let derived = cases["dedupe"]["derived"].as_array().unwrap();
        // With no request, an event with no customer is not sent at all.
        let named = derived.iter().filter(|case| case["subscriberId"] != "");
        let mut checked = 0;
        for case in named {
            let (fs, gateway, warnings) = client(&cases, accepted());
            let change = serde_json::json!({
                "subscriberId": case["subscriberId"],
                "name": case["name"],
                "dedupeKey": case["dedupeKey"],
            });
            fs.track(input(&cases, &change)).await;
            assert_eq!(sent_ids(&gateway), [case["id"].as_str().unwrap()], "{case}");
            assert!(lock(&warnings).is_empty());
            checked += 1;
        }
        assert!(checked > 0, "no shared derived ids");

        // The same name and key for another customer is another event.
        let (fs, gateway, _) = client(&cases, [accepted(), accepted()].concat());
        for customer in ["sub_a", "sub_b"] {
            let change = serde_json::json!({ "subscriberId": customer });
            fs.track(input(&cases, &change)).await;
        }
        let ids = sent_ids(&gateway);
        assert_ne!(ids[0], ids[1]);
    }

    #[tokio::test]
    async fn an_empty_dedupe_key_is_no_key() {
        let cases = cases();
        let fresh = cases["dedupe"]["fresh"].as_array().unwrap();
        assert!(!fresh.is_empty(), "no shared fresh keys");
        for case in fresh {
            let (fs, gateway, warnings) = client(&cases, [accepted(), accepted()].concat());
            let change = serde_json::json!({ "dedupeKey": case["dedupeKey"] });
            fs.track(input(&cases, &change)).await;
            fs.track(input(&cases, &change)).await;
            let ids = sent_ids(&gateway);
            assert_eq!(ids.len(), 2, "{}", case["case"]);
            assert_ne!(ids[0], ids[1], "{}", case["case"]);
            assert!(lock(&warnings).is_empty());
        }
    }

    #[tokio::test]
    async fn a_time_is_sent_as_milliseconds() {
        let cases = cases();
        let (fs, gateway, warnings) = client(&cases, accepted());
        let mut event = input(&cases, &serde_json::json!({}));
        event.at = Some(UNIX_EPOCH + Duration::from_micros(1_767_225_600_000_999));
        fs.track(event).await;
        let body: Value = serde_json::from_slice(lock(&gateway.sent)[0].body()).unwrap();
        assert_eq!(body["events"][0]["at"], 1_767_225_600_000_u64);
        assert!(lock(&warnings).is_empty());
    }

    #[tokio::test]
    async fn a_failing_warning_sink_does_not_break_the_job() {
        let cases = cases();
        let builder = Client::builder()
            .secret_key(cases["secret"].as_str().unwrap())
            .http_client(Gateway::default())
            .on_warning(|_| panic!("the logger failed"));
        let fs = builder.build().unwrap();
        // Dropped before it is sent, then refused by the gateway.
        fs.track(input(&cases, &serde_json::json!({ "name": "BAD" })))
            .await;
        let mut event = input(&cases, &serde_json::json!({}));
        event.properties = EventProperties::new().set("Bad", 1);
        fs.track(event).await;
    }

    #[tokio::test(start_paused = true)]
    async fn flush_waits_for_an_event_whose_caller_went_away() {
        let cases = cases();
        let gateway = Gateway {
            latency: Duration::from_secs(5),
            ..Gateway::default()
        };
        lock(&gateway.answers).extend(accepted());
        let (fs, warnings) = client_on(&gateway, &cases);
        let tracking = fs.track(input(&cases, &serde_json::json!({})));
        // Polled once, so the send has started, then dropped.
        let gone = tokio::time::timeout(Duration::from_secs(1), tracking).await;
        assert!(gone.is_err());
        assert!(!fs.flush(Duration::from_secs(1)).await);
        assert!(fs.flush(Duration::from_secs(10)).await);
        assert_eq!(lock(&gateway.sent).len(), 1);
        assert!(lock(&warnings).is_empty());
    }
}
