//! Analytics events sent on their own call.
//!
//! Every tracked event, in a request or with none, is posted to the report
//! address the gateway signed into the customer's request, signed like a
//! usage report, with a body that names `events`. No response carries one.
//!
//! Events are analytics: a failure here is a reason for a warning, never an
//! error for the caller.

use std::sync::Arc;

use bytes::Bytes;
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Value;

use crate::analytics_json::compact;
use crate::events::PostEvent;
use crate::names;
use crate::request_analytics::not_recorded;
use crate::shared::Shared;
use crate::usage::ReportError;

/// The body of the call. Every backend SDK sends the same bytes, so the
/// order of its fields is part of the contract
/// (`tests/data/events-report.json`).
pub(crate) struct EventsReport<'a> {
    /// The customer the events are about.
    pub subscriber_id: &'a str,
    /// The request the events happened in, when there is one.
    pub request_id: Option<&'a str>,
    pub events: &'a [Value],
}

impl EventsReport<'_> {
    /// The bytes to sign and send.
    pub(crate) fn body(&self) -> Result<Bytes, String> {
        compact(self)
            .map(Bytes::from)
            .map_err(|error| error.to_string())
    }
}

impl Serialize for EventsReport<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut body = serializer.serialize_map(None)?;
        body.serialize_entry(names::EVENTS_VERSION_FIELD, &names::EVENTS_VERSION)?;
        body.serialize_entry(names::SUBSCRIBER_ID, self.subscriber_id)?;
        // An id that is not known is left out, never sent empty.
        if let Some(id) = self.request_id.filter(|id| !id.is_empty()) {
            body.serialize_entry(names::REQUEST_ID, id)?;
        }
        let events: Vec<Event<'_>> = self.events.iter().map(Event).collect();
        body.serialize_entry(names::EVENTS, &events)?;
        body.end()
    }
}

/// One event, with its fields in the order the contract shows them.
struct Event<'a>(&'a Value);

impl Serialize for Event<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut event = serializer.serialize_map(None)?;
        for field in [names::ID, names::NAME, names::AT, names::PROPERTIES] {
            if let Some(value) = self.0.get(field) {
                event.serialize_entry(field, value)?;
            }
        }
        event.end()
    }
}

/// One event on its way to the platform.
///
/// Dropped before its send finished, it says the event was not recorded: the
/// runtime the send was on stopped, or there was none to start it on. So no
/// event is lost without its warning.
pub(crate) struct Sending {
    shared: Arc<Shared>,
    name: String,
    finished: bool,
}

impl Sending {
    pub(crate) fn new(shared: &Arc<Shared>, name: &str) -> Self {
        Self {
            shared: Arc::clone(shared),
            name: name.to_owned(),
            finished: false,
        }
    }

    /// Posts the event's report until the platform answers, as a usage
    /// report is: a 429, a 5xx or no answer is sent again with the same
    /// bytes. An event that was not recorded is one warning, logged before
    /// this returns.
    pub(crate) async fn send(mut self, report_url: &str, body: Bytes) {
        let shared = &self.shared;
        let answer = shared
            .deliver_usage(report_url, &shared.secret_key, body, |_| Some(()))
            .await;
        self.finished = true;
        let reason = match answer {
            Ok(()) => return,
            Err(ReportError::NotRecorded { reason, .. }) => reason,
            Err(ReportError::Invalid { message, .. }) => message,
        };
        self.shared.warn(&not_recorded(&self.name, &reason));
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        if !self.finished {
            self.shared
                .warn(&not_recorded(&self.name, "the send did not finish"));
        }
    }
}

/// Where the events a request tracks go, and what they say about it.
pub(crate) struct RequestEvents {
    /// The report address the gateway signed into the request.
    pub report_url: String,
    /// The customer, when the request names one.
    pub subscriber_id: Option<String>,
    pub request_id: String,
}

impl RequestEvents {
    /// The reporter's sender for them. Each call starts the send of one
    /// event and returns at once, so tracking never delays a response. The
    /// send runs on the client's runtime: [`Client::flush`](crate::Client::flush)
    /// and [`Client::shutdown`](crate::Client::shutdown) wait for it and for
    /// the warning of one that fails.
    pub(crate) fn channel(self, shared: &Arc<Shared>) -> PostEvent {
        let shared = Arc::clone(shared);
        Arc::new(move |event| self.post(&shared, event))
    }

    fn post(&self, shared: &Arc<Shared>, event: Value) {
        let name = event[names::NAME].as_str().unwrap_or_default().to_owned();
        let customer = self
            .subscriber_id
            .as_deref()
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| "this request names no customer to record the event for".to_owned());
        let body = customer.and_then(|subscriber_id| {
            let report = EventsReport {
                subscriber_id,
                request_id: Some(&self.request_id),
                events: &[event],
            };
            report.body()
        });
        let body = match body {
            Ok(body) => body,
            Err(reason) => return shared.warn(&not_recorded(&name, &reason)),
        };
        let sending = Sending::new(shared, &name);
        let report_url = self.report_url.clone();
        // Not started or not finished, the send says so itself.
        shared.start(Box::pin(async move {
            sending.send(&report_url, body).await;
            None
        }));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;
    use crate::client::Client;
    use crate::context::Context;
    use crate::http_client::{BoxError, HttpClient};
    use crate::properties::EventProperties;
    use crate::request::{IncomingBody, IncomingRequest};
    use crate::testing::{Platform, PlatformCall, ROUTE_ID, SECRET_KEY};
    use crate::usage::{lock, BoxFuture, ResponseLane, Usage};

    /// The path of the report address the test platform signs into requests.
    const REPORTS_PATH: &str = "/_fs/usage/reports";

    /// Passes every call on to the test platform, and keeps what was sent.
    struct Recorder {
        platform: Platform,
        sent: Arc<Mutex<Vec<http::Request<Bytes>>>>,
        /// Set to make the report address unreachable.
        unreachable: Arc<Mutex<bool>>,
        /// While `true`, the platform does not answer a report of events.
        events_stalled: tokio::sync::watch::Sender<bool>,
    }

    impl HttpClient for Recorder {
        fn send(
            &self,
            request: http::Request<Bytes>,
        ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
            lock(&self.sent).push(request.clone());
            if *lock(&self.unreachable) && request.uri().path() == REPORTS_PATH {
                return Box::pin(async { Err("connection refused".into()) });
            }
            let of_events = serde_json::from_slice::<Value>(request.body())
                .is_ok_and(|body| body.get(names::EVENTS).is_some());
            let mut stalled = self.events_stalled.subscribe();
            Box::pin(async move {
                if of_events {
                    let _ = stalled.wait_for(|stalled| !stalled).await;
                }
                self.platform.send(request).await
            })
        }
    }

    /// One backend, the platform it talks to, and what it logged and sent.
    struct Backend {
        platform: Platform,
        fs: Client,
        warnings: Arc<Mutex<Vec<String>>>,
        sent: Arc<Mutex<Vec<http::Request<Bytes>>>>,
        unreachable: Arc<Mutex<bool>>,
        events_stalled: tokio::sync::watch::Sender<bool>,
    }

    impl Backend {
        fn new() -> Self {
            Self::with_logger_taking(Duration::ZERO)
        }

        fn with_logger_taking(time: Duration) -> Self {
            let platform = Platform::new();
            let warnings = Arc::new(Mutex::new(Vec::new()));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&warnings);
            let unreachable = Arc::new(Mutex::new(false));
            let events_stalled = tokio::sync::watch::Sender::new(false);
            let recorder = Recorder {
                platform: platform.clone(),
                sent: Arc::clone(&sent),
                unreachable: Arc::clone(&unreachable),
                events_stalled: events_stalled.clone(),
            };
            let mut builder =
                platform
                    .client_builder()
                    .http_client(recorder)
                    .on_warning(move |message| {
                        std::thread::sleep(time);
                        lock(&sink).push(message.to_owned());
                    });
            builder.retry_delays = Some(vec![Duration::ZERO; 3]);
            Self {
                fs: builder.build().unwrap(),
                platform,
                warnings,
                sent,
                unreachable,
                events_stalled,
            }
        }

        /// A verified request of the customer `org_1`, and its response.
        async fn request(&self) -> (Context, ResponseLane) {
            let signed = self.platform.request(http::Method::POST, "/v1/exports");
            self.verify(signed.member("org_1", "mem_1", &[]).sign())
                .await
        }

        async fn verify(&self, headers: http::HeaderMap) -> (Context, ResponseLane) {
            let lane = ResponseLane::new();
            let verified = self.verify_with(headers, Some(lane.clone())).await;
            (verified, lane)
        }

        async fn verify_with(
            &self,
            headers: http::HeaderMap,
            response: Option<ResponseLane>,
        ) -> Context {
            let request = IncomingRequest {
                method: http::Method::POST,
                path: "/v1/exports",
                raw_query: "",
                headers: &headers,
                body: IncomingBody::Bytes(b""),
                response,
            };
            self.fs.verify_request(request).await.unwrap()
        }

        /// The calls that sent events or usage to the report address.
        fn reports(&self) -> Vec<http::Request<Bytes>> {
            let sent = lock(&self.sent);
            let to_reports = |call: &&http::Request<Bytes>| call.uri().path() == REPORTS_PATH;
            sent.iter().filter(to_reports).cloned().collect()
        }

        fn warnings(&self) -> Vec<String> {
            lock(&self.warnings).clone()
        }

        async fn flush(&self) {
            assert!(self.fs.flush(Duration::from_secs(5)).await);
        }
    }

    /// What the usage header of a response says, when it has one.
    fn usage_header(lane: &ResponseLane) -> Option<Value> {
        let headers = lane.close();
        let payload = headers
            .iter()
            .find(|(name, _)| name == names::HEADER_METERING)?;
        Some(serde_json::from_slice(payload.1.as_bytes()).unwrap())
    }

    fn tracked_names(backend: &Backend) -> Vec<String> {
        let tracked = backend.platform.tracked();
        tracked.into_iter().map(|event| event.name).collect()
    }

    #[tokio::test]
    async fn an_event_is_sent_signed_to_the_report_address() {
        let backend = Backend::new();
        // The response has not started, and nothing waits for it to.
        let (fs, lane) = backend.request().await;
        fs.track(
            "report.exported",
            EventProperties::new().set("format", "pdf").set("pages", 12),
        );
        backend.flush().await;
        assert!(lane.is_open());

        let reports = backend.reports();
        assert_eq!(reports.len(), 1, "one call, to the gateway only");
        let call = &reports[0];
        assert_eq!(call.method(), http::Method::POST);
        assert_eq!(call.uri().to_string(), fs.report_url());
        let header = |name: &str| call.headers()[name].to_str().unwrap().to_owned();
        assert_eq!(header("authorization"), format!("Bearer {SECRET_KEY}"));
        assert_eq!(
            header(names::HEADER_METERING_SIGNATURE),
            crate::wire::hmac_base64url(call.body(), SECRET_KEY)
        );
        let tracked = backend.platform.tracked();
        assert_eq!(tracked.len(), 1);
        // The exact bytes: the fields in the contract's order.
        assert_eq!(
            call.body(),
            &format!(
                r#"{{"eventsVersion":1,"subscriberId":"org_1","requestId":"{}","events":[{{"id":"{}","name":"report.exported","properties":{{"format":"pdf","pages":12}}}}]}}"#,
                fs.request_id(),
                tracked[0].id,
            )
        );
        assert!(backend.warnings().is_empty());
    }

    #[tokio::test]
    async fn an_event_goes_on_its_own_call_when_the_response_reports_usage() {
        let backend = Backend::new();
        let (fs, lane) = backend.request().await;
        fs.track("before.usage", EventProperties::new());
        fs.report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
        fs.track("after.usage", EventProperties::new());
        // The response carries the usage, and no event.
        let usage = usage_header(&lane).unwrap();
        assert_eq!(usage["measurements"].as_array().unwrap().len(), 1);
        assert!(usage.get(names::EVENTS).is_none(), "{usage}");
        assert!(usage.get(names::EVENTS_VERSION_FIELD).is_none(), "{usage}");
        fs.track("after.the.response.started", EventProperties::new());
        fs.finish();
        backend.flush().await;
        // One call an event, and the usage made none.
        assert_eq!(backend.reports().len(), 3);
        assert!(backend.platform.reports().is_empty());
        assert_eq!(
            tracked_names(&backend),
            ["before.usage", "after.usage", "after.the.response.started"]
        );
        assert!(backend.warnings().is_empty());
    }

    #[tokio::test]
    async fn a_request_verified_without_its_response_sends_its_events_the_same() {
        let backend = Backend::new();
        let signed = backend.platform.request(http::Method::POST, "/v1/exports");
        let headers = signed.member("org_1", "mem_1", &[]).sign();
        // A framework this crate has no integration for.
        let fs = backend.verify_with(headers, None).await;
        fs.track("report.exported", EventProperties::new());
        fs.track("report.viewed", EventProperties::new());
        backend.flush().await;
        assert_eq!(backend.reports().len(), 2);
        assert_eq!(backend.platform.tracked().len(), 2);
        assert!(backend.warnings().is_empty());
    }

    #[tokio::test]
    async fn a_busy_platform_is_sent_the_same_event_again() {
        let backend = Backend::new();
        backend.platform.fail_next_reports(2);
        let (fs, _lane) = backend.request().await;
        fs.track("report.exported", EventProperties::new());
        backend.flush().await;
        let reports = backend.reports();
        assert_eq!(reports.len(), 3);
        assert!(reports.iter().all(|call| call.body() == reports[0].body()));
        assert_eq!(backend.platform.tracked().len(), 1);
        assert!(backend.warnings().is_empty());
    }

    #[tokio::test]
    async fn an_event_that_could_not_be_sent_is_one_warning() {
        let backend = Backend::new();
        // More failures than the first try and its three retries.
        backend.platform.fail_next_reports(10);
        let (fs, _lane) = backend.request().await;
        fs.track("search.empty", EventProperties::new());
        fs.finish();
        backend.flush().await;
        assert_eq!(backend.reports().len(), 4);
        assert!(backend.platform.tracked().is_empty());
        assert_eq!(
            backend.warnings(),
            ["track(\"search.empty\") was not recorded: the platform returned HTTP 503 unavailable"]
        );
    }

    #[tokio::test]
    async fn an_event_for_a_platform_out_of_reach_is_one_warning() {
        let backend = Backend::new();
        let (fs, _lane) = backend.request().await;
        *lock(&backend.unreachable) = true;
        fs.track("report.exported", EventProperties::new());
        backend.flush().await;
        assert_eq!(backend.reports().len(), 4, "the first try and three more");
        assert!(backend.platform.tracked().is_empty());
        assert_eq!(
            backend.warnings(),
            ["track(\"report.exported\") was not recorded: connection refused"]
        );
    }

    #[tokio::test]
    async fn an_event_the_platform_refuses_is_one_warning_and_not_retried() {
        let backend = Backend::new();
        let refused = http::StatusCode::UNPROCESSABLE_ENTITY;
        backend.platform.fail_next(PlatformCall::Usage, 1, refused);
        let (fs, _lane) = backend.request().await;
        fs.track("report.exported", EventProperties::new());
        backend.flush().await;
        assert_eq!(backend.reports().len(), 1);
        assert_eq!(
            backend.warnings(),
            ["track(\"report.exported\") was not recorded: the platform returned HTTP 422 unavailable"]
        );
    }

    /// The builder's logger is slow, and the runtime has a thread to spare:
    /// a flush that did not wait for the warning would return before it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_warning_of_a_failed_event_is_logged_before_flush_returns() {
        let backend = Backend::with_logger_taking(Duration::from_millis(50));
        let refused = http::StatusCode::UNPROCESSABLE_ENTITY;
        backend.platform.fail_next(PlatformCall::Usage, 1, refused);
        let (fs, _lane) = backend.request().await;
        fs.track("report.exported", EventProperties::new());
        backend.flush().await;
        assert_eq!(
            backend.warnings(),
            ["track(\"report.exported\") was not recorded: the platform returned HTTP 422 unavailable"]
        );
    }

    #[tokio::test]
    async fn a_request_that_names_no_customer_records_no_event_and_says_so() {
        let backend = Backend::new();
        let signed = backend.platform.request(http::Method::POST, "/v1/exports");
        let claims = serde_json::json!({
            "cv": 2, "sub": "mem_1", "org": "org_1", "subjectKind": "member",
            "businessId": crate::testing::BUSINESS_ID, "environmentId": null,
        });
        let (fs, _lane) = backend.verify(signed.claims(claims).sign()).await;
        fs.track("report.exported", EventProperties::new());
        backend.flush().await;
        assert!(backend.reports().is_empty());
        assert_eq!(
            backend.warnings(),
            ["track(\"report.exported\") was not recorded: this request names no customer to record the event for"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sending_events_does_not_delay_the_response() {
        let backend = Backend::new();
        let (fs, lane) = backend.request().await;
        // Every call to the platform takes five seconds.
        backend.platform.set_latency(Duration::from_secs(5));
        let before = tokio::time::Instant::now();
        // The handler tracks, the response starts, the handler tracks once
        // more, and the request ends: none of it waits for the platform.
        fs.track("report.exported", EventProperties::new());
        let _ = lane.close();
        fs.track("report.viewed", EventProperties::new());
        fs.finish();
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert!(backend.platform.tracked().is_empty());
        // `flush` waits for both sends.
        assert!(!backend.fs.flush(Duration::from_secs(1)).await);
        assert!(backend.fs.flush(Duration::from_secs(10)).await);
        assert_eq!(backend.platform.tracked().len(), 2);
        assert!(backend.warnings().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_events_still_being_sent() {
        let backend = Backend::new();
        let (fs, _lane) = backend.request().await;
        backend.platform.set_latency(Duration::from_secs(5));
        fs.track("report.exported", EventProperties::new());
        fs.finish();
        drop(fs);
        backend.fs.shutdown().await;
        assert_eq!(backend.platform.tracked().len(), 1);
    }

    #[tokio::test]
    async fn a_retried_request_records_an_event_with_a_dedupe_key_once() {
        let backend = Backend::new();
        for _ in 0..2 {
            let (fs, _lane) = backend.request().await;
            fs.track_with_options(
                "export.finished",
                EventProperties::new(),
                crate::events::TrackOptions::new().dedupe_key("export-41"),
            );
        }
        backend.flush().await;
        assert_eq!(backend.reports().len(), 2);
        let tracked = backend.platform.tracked();
        assert_eq!(tracked.len(), 1, "the platform keeps one event per id");
        // The key is the customer's own: `org_1`, a line feed and the key.
        let id = crate::events::derive_product_event_id("export.finished", "org_1\nexport-41");
        assert_eq!(tracked[0].id, id.unwrap());
    }

    /// The headers of a request by `customer`.
    fn signed_by(backend: &Backend, customer: &str) -> http::HeaderMap {
        let signed = backend.platform.request(http::Method::POST, "/v1/exports");
        signed.member(customer, "mem_1", &[]).sign()
    }

    #[tokio::test]
    async fn a_dedupe_key_in_a_request_is_the_customers_own() {
        let cases = cases();
        let derived = cases["dedupe"]["derived"].as_array().unwrap();
        assert!(!derived.is_empty(), "no shared derived ids");
        for case in derived {
            let backend = Backend::new();
            let text = |name: &str| case[name].as_str().unwrap();
            let (fs, _lane) = backend
                .verify(signed_by(&backend, text("subscriberId")))
                .await;
            let key = crate::events::TrackOptions::new().dedupe_key(text("dedupeKey"));
            fs.track_with_options(text("name"), EventProperties::new(), key);
            backend.flush().await;
            let tracked = backend.platform.tracked();
            assert_eq!(tracked.len(), 1, "{case}");
            assert_eq!(tracked[0].id, text("id"), "{case}");
            assert_eq!(tracked[0].subscriber_id, text("subscriberId"));
        }
    }

    #[tokio::test]
    async fn the_same_dedupe_key_for_two_customers_is_two_events() {
        let backend = Backend::new();
        for customer in ["org_1", "org_2", "org_1"] {
            let (fs, _lane) = backend.verify(signed_by(&backend, customer)).await;
            let key = crate::events::TrackOptions::new().dedupe_key("2026-12-26");
            fs.track_with_options("sync.finished", EventProperties::new(), key);
            backend.flush().await;
        }
        let tracked = backend.platform.tracked();
        let customers: Vec<&str> = tracked
            .iter()
            .map(|event| event.subscriber_id.as_str())
            .collect();
        assert_eq!(customers, ["org_1", "org_2"]);
        assert_ne!(tracked[0].id, tracked[1].id);
    }

    #[tokio::test]
    async fn an_empty_dedupe_key_is_no_key() {
        let cases = cases();
        let fresh = cases["dedupe"]["fresh"].as_array().unwrap();
        assert!(!fresh.is_empty(), "no shared fresh keys");
        for case in fresh {
            let backend = Backend::new();
            let (fs, _lane) = backend.request().await;
            for _ in 0..2 {
                let key = case["dedupeKey"].as_str().unwrap();
                let key = crate::events::TrackOptions::new().dedupe_key(key);
                fs.track_with_options("sync.finished", EventProperties::new(), key);
            }
            backend.flush().await;
            assert_eq!(backend.platform.tracked().len(), 2, "{}", case["case"]);
        }
    }

    #[tokio::test]
    async fn a_tracked_event_names_its_customer_and_its_request() {
        let backend = Backend::new();
        let (fs, _lane) = backend.request().await;
        fs.track("report.exported", EventProperties::new());
        backend.flush().await;
        let tracked = backend.platform.tracked();
        assert_eq!(tracked[0].subscriber_id, "org_1");
        assert_eq!(tracked[0].request_id.as_deref(), Some(fs.request_id()));
    }

    #[tokio::test]
    async fn a_handler_that_failed_drops_its_usage_and_not_its_events() {
        use crate::integration::ResponseGuard;
        for stamped in [false, true] {
            let backend = Backend::new();
            let (fs, lane) = backend.request().await;
            let guard = ResponseGuard::new(&fs);
            fs.track(
                "import.failed",
                EventProperties::new().set("reason", "timeout"),
            );
            if stamped {
                fs.report(Usage::meter("calls").value("calls", 1))
                    .await
                    .unwrap();
            }
            // The handler failed before it answered.
            guard.fail();
            assert!(guard.headers().is_empty());
            assert!(!lane.is_open());
            fs.track("import.cleaned", EventProperties::new());
            drop(guard);
            backend.flush().await;

            let reports = backend.reports();
            assert_eq!(reports.len(), 2, "each event, once: stamped {stamped}");
            let body: Value = serde_json::from_slice(reports[0].body()).unwrap();
            assert_eq!(body[names::EVENTS][0][names::NAME], "import.failed");
            assert_eq!(body[names::REQUEST_ID], fs.request_id());
            assert_eq!(tracked_names(&backend), ["import.failed", "import.cleaned"]);
            assert!(backend.platform.reports().is_empty(), "no usage");
            assert!(backend.warnings().is_empty(), "{:?}", backend.warnings());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn flush_in_a_handler_waits_for_its_events_and_not_for_its_response() {
        use crate::integration::ResponseGuard;
        let backend = Backend::new();
        let (fs, lane) = backend.request().await;
        // The response is open for as long as the guard is.
        let guard = ResponseGuard::new(&fs);
        backend.platform.set_latency(Duration::from_secs(2));
        fs.track("search.empty", EventProperties::new());
        fs.track("search.refined", EventProperties::new());
        assert!(backend.platform.tracked().is_empty(), "still being sent");

        assert!(
            backend.fs.flush(Duration::from_secs(5)).await,
            "flush waited for the response it was called in"
        );
        assert_eq!(backend.reports().len(), 2, "one call an event");
        assert_eq!(backend.platform.tracked().len(), 2);
        assert!(lane.is_open());

        // The response then carries its usage, and its end sends no event
        // again.
        fs.report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
        let response: http::HeaderMap = guard.headers().into_iter().collect();
        assert!(crate::testing::header_usage(&response).is_some());
        drop(guard);
        backend.flush().await;
        assert_eq!(backend.reports().len(), 2);
        assert_eq!(backend.platform.tracked().len(), 2);
        assert!(backend.warnings().is_empty());
    }

    /// A handler that tracks and then flushes waits for its own events, and
    /// never for one another request tracks later.
    #[tokio::test(start_paused = true)]
    async fn flush_waits_for_the_sends_in_flight_when_it_is_called_and_shutdown_for_all() {
        const FIRST: Duration = Duration::from_secs(2);
        // Within the time one try is given for its answer.
        const SECOND: Duration = Duration::from_secs(8);
        let moment = Duration::from_millis(1);
        let backend = Backend::new();
        let (first, _lane) = backend.request().await;
        let (second, _lane) = backend.request().await;
        let began = tokio::time::Instant::now();

        backend.platform.set_latency(FIRST);
        first.track("search.empty", EventProperties::new());
        tokio::time::sleep(moment).await;
        let fs = backend.fs.clone();
        let flushing = tokio::spawn(async move { fs.flush(Duration::from_secs(60)).await });
        tokio::time::sleep(moment).await;
        // Another request tracks while the flush waits, and its send is stuck.
        backend.platform.set_latency(SECOND);
        second.track("search.refined", EventProperties::new());
        tokio::time::sleep(moment).await;

        assert!(flushing.await.unwrap(), "flush gave up on a later send");
        assert_eq!(began.elapsed(), FIRST, "the first send's answer");
        // The second is in flight still: a flush called now waits for it.
        assert!(!backend.fs.flush(Duration::from_secs(1)).await);

        first.finish();
        second.finish();
        drop((first, second));
        // Nothing but the second send is slow from here on.
        backend.platform.set_latency(Duration::ZERO);
        backend.fs.shutdown().await;
        assert!(began.elapsed() >= SECOND, "shutdown left a send in flight");
        assert_eq!(backend.platform.tracked().len(), 2);
        assert!(backend.warnings().is_empty());
    }

    fn runtime() -> tokio::runtime::Runtime {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_all().build().unwrap()
    }

    /// A client sends from the runtime it was built on. When that runtime
    /// has stopped, the send is dropped, and the event says so.
    #[test]
    fn an_event_whose_send_is_dropped_is_one_warning() {
        let built_on = runtime();
        let backend = built_on.block_on(async {
            let backend = Backend::new();
            backend.fs.ready().await.unwrap();
            backend
        });
        drop(built_on);
        runtime().block_on(async {
            let (fs, _lane) = backend.request().await;
            fs.track("report.exported", EventProperties::new());
            let event = crate::AnalyticsEvent {
                subscriber_id: "org_1".to_owned(),
                report_url: fs.report_url().to_owned(),
                name: "export.finished".to_owned(),
                ..crate::AnalyticsEvent::default()
            };
            backend.fs.track(event).await;
            // Nothing is left in flight to wait for.
            backend.flush().await;
        });
        assert!(backend.reports().is_empty(), "nothing was sent");
        assert_eq!(
            backend.warnings(),
            [
                "track(\"report.exported\") was not recorded: the send did not finish",
                "track(\"export.finished\") was not recorded: the send did not finish",
            ]
        );
    }

    /// With no runtime at all the event says the same, and nothing else.
    #[test]
    fn an_event_with_no_runtime_to_send_it_is_one_warning() {
        use std::future::Future;
        let backend = Backend::new();
        let event = crate::AnalyticsEvent {
            subscriber_id: "org_1".to_owned(),
            report_url: "https://acme.example/_fs/usage/reports".to_owned(),
            name: "export.finished".to_owned(),
            ..crate::AnalyticsEvent::default()
        };
        let tracking = std::pin::pin!(backend.fs.track(event));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(tracking.poll(&mut context).is_ready());
        assert_eq!(
            backend.warnings(),
            ["track(\"export.finished\") was not recorded: the send did not finish"]
        );
    }

    /// A name a builder supplied cannot break a log line or flood it.
    #[tokio::test]
    async fn a_name_in_a_warning_is_quoted_on_one_line_and_cut() {
        let backend = Backend::new();
        let (fs, lane) = backend.request().await;
        let long = "x".repeat(5000);
        fs.track(
            "report.exported",
            EventProperties::new()
                .set("two\nlines", 1)
                .set(long.as_str(), 2)
                .set("format", "pdf"),
        );
        fs.track("two\nlines", EventProperties::new());
        fs.track(&format!("Bad {long}"), EventProperties::new());
        fs.report(
            Usage::meter("calls")
                .value("calls", 1)
                .property("two\nlines", "eu")
                .property(long.as_str(), true),
        )
        .await
        .unwrap();
        let _ = lane.close();
        backend.flush().await;

        let warnings = backend.warnings();
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        let cut = format!("\"{}…\"", "x".repeat(64));
        for warning in &warnings {
            assert!(!warning.contains(char::is_control), "{warning:?}");
            assert!(warning.chars().count() < 600, "{warning:?}");
        }
        let left_out = format!("properties \"two\\nlines\", {cut}. ");
        assert!(
            warnings[0].starts_with(&format!(
                "track(\"report.exported\") left out what analytics cannot store: {left_out}An event carries"
            )),
            "{}",
            warnings[0]
        );
        assert!(
            warnings[1].starts_with("track(\"two\\nlines\") was not recorded: "),
            "{}",
            warnings[1]
        );
        let name = format!("\"Bad {}…\"", "x".repeat(60));
        assert!(
            warnings[2].starts_with(&format!("track({name}) was not recorded: ")),
            "{}",
            warnings[2]
        );
        assert!(
            warnings[3].starts_with(&format!(
                "a usage report left out what analytics cannot store: {left_out}A measurement carries"
            )),
            "{}",
            warnings[3]
        );
        assert_eq!(tracked_names(&backend), ["report.exported"]);
    }

    /// Each send is a task of its own: events share no pool or queue with
    /// usage, however many of them the platform is slow to answer.
    #[tokio::test(start_paused = true)]
    async fn event_sends_in_flight_do_not_delay_usage_reported_after_the_response() {
        let backend = Backend::new();
        let (fs, lane) = backend.request().await;
        backend.events_stalled.send_replace(true);
        for _ in 0..2000 {
            fs.track("search.ran", EventProperties::new());
        }
        let _ = lane.close();
        let before = tokio::time::Instant::now();
        fs.report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert_eq!(backend.platform.reports().len(), 1, "the usage is in");
        assert!(backend.platform.tracked().is_empty(), "no event is yet");
        // Nothing is left waiting but the events.
        assert!(!backend.fs.flush(Duration::from_secs(1)).await);
        backend.events_stalled.send_replace(false);
        backend.flush().await;
        assert_eq!(backend.platform.tracked().len(), 2000);
        assert!(backend.warnings().is_empty());
    }

    #[tokio::test]
    async fn usage_reported_after_the_response_names_the_customer_and_the_route() {
        let backend = Backend::new();
        let (fs, lane) = backend.request().await;
        let _ = lane.close();
        fs.report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
        let reports = backend.reports();
        assert_eq!(reports.len(), 1);
        let body: Value = serde_json::from_slice(reports[0].body()).unwrap();
        assert_eq!(body[names::SUBSCRIBER_ID], "org_1");
        assert_eq!(body["routeId"], ROUTE_ID);
        assert_eq!(body[names::REQUEST_ID], fs.request_id());
        assert_eq!(
            backend.platform.reports().len(),
            1,
            "it is billed as before"
        );
    }

    /// `packages/backend/conformance/events-report.json`, the cases every
    /// backend SDK passes.
    fn cases() -> Value {
        serde_json::from_str(include_str!("../tests/data/events-report.json")).unwrap()
    }

    #[test]
    fn names_the_request_when_a_request_tracked_them() {
        let cases = cases();
        let shared = &cases["fromRequest"];
        let events = shared["body"]["events"].as_array().unwrap();
        let report = EventsReport {
            subscriber_id: cases["subscriberId"].as_str().unwrap(),
            request_id: shared["requestId"].as_str(),
            events,
        };
        let body = report.body().unwrap();
        // The order of the fields is the contract's.
        assert_eq!(
            body,
            r#"{"eventsVersion":1,"subscriberId":"sub_customer_1","requestId":"req_01JGFJJZ000000000000000000","events":[{"id":"0EV7XXF28CSMWNXR1D12SRDZBE","name":"export.finished"}]}"#
        );
        let sent: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(sent, shared["body"]);
    }

    #[test]
    fn leaves_out_a_request_that_is_not_known() {
        let events = [serde_json::json!({ "id": "01JGFJJZ000000000000000000", "name": "ok" })];
        let report = EventsReport {
            subscriber_id: "sub_1",
            request_id: Some(""),
            events: &events,
        };
        assert_eq!(
            report.body().unwrap(),
            r#"{"eventsVersion":1,"subscriberId":"sub_1","events":[{"id":"01JGFJJZ000000000000000000","name":"ok"}]}"#
        );
    }

    #[test]
    fn writes_an_event_in_the_contracts_order_with_javascript_numbers() {
        let events = [serde_json::json!({
            "properties": { "rows": 1200.0, "ratio": 0.25, "format": "csv" },
            "at": 1_767_225_600_000_u64,
            "name": "export.finished",
            "id": "01JGFJJZ000000000000000000",
        })];
        let report = EventsReport {
            subscriber_id: "sub_1",
            request_id: None,
            events: &events,
        };
        assert_eq!(
            report.body().unwrap(),
            r#"{"eventsVersion":1,"subscriberId":"sub_1","events":[{"id":"01JGFJJZ000000000000000000","name":"export.finished","at":1767225600000,"properties":{"format":"csv","ratio":0.25,"rows":1200}}]}"#
        );
    }
}
