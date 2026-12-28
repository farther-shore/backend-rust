use crate::events::{AnalyticsWarning, ProductEventError, ProductEventErrorCode, TrackOptions};
use crate::names;
use crate::properties::{left_out, storable_event, EventProperties};
use crate::reporter_phase::{reporter_transition, ReporterAction, ReporterPhase};
use crate::usage::{lock, ReportResult, Reporter, ResponseLane, StreamMeter};
use crate::vocabulary::Transport;
use crate::warning::{quoted, safe_warn, Warn};
use serde_json::Value;
use std::sync::Arc;

/// What tracking an event says in the builder's log. Analytics never fails
/// its caller: what cannot be recorded is left out, and one warning names it.
pub(crate) struct TrackWarnings<'a> {
    pub warn: &'a Warn,
    /// The event's name, as the builder gave it.
    pub name: &'a str,
}

/// The one warning of an event that was dropped, with the reason.
pub(crate) fn not_recorded(name: &str, reason: &str) -> String {
    format!("track({}) was not recorded: {reason}", quoted(name))
}

impl TrackWarnings<'_> {
    fn say(&self, what: &str) {
        let name = quoted(self.name);
        safe_warn(self.warn, &format!("track({name}) {what}"));
    }

    /// The properties analytics can store. Warns of the others.
    pub(crate) fn stored(&self, properties: &EventProperties) -> Option<Value> {
        let (stored, dropped) = storable_event(properties.to_json().as_ref());
        if !dropped.is_empty() {
            self.say(&left_out(&dropped));
        }
        stored.map(Value::Object)
    }

    /// Says why the event was dropped.
    pub(crate) fn not_recorded(&self, reason: &str) {
        safe_warn(self.warn, &not_recorded(self.name, reason));
    }
}

/// Why an event that was refused was not recorded, for a builder to read.
pub(crate) fn not_recorded_reason(error: &ProductEventError) -> String {
    match error.code {
        ProductEventErrorCode::InvalidEventTime => {
            "the time of an event must be 1970 or later".to_owned()
        }
        _ => error.message.clone(),
    }
}

impl StreamMeter {
    /// Ends the meter without reporting what was added. The request failed
    /// before it answered, so the caller received none of that output.
    pub(crate) fn discard(&self) {
        let mut state = lock(&self.state);
        if state.outcome.is_some() {
            return;
        }
        state.totals.clear();
        state.units = None;
        let (_, receiver) = tokio::sync::watch::channel(Some(Ok(ReportResult {
            transport: Transport::PostStream,
        })));
        state.outcome = Some(receiver);
    }
}

impl Reporter {
    pub(crate) fn headers_open(&self) -> bool {
        self.lane.as_ref().is_some_and(ResponseLane::is_open)
    }

    /// Whether usage is waiting for [`deliver_abandoned`](Self::deliver_abandoned).
    pub(crate) fn has_abandoned(&self) -> bool {
        let state = lock(&self.state);
        state.phase != ReporterPhase::Finalized
            && (!state.abandoned.is_empty() || state.abandoned_units.is_some())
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
        state.costs_warning.pending(!state.costs.is_empty());
        state.phase =
            reporter_transition(state.phase, ReporterAction::AbandonUnsent).unwrap_or(state.phase);
        let mut stamped = std::mem::take(&mut state.stamped);
        state.abandoned.append(&mut stamped);
        if let Some(units) = state.stamped_units.take() {
            state.abandoned_units = Some(units);
        }
    }

    /// Called when the handler failed before it answered: the caller got no
    /// result, so the usage stamped for the response is dropped with the
    /// costs that rode it. Nothing is delivered later.
    pub(crate) fn discard_unsent(&self) {
        let mut state = lock(&self.state);
        if !self.lane.as_ref().is_some_and(ResponseLane::close_unsent) {
            return;
        }
        state.costs.clear();
        state.phase =
            reporter_transition(state.phase, ReporterAction::AbandonUnsent).unwrap_or(state.phase);
        state.stamped.clear();
        state.stamped_units = None;
    }

    pub(crate) fn configure_costs(&self, warn: Arc<dyn Fn(&str) + Send + Sync>) {
        let mut state = lock(&self.state);
        state.costs_warning = Arc::new(AnalyticsWarning::costs(warn));
        if let Some(lane) = &self.lane {
            lane.set_costs_warning(Arc::clone(&state.costs_warning));
        }
    }
    pub(crate) fn cost(
        &self,
        category: &str,
        options: crate::costs::CostOptions,
    ) -> Result<(), crate::costs::ProductCostError> {
        let mut state = lock(&self.state);
        if !self.headers_open()
            || !matches!(state.phase, ReporterPhase::Open | ReporterPhase::Stamped)
        {
            return Err(crate::costs::fail(
                crate::costs::ProductCostErrorCode::InvalidBatch,
                "cost() needs open in-band usage; use events::sign and events::send otherwise.",
            ));
        }
        let cost = crate::costs::create(category, options, || {
            state.factory.next_id().map_err(|e| {
                crate::costs::fail(
                    crate::costs::ProductCostErrorCode::InvalidCostId,
                    &e.message,
                )
            })
        })?;
        let mut costs = state.costs.clone();
        costs.push(cost);
        crate::costs::validate(
            &serde_json::json!({names::COSTS_VERSION_FIELD: names::COSTS_VERSION, names::COSTS: costs}),
        )?;
        let previous = std::mem::replace(&mut state.costs, costs);
        let previous_pending = state.costs_warning.has_pending_analytics();
        state.costs_warning.pending(true);
        let can_stamp = state.phase == ReporterPhase::Stamped;
        if can_stamp && !self.stamp(&mut state, &[], None).unwrap_or(false) {
            state.costs = previous;
            state.costs_warning.pending(previous_pending);
            return Err(crate::costs::fail(crate::costs::ProductCostErrorCode::InvalidBatch, "cost() requires an open response on a runtime-verified context; call it before sending headers, or use events::sign and events::send for background costs."));
        }
        let warning = Arc::clone(&state.costs_warning);
        drop(state);
        if !self.headers_open() {
            warning.emit();
        }
        Ok(())
    }
    /// Called when the request is over: costs that no response header
    /// carried are dropped, with their one warning.
    pub(crate) fn warn_costs(&self) {
        let mut state = lock(&self.state);
        let costs_warning = Arc::clone(&state.costs_warning);
        if state.phase != ReporterPhase::Stamped {
            state.costs.clear();
        }
        state.phase =
            reporter_transition(state.phase, ReporterAction::Finish).unwrap_or(state.phase);
        drop(state);
        costs_warning.emit();
    }

    /// `Context::track`: starts the event's own call to the platform and
    /// returns, or says in a warning why the event cannot be recorded. It
    /// never fails its caller, and nothing about the response changes what
    /// becomes of the event.
    pub(crate) fn track(&self, name: &str, properties: &EventProperties, options: TrackOptions) {
        let warnings = TrackWarnings {
            warn: &self.warn,
            name,
        };
        let stored = warnings.stored(properties);
        let customer = Some(self.customer.as_str());
        let event = lock(&self.state)
            .factory
            .create(name, stored, options, customer);
        match event {
            Ok(event) => (self.post_event)(event),
            Err(error) => warnings.not_recorded(&not_recorded_reason(&error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::{Deliver, Usage};
    use std::sync::Mutex;
    use std::time::{Duration, UNIX_EPOCH};

    type Posted = Arc<Mutex<Vec<Value>>>;
    type Warnings = Arc<Mutex<Vec<String>>>;

    struct Request {
        reporter: Reporter,
        lane: ResponseLane,
        /// Each event the reporter sent, one call apiece.
        posted: Posted,
        warnings: Warnings,
    }

    /// One request's reporter, by `customer`, with a sender that records.
    fn request(customer: &str) -> Request {
        let lane = ResponseLane::new();
        let deliver: Deliver = Box::new(|_, _| Box::pin(async { Ok(()) }));
        let posted = Posted::default();
        let sink = Arc::clone(&posted);
        let mut reporter = Reporter::new(
            "fsrt_test_key".into(),
            "post".into(),
            "/v1/runs".into(),
            Some(lane.clone()),
            deliver,
            Arc::new(move |event| lock(&sink).push(event)),
        );
        let warnings = Warnings::default();
        let sink = Arc::clone(&warnings);
        reporter.warn = Arc::new(move |message| lock(&sink).push(message.to_owned()));
        reporter.customer = customer.to_owned();
        Request {
            reporter,
            lane,
            posted,
            warnings,
        }
    }

    impl Request {
        fn track(&self, name: &str) {
            self.reporter
                .track(name, &EventProperties::new(), TrackOptions::new());
        }

        async fn report_usage(&self) {
            let usage = Usage::meter("calls").value("calls", 1);
            self.reporter.report(vec![usage]).await.unwrap();
        }

        /// The names of the events sent, one call apiece.
        fn posted(&self) -> Vec<String> {
            let name = |event: &Value| event[names::NAME].as_str().unwrap().to_owned();
            lock(&self.posted).iter().map(name).collect()
        }

        /// What the response's usage header says, when there is one.
        fn usage_header(&self) -> Option<Value> {
            let headers = self.lane.close();
            let payload = headers
                .iter()
                .find(|(name, _)| name == names::HEADER_METERING)?;
            Some(serde_json::from_slice(payload.1.as_bytes()).unwrap())
        }

        fn warnings(&self) -> Vec<String> {
            lock(&self.warnings).clone()
        }
    }

    #[tokio::test]
    async fn every_event_is_sent_at_once_whatever_becomes_of_the_response() {
        let request = request("sub_1");
        request.track("before.usage");
        assert_eq!(request.posted(), ["before.usage"], "nothing is held");
        request.report_usage().await;
        request.track("after.usage");
        assert_eq!(request.posted(), ["before.usage", "after.usage"]);
        // The response's usage carries no event.
        let usage = request.usage_header().unwrap();
        assert_eq!(usage["measurements"].as_array().unwrap().len(), 1);
        assert!(usage.get(names::EVENTS).is_none(), "{usage}");
        assert!(usage.get(names::EVENTS_VERSION_FIELD).is_none(), "{usage}");
        request.track("after.the.response.started");
        request.reporter.warn_costs();
        request.track("after.the.request.ended");
        assert_eq!(request.posted().len(), 4, "each event is sent once");
        assert!(request.warnings().is_empty());
    }

    #[tokio::test]
    async fn a_response_that_was_never_sent_changes_nothing_for_its_events() {
        for failed in [false, true] {
            let request = request("sub_1");
            request.track("tracked");
            request.report_usage().await;
            if failed {
                // The handler failed before it answered: its usage is dropped.
                request.reporter.discard_unsent();
                assert!(lock(&request.reporter.state).stamped.is_empty());
            } else {
                // The caller went away before the response started.
                request.reporter.abandon_headers();
            }
            request.track("afterwards");
            request.reporter.warn_costs();
            assert_eq!(request.posted(), ["tracked", "afterwards"], "{failed}");
            assert!(request.usage_header().is_none(), "failed: {failed}");
            assert!(request.warnings().is_empty(), "failed: {failed}");
        }
    }

    /// The id of an event `customer` tracked with `key`.
    fn id_of(customer: &str, name: &str, key: &str) -> String {
        let request = request(customer);
        let options = TrackOptions::new().dedupe_key(key);
        request
            .reporter
            .track(name, &EventProperties::new(), options);
        let posted = lock(&request.posted);
        posted[0][names::ID].as_str().unwrap().to_owned()
    }

    #[test]
    fn a_dedupe_key_is_the_customers_own() {
        let cases: Value =
            serde_json::from_str(include_str!("../tests/data/events-report.json")).unwrap();
        let derived = cases["dedupe"]["derived"].as_array().unwrap();
        assert!(!derived.is_empty(), "no shared derived ids");
        for case in derived {
            let text = |name: &str| case[name].as_str().unwrap();
            let id = id_of(text("subscriberId"), text("name"), text("dedupeKey"));
            assert_eq!(id, text("id"), "{case}");
        }
        let fresh = cases["dedupe"]["fresh"].as_array().unwrap();
        assert!(!fresh.is_empty(), "no shared fresh keys");
        for case in fresh {
            let key = case["dedupeKey"].as_str().unwrap();
            let id = || id_of("sub_customer_1", "sync.finished", key);
            assert_ne!(id(), id(), "{}", case["case"]);
        }
        // The same key for two customers is two events.
        let id = |customer| id_of(customer, "sync.finished", "2026-12-26");
        assert_eq!(id("sub_a"), id("sub_a"));
        assert_ne!(id("sub_a"), id("sub_b"));
    }

    #[tokio::test]
    async fn an_event_keeps_its_time_and_the_id_of_its_dedupe_key() {
        let request = request("sub_1");
        let options = TrackOptions::new()
            .dedupe_key("export-41")
            .at(UNIX_EPOCH + Duration::from_millis(1_767_225_600_000));
        let properties = EventProperties::new().set("rows", 1200);
        for _ in 0..2 {
            request
                .reporter
                .track("export.finished", &properties, options.clone());
        }
        let posted = lock(&request.posted).clone();
        let id = id_of("sub_1", "export.finished", "export-41");
        let event = serde_json::json!({
            "id": id,
            "name": "export.finished",
            "at": 1_767_225_600_000_u64,
            "properties": { "rows": 1200.0 },
        });
        // A retry sends the same event again: the platform counts it once.
        assert_eq!(posted, [event.clone(), event]);
    }

    #[tokio::test]
    async fn what_cannot_be_recorded_is_dropped_with_one_warning() {
        let request = request("sub_1");
        request.track("Export Finished");
        request.track("");
        let before_1970 = TrackOptions::new().at(UNIX_EPOCH - Duration::from_secs(1));
        request
            .reporter
            .track("ok", &EventProperties::new(), before_1970);
        assert_eq!(
            request.warnings(),
            [
                "track(\"Export Finished\") was not recorded: Use lowercase dot-separated names, at most 64 characters.",
                "track(\"\") was not recorded: Use lowercase dot-separated names, at most 64 characters.",
                "track(\"ok\") was not recorded: the time of an event must be 1970 or later",
            ]
        );
        assert!(request.posted().is_empty());
    }

    #[tokio::test]
    async fn a_property_that_cannot_be_stored_is_left_out_with_one_warning() {
        let request = request("sub_1");
        let properties = EventProperties::new()
            .set("format", "pdf")
            .set("Title", "Q3")
            .set("note", "")
            .set("ratio", f64::NAN);
        request
            .reporter
            .track("report.exported", &properties, TrackOptions::new());
        assert_eq!(
            request.warnings(),
            ["track(\"report.exported\") left out what analytics cannot store: properties \"Title\", \"note\", \"ratio\". An event carries up to 8; a name is lowercase letters, digits and \"_\", a value is a number, a boolean or up to 64 bytes of text on one line. The event keeps the rest."]
        );
        let posted = lock(&request.posted).clone();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0][names::PROPERTIES],
            serde_json::json!({ "format": "pdf" })
        );
    }

    #[tokio::test]
    async fn a_failing_warning_sink_does_not_reach_the_handler() {
        let mut request = request("sub_1");
        request.reporter.warn = Arc::new(|_| panic!("the logger failed"));
        let left_out = EventProperties::new().set("Bad", 1);
        request
            .reporter
            .track("kept", &left_out, TrackOptions::new());
        request.track("Not A Name");
        assert_eq!(request.posted(), ["kept"]);
    }
}
