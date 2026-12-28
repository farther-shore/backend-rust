//! What a test sees of the analytics events its backend tracked.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::StatusCode;
use serde_json::{json, Value};

use crate::events::validate_events;
use crate::names;
use crate::properties::EventProperties;

const REPORT_INVALID: &str = "report_invalid";

/// Everything an events report may name.
const REPORT_FIELDS: [&str; 4] = [
    names::EVENTS_VERSION_FIELD,
    names::SUBSCRIBER_ID,
    names::REQUEST_ID,
    names::EVENTS,
];

/// An analytics event the backend tracked, as the platform received it.
///
/// Flush the client, then read
/// [`Platform::tracked`](crate::testing::Platform::tracked).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct TrackedEvent {
    /// The event's own id: derived from its name, its customer and the
    /// dedupe key when one was given.
    pub id: String,
    /// What happened, such as `report.exported`.
    pub name: String,
    /// When it happened, when the backend said so.
    pub at: Option<SystemTime>,
    /// The properties the event kept.
    pub properties: EventProperties,
    /// The customer the event is about: the subscriber id passed to
    /// [`Client::track`](crate::Client::track), or the one of the request
    /// that tracked it.
    pub subscriber_id: String,
    /// The request that tracked it. `None` for an event tracked with no
    /// request.
    pub request_id: Option<String>,
}

/// Whose events a report carries.
struct Source<'a> {
    subscriber_id: &'a str,
    request_id: Option<&'a str>,
}

impl TrackedEvent {
    fn read(event: &Value, source: &Source<'_>) -> Option<Self> {
        let at = event.get(names::AT).and_then(Value::as_u64);
        Some(Self {
            id: event.get(names::ID)?.as_str()?.to_owned(),
            name: event.get(names::NAME)?.as_str()?.to_owned(),
            at: at.map(|millis| UNIX_EPOCH + Duration::from_millis(millis)),
            properties: EventProperties::from_json(&event[names::PROPERTIES]),
            subscriber_id: source.subscriber_id.to_owned(),
            request_id: source.request_id.map(str::to_owned),
        })
    }

    /// The events of an events report. `None` when the report is not one
    /// the platform takes: it names something else, or its events do not
    /// pass.
    fn all(payload: &Value, source: &Source<'_>) -> Option<Vec<Self>> {
        let known = |key: &String| REPORT_FIELDS.contains(&key.as_str());
        if !payload.as_object()?.keys().all(known) {
            return None;
        }
        let batch = json!({
            names::EVENTS_VERSION_FIELD: payload.get(names::EVENTS_VERSION_FIELD)?,
            names::EVENTS: payload.get(names::EVENTS)?,
        });
        validate_events(&batch, false).ok()?;
        batch[names::EVENTS]
            .as_array()?
            .iter()
            .map(|event| Self::read(event, source))
            .collect()
    }
}

/// The events a test platform was sent on their own calls.
#[derive(Default)]
pub(crate) struct Tracked(Vec<TrackedEvent>);

impl Tracked {
    /// Whether a call to the report address is an events report: it names
    /// `events` and carries no usage.
    pub(crate) fn is_report(body: &Value) -> bool {
        body.get(names::EVENTS).is_some()
    }

    /// Answers an events report as the platform does. An event is recorded
    /// once per id, however often it is sent, as the platform counts it.
    pub(crate) fn receive(&mut self, report: &Value) -> (StatusCode, Value) {
        let source = Source {
            subscriber_id: report[names::SUBSCRIBER_ID].as_str().unwrap_or_default(),
            request_id: report[names::REQUEST_ID].as_str(),
        };
        let events = TrackedEvent::all(report, &source).filter(|events| !events.is_empty());
        let Some(events) = events.filter(|_| !source.subscriber_id.trim().is_empty()) else {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "error": { "code": REPORT_INVALID } }),
            );
        };
        for event in events {
            if !self.0.iter().any(|known| known.id == event.id) {
                self.0.push(event);
            }
        }
        (StatusCode::ACCEPTED, json!({ names::ACCEPTED: true }))
    }

    pub(crate) fn list(&self) -> Vec<TrackedEvent> {
        self.0.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(events: Value) -> Value {
        json!({ "eventsVersion": 1, "subscriberId": "sub_1", "events": events })
    }

    fn event(id: &str) -> Value {
        json!({ "id": id, "name": "export.finished", "at": 1500, "properties": { "rows": 12, "format": "csv", "ok": true } })
    }

    const FIRST: &str = "01JGFJJZ000000000000000000";
    const SECOND: &str = "01JGFJJZ000000000000000001";

    #[test]
    fn records_each_event_once() {
        let mut tracked = Tracked::default();
        let answer = tracked.receive(&report(json!([event(FIRST), event(SECOND)])));
        assert_eq!(answer, (StatusCode::ACCEPTED, json!({ "accepted": true })));
        // A retry of the same call.
        tracked.receive(&report(json!([event(FIRST)])));
        let listed = tracked.list();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, FIRST);
        assert_eq!(listed[0].name, "export.finished");
        assert_eq!(listed[0].subscriber_id, "sub_1");
        assert_eq!(listed[0].request_id, None);
        assert_eq!(listed[0].at, Some(UNIX_EPOCH + Duration::from_millis(1500)));
        assert_eq!(
            listed[0].properties,
            EventProperties::new()
                .set("rows", 12)
                .set("format", "csv")
                .set("ok", true)
        );
    }

    #[test]
    fn refuses_what_the_platform_refuses() {
        let mut no_customer = report(json!([event(FIRST)]));
        no_customer["subscriberId"] = json!(" ");
        let mut other_version = report(json!([event(FIRST)]));
        other_version["eventsVersion"] = json!(2);
        // A report names no route: the platform takes no field it does not
        // know.
        let mut with_a_route = report(json!([event(FIRST)]));
        with_a_route["routeId"] = json!("route_1");
        let refused = [
            report(json!([])),
            report(json!([{ "id": FIRST, "name": "Export Finished" }])),
            report(json!("events")),
            no_customer,
            other_version,
            with_a_route,
        ];
        for report in refused {
            let mut tracked = Tracked::default();
            let (status, body) = tracked.receive(&report);
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{report}");
            assert_eq!(body["error"]["code"], "report_invalid");
            assert!(tracked.list().is_empty());
        }
    }

    #[test]
    fn tells_an_events_report_from_usage() {
        assert!(Tracked::is_report(&report(json!([]))));
        assert!(!Tracked::is_report(
            &json!({ "requestId": "req_1", "nonce": "n" })
        ));
    }
}
