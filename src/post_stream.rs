//! The body of usage delivered after a response has started.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::instant::format_rfc3339;
use crate::usage::{meter_totals, Measurement, Units, MEASUREMENTS_VERSION};

/// The post-stream delivery body. It is signed as sent, and the platform
/// reads its fields by name.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PostStreamEvent<'a> {
    pub request_id: &'a str,
    pub subscription_id: &'a str,
    pub nonce: String,
    pub meters: BTreeMap<String, u64>,
    /// The request's customer, route and plan, and when the usage was reported
    /// (the same on every retry). With them the usage also appears in
    /// analytics; billing needs none of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscriber_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_plan_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<String>,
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
            subscriber_id: None,
            route_id: None,
            compiled_plan_id: None,
            occurred_at: None,
            units_consumed: units,
            measurements_version: measured.then_some(MEASUREMENTS_VERSION),
            measurements: measured.then_some(measurements),
        }
    }

    /// Names the request's customer, route and plan, and when the usage was
    /// reported, so it appears in analytics. A request that names no customer
    /// names none of them: an id that is not known is left out, never sent
    /// empty.
    pub(crate) fn of(
        mut self,
        subscriber_id: Option<&'a str>,
        route_id: &'a str,
        compiled_plan_id: Option<&'a str>,
        reported_at: SystemTime,
    ) -> Self {
        self.subscriber_id = subscriber_id.filter(|id| !id.is_empty());
        if self.subscriber_id.is_some() {
            self.route_id = Some(route_id).filter(|id| !id.is_empty());
            self.compiled_plan_id = compiled_plan_id.filter(|id| !id.is_empty());
            self.occurred_at = reported_at
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(format_rfc3339);
        }
        self
    }
}

/// The request that usage reported after its response started belongs to.
pub(crate) struct LateUsage {
    /// The report address the gateway signed into the request.
    pub report_url: String,
    pub request_id: String,
    pub route_id: String,
    /// The caller's subscription, which the usage is billed to.
    pub subscription_id: Option<String>,
    /// The customer, when the request names one.
    pub subscriber_id: Option<String>,
    /// The plan the request was served on.
    pub compiled_plan_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(event: &PostStreamEvent<'_>) -> String {
        serde_json::to_string(event).unwrap()
    }

    #[test]
    fn names_the_customer_route_plan_and_time_after_the_meters() {
        let event = PostStreamEvent::new("req_1", "sub_1", "n".into(), &[], None).of(
            Some("org_1"),
            "route_1",
            Some("plan_1"),
            UNIX_EPOCH,
        );
        assert_eq!(
            body(&event),
            r#"{"requestId":"req_1","subscriptionId":"sub_1","nonce":"n","meters":{},"subscriberId":"org_1","routeId":"route_1","compiledPlanId":"plan_1","occurredAt":"1970-01-01T00:00:00.000Z"}"#
        );
    }

    #[test]
    fn leaves_out_what_is_not_known() {
        let bare = r#"{"requestId":"req_1","subscriptionId":"sub_1","nonce":"n","meters":{}}"#;
        let event = || PostStreamEvent::new("req_1", "sub_1", "n".into(), &[], None);
        assert_eq!(body(&event()), bare);
        // The rest is for analytics, which needs the customer.
        let of = |subscriber, route, plan| body(&event().of(subscriber, route, plan, UNIX_EPOCH));
        assert_eq!(of(None, "route_1", Some("plan_1")), bare);
        assert_eq!(of(Some(""), "route_1", Some("plan_1")), bare);
        assert_eq!(
            of(Some("org_1"), "", Some("")),
            r#"{"requestId":"req_1","subscriptionId":"sub_1","nonce":"n","meters":{},"subscriberId":"org_1","occurredAt":"1970-01-01T00:00:00.000Z"}"#
        );
    }
}
