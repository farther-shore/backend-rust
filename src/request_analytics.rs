use crate::events::AnalyticsWarning;
use crate::names;
use crate::reporter_phase::{reporter_transition, ReporterAction, ReporterPhase};
use crate::usage::{lock, ReportResult, Reporter, ResponseLane, StreamMeter};
use crate::vocabulary::Transport;
use std::sync::Arc;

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
        state.warning.pending(!state.events.is_empty());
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
    /// product events and costs that rode it. Nothing is delivered later.
    pub(crate) fn discard_unsent(&self) {
        let mut state = lock(&self.state);
        if !self.lane.as_ref().is_some_and(ResponseLane::close_unsent) {
            return;
        }
        state.events.clear();
        state.costs.clear();
        state.phase =
            reporter_transition(state.phase, ReporterAction::AbandonUnsent).unwrap_or(state.phase);
        state.stamped.clear();
        state.stamped_units = None;
    }

    pub(crate) fn configure_events(&self, warn: Arc<dyn Fn(&str) + Send + Sync>) {
        let mut state = lock(&self.state);
        state.warning = Arc::new(AnalyticsWarning::new(warn));
        if let Some(lane) = &self.lane {
            lane.set_analytics_warning(Arc::clone(&state.warning), false);
        }
    }
    pub(crate) fn configure_costs(&self, warn: Arc<dyn Fn(&str) + Send + Sync>) {
        let mut state = lock(&self.state);
        state.costs_warning = Arc::new(AnalyticsWarning::costs(warn));
        if let Some(lane) = &self.lane {
            lane.set_analytics_warning(Arc::clone(&state.costs_warning), true);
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
    pub(crate) fn warn_events(&self) {
        let mut state = lock(&self.state);
        let warning = Arc::clone(&state.warning);
        let costs_warning = Arc::clone(&state.costs_warning);
        if state.phase != ReporterPhase::Stamped {
            state.events.clear();
            state.costs.clear();
        }
        state.phase =
            reporter_transition(state.phase, ReporterAction::Finish).unwrap_or(state.phase);
        drop(state);
        warning.emit();
        costs_warning.emit();
    }
    pub(crate) fn track(
        &self,
        name: &str,
        props: Option<serde_json::Value>,
        options: crate::events::TrackOptions,
    ) -> Result<(), crate::events::ProductEventError> {
        let mut state = lock(&self.state);
        if !self.headers_open()
            || !matches!(state.phase, ReporterPhase::Open | ReporterPhase::Stamped)
        {
            return Err(crate::events::ProductEventError { code: crate::events::ProductEventErrorCode::InvalidBatch, message: "track() requires an open response on a runtime-verified context; await it before sending headers, or use events.sign() and events.send() for background events.".into() });
        }
        let event = state.factory.create(name, props, options)?;
        let mut events = state.events.clone();
        events.push(event);
        crate::events::validate_events(
            &serde_json::json!({names::EVENTS_VERSION_FIELD: names::EVENTS_VERSION, names::EVENTS: events}),
            false,
        )?;
        let previous = std::mem::replace(&mut state.events, events);
        let previous_pending = state.warning.has_pending_analytics();
        state.warning.pending(true);
        let can_stamp = state.phase == ReporterPhase::Stamped;
        let response_open = self.headers_open() && state.phase != ReporterPhase::Finalized;
        if can_stamp && !self.stamp(&mut state, &[], None).unwrap_or(false) {
            state.events = previous;
            state.warning.pending(previous_pending);
            return Err(crate::events::ProductEventError {
                code: crate::events::ProductEventErrorCode::InvalidBatch,
                message: if response_open {
                    "Event headers could not be stamped; await track() before sending the response and check the signing secret."
                } else {
                    "track() requires an open response on a runtime-verified context; await it before sending headers, or use events.sign() and events.send() for background events."
                }.into(),
            });
        }
        let warning = Arc::clone(&state.warning);
        drop(state);
        if !self.headers_open() {
            warning.emit();
        }
        Ok(())
    }
}
