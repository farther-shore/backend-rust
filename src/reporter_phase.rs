#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ReporterPhase {
    #[default]
    Open,
    Stamped,
    PostStreamPending,
    Finalized,
}
#[derive(Clone, Copy)]
pub(crate) enum ReporterAction {
    Stamp,
    Late,
    Flush,
    Finish,
    AbandonUnsent,
}
// The sole normal lifecycle transition table. Finish does not transition.
pub(crate) fn reporter_transition(
    phase: ReporterPhase,
    action: ReporterAction,
) -> Option<ReporterPhase> {
    use ReporterAction::*;
    use ReporterPhase::*;
    match (phase, action) {
        (Open | Stamped, Stamp) => Some(Stamped),
        (Open | PostStreamPending, Late) => Some(PostStreamPending),
        (PostStreamPending, Flush) => Some(Finalized),
        (phase, Finish) => Some(phase),
        (Stamped, AbandonUnsent) => Some(Open),
        (phase, AbandonUnsent) => Some(phase),
        _ => None,
    }
}
