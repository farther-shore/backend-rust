use super::*;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

type Pending = Pin<Box<dyn Future<Output = Result<ReportResult, ReportError>>>>;
struct Harness {
    reporter: Arc<Reporter>,
    lane: ResponseLane,
    pending: Vec<Pending>,
    warnings: Arc<Mutex<Vec<String>>>,
    deliveries: Arc<Mutex<Vec<Value>>>,
    /// The events the reporter sent, one call apiece.
    posted: Arc<Mutex<usize>>,
    header: Value,
}
impl Harness {
    fn new() -> Self {
        let lane = ResponseLane::new();
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let sends = deliveries.clone();
        let posted = Arc::new(Mutex::new(0));
        let sent = posted.clone();
        let reporter = Arc::new(Reporter::new(
            "secret".into(),
            "POST".into(),
            "/".into(),
            Some(lane.clone()),
            Box::new(move |measurements, units| {
                lock(&sends).push(json!({"measurements": measurements, "unitsConsumed": units}));
                Box::pin(async { Ok(()) })
            }),
            Arc::new(move |_| *lock(&sent) += 1),
        ));
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let sink = warnings.clone();
        reporter.configure_costs(Arc::new(move |_| lock(&sink).push("costs".into())));
        Self {
            reporter,
            lane,
            pending: vec![],
            warnings,
            deliveries,
            posted,
            header: Value::Null,
        }
    }
    async fn step(&mut self, op: &str) -> Value {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut outcome = "ok";
        match op {
            "track" => {
                let properties = crate::properties::EventProperties::new();
                self.reporter.track("ok", &properties, Default::default());
            }
            "cost" => {
                let cost = crate::costs::CostOptions::default().amount("1", "USD");
                if self.reporter.cost("a", cost).is_err() {
                    outcome = crate::events::ProductEventErrorCode::InvalidBatch.as_str();
                }
            }
            "report_in_band" | "report_after_close" => {
                if op == "report_after_close" {
                    lock(&self.lane.0).closed = true;
                }
                let reporter = self.reporter.clone();
                let mut future: Pending = Box::pin(async move {
                    reporter
                        .report(vec![Usage::meter("calls").value("calls", 1)])
                        .await
                });
                match future.as_mut().poll(&mut cx) {
                    Poll::Ready(Err(_)) => outcome = "report_failed",
                    Poll::Ready(Ok(_)) => {}
                    Poll::Pending => self.pending.push(future),
                }
            }
            "post_stream_flush" => {
                for future in self.pending.drain(..) {
                    future.await.unwrap();
                }
            }
            "headers_close" => lock(&self.lane.0).closed = true,
            "finish" => {
                lock(&self.lane.0).closed = true;
                self.reporter.warn_costs();
            }
            "stamp_failure_next" => lock(&self.lane.0).fail_next_stamp = true,
            _ => panic!("unknown op {op}"),
        }
        let lane = lock(&self.lane.0);
        if let Some((_, body)) = lane
            .headers
            .iter()
            .find(|(k, _)| k == names::HEADER_METERING)
        {
            self.header = serde_json::from_str(body.to_str().unwrap()).unwrap();
        }
        let phase = match lock(&self.reporter.state).phase {
            ReporterPhase::Open => "open",
            ReporterPhase::Stamped => "stamped",
            ReporterPhase::PostStreamPending => "post_stream_pending",
            ReporterPhase::Finalized => "finalized",
        };
        let count = |key: &str| self.header[key].as_array().map_or(0, Vec::len);
        let analytics = |body: &Value| {
            let count = |key: &str| body[key].as_array().map_or(0, Vec::len);
            usize::from(count(names::EVENTS) + count(names::COSTS) > 0)
        };
        let delivery_analytics = lock(&self.deliveries).iter().map(analytics).sum::<usize>()
            + usize::from(count(names::EVENTS) > 0);
        json!({"phase":phase,"outcome":outcome,"header":!self.header.is_null(),"usage":count("measurements"),"costs":count(names::COSTS),"eventsPosted":*lock(&self.posted),"token":lane.headers.iter().any(|(k,_)| k == names::HEADER_METERING_TOKEN),"deliveries":lock(&self.deliveries).len(),"deliveryAnalytics":delivery_analytics,"warnings":*lock(&self.warnings)})
    }
}
#[tokio::test]
async fn shared_reporter_phase_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("../data/reporter-phases.json")).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let mut harness = Harness::new();
        for step in case["steps"].as_array().unwrap() {
            assert_eq!(
                harness.step(step["op"].as_str().unwrap()).await,
                step["expected"],
                "{}: {}",
                case["name"],
                step["op"]
            );
        }
    }
}

#[derive(Default)]
struct Model {
    phase: usize,
    closed: bool,
    held: usize,
    posted: usize,
    stamped: [usize; 2],
    warnings: Vec<&'static str>,
    warned: bool,
    deliveries: usize,
    fail: bool,
}
impl Model {
    fn step(&mut self, op: &str) -> Value {
        let mut outcome = "ok";
        match op {
            // A tracked event goes on its own call, whatever the phase.
            "track" => self.posted += 1,
            "cost" => {
                if self.closed || self.phase > 1 {
                    outcome = crate::events::ProductEventErrorCode::InvalidBatch.as_str();
                } else if self.phase == 1 && self.fail {
                    self.fail = false;
                    outcome = crate::events::ProductEventErrorCode::InvalidBatch.as_str();
                } else {
                    self.held += 1;
                    if self.phase == 1 {
                        self.stamped[1] = self.held;
                    }
                }
            }
            "report_after_close" | "report_in_band" => {
                if op == "report_after_close" {
                    self.closed = true;
                }
                if !self.closed && self.phase < 2 {
                    if self.fail {
                        self.fail = false;
                        if self.phase == 1 {
                            outcome = "report_failed";
                        } else {
                            self.phase = 2;
                        }
                    } else {
                        self.phase = 1;
                        self.stamped = [self.stamped[0] + 1, self.held];
                    }
                } else if self.phase == 1 || self.phase == 3 {
                    outcome = "report_failed";
                } else {
                    self.phase = 2;
                }
            }
            "post_stream_flush" => {
                if self.phase == 2 {
                    self.phase = 3;
                    self.deliveries += 1;
                }
            }
            "headers_close" => self.closed = true,
            "finish" => {
                self.closed = true;
                self.warn();
                if self.phase != 1 {
                    self.held = 0;
                }
            }
            "stamp_failure_next" => self.fail = true,
            _ => unreachable!(),
        }
        json!({"phase":(["open","stamped","post_stream_pending","finalized"][self.phase]),
            "outcome":outcome,"header":self.stamped[0]>0,"usage":self.stamped[0],
            "costs":self.stamped[1],"eventsPosted":self.posted,"token":self.stamped[0]>0,
            "deliveries":self.deliveries,"deliveryAnalytics":0,"warnings":self.warnings})
    }
    fn warn(&mut self) {
        if self.held > self.stamped[1] && !self.warned {
            self.warnings.push("costs");
            self.warned = true;
        }
    }
}
#[tokio::test]
async fn seeded_reporter_phase_model_sequences() {
    let ops = [
        "track",
        "cost",
        "report_in_band",
        "report_after_close",
        "headers_close",
        "finish",
        "post_stream_flush",
        "stamp_failure_next",
    ];
    let mut seed = 0x9e3779b97f4a7c15_u64;
    for sequence in 0..80 {
        let mut real = Harness::new();
        let mut model = Model::default();
        for step in 0..25 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let op = ops[(seed as usize) % ops.len()];
            assert_eq!(
                real.step(op).await,
                model.step(op),
                "sequence {sequence} step {step}: {op}"
            );
        }
    }
}

#[tokio::test]
async fn pending_reports_join_one_delivery_and_share_failure() {
    let sends = Arc::new(Mutex::new(Vec::new()));
    let captured = sends.clone();
    let reporter = Reporter::new(
        "secret".into(),
        "POST".into(),
        "/".into(),
        None,
        Box::new(move |measurements, _| {
            lock(&captured).push(measurements.len());
            Box::pin(async { Err(ReportError::not_recorded("transport refused")) })
        }),
        Arc::new(|_| {}),
    );
    let (first, second) = tokio::join!(
        reporter.report(vec![Usage::meter("calls").value("calls", 1)]),
        reporter.report(vec![Usage::meter("calls").value("calls", 2)])
    );
    assert!(first.is_err());
    assert_eq!(first, second);
    assert_eq!(*lock(&sends), vec![2]);
    assert_eq!(lock(&reporter.state).phase, ReporterPhase::Finalized);
}
