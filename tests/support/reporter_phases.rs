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
    header: Value,
}
impl Harness {
    fn new() -> Self {
        let lane = ResponseLane::new();
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let sends = deliveries.clone();
        let reporter = Arc::new(Reporter::new(
            "secret".into(),
            "POST".into(),
            "/".into(),
            Some(lane.clone()),
            Box::new(move |measurements, units| {
                lock(&sends).push(json!({"measurements": measurements, "unitsConsumed": units}));
                Box::pin(async { Ok(()) })
            }),
        ));
        let warnings = Arc::new(Mutex::new(Vec::new()));
        for costs in [false, true] {
            let sink = warnings.clone();
            let warn: Arc<dyn Fn(&str) + Send + Sync> =
                Arc::new(move |_| lock(&sink).push(if costs { "costs" } else { "events" }.into()));
            if costs {
                reporter.configure_costs(warn);
            } else {
                reporter.configure_events(warn);
            }
        }
        Self {
            reporter,
            lane,
            pending: vec![],
            warnings,
            deliveries,
            header: Value::Null,
        }
    }
    async fn step(&mut self, op: &str) -> Value {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut outcome = "ok";
        match op {
            "track" | "cost" => {
                let failed = if op == "track" {
                    self.reporter.track("ok", None, Default::default()).is_err()
                } else {
                    self.reporter
                        .cost("a", crate::costs::CostOptions::default().amount("1", "USD"))
                        .is_err()
                };
                if failed {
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
                self.reporter.warn_events();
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
        json!({"phase":phase,"outcome":outcome,"header":!self.header.is_null(),"usage":count("measurements"),"events":count(names::EVENTS),"costs":count(names::COSTS),"token":lane.headers.iter().any(|(k,_)| k == names::HEADER_METERING_TOKEN),"deliveries":lock(&self.deliveries).len(),"deliveryAnalytics":lock(&self.deliveries).iter().map(|body| body[names::EVENTS].as_array().map_or(0, Vec::len) + body[names::COSTS].as_array().map_or(0, Vec::len)).sum::<usize>(),"warnings":*lock(&self.warnings)})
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
    held: [usize; 2],
    stamped: [usize; 3],
    warnings: Vec<&'static str>,
    warned: [bool; 2],
    deliveries: usize,
    fail: bool,
}
impl Model {
    fn step(&mut self, op: &str) -> Value {
        let mut outcome = "ok";
        match op {
            "track" | "cost" => {
                let kind = usize::from(op == "cost");
                if self.closed || self.phase > 1 {
                    outcome = crate::events::ProductEventErrorCode::InvalidBatch.as_str();
                } else if self.phase == 1 && self.fail {
                    self.fail = false;
                    outcome = crate::events::ProductEventErrorCode::InvalidBatch.as_str();
                } else {
                    self.held[kind] += 1;
                    if self.phase == 1 {
                        self.stamped[kind + 1] = self.held[kind];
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
                        self.stamped = [self.stamped[0] + 1, self.held[0], self.held[1]];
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
                    self.held = [0, 0];
                }
            }
            "stamp_failure_next" => self.fail = true,
            _ => unreachable!(),
        }
        json!({"phase":(["open","stamped","post_stream_pending","finalized"][self.phase]),
            "outcome":outcome,"header":self.stamped[0]>0,"usage":self.stamped[0],
            "events":self.stamped[1],"costs":self.stamped[2],"token":self.stamped[0]>0,
            "deliveries":self.deliveries,"deliveryAnalytics":0,"warnings":self.warnings})
    }
    fn warn(&mut self) {
        for (i, name) in ["events", "costs"].iter().enumerate() {
            if self.held[i] > self.stamped[i + 1] && !self.warned[i] {
                self.warnings.push(name);
                self.warned[i] = true;
            }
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
