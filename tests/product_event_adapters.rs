//! Analytics events through each adapter, without binding sockets: an event
//! goes to the platform on a call of its own, whatever becomes of the
//! response.
#![cfg(all(
    feature = "testing",
    any(feature = "tower", feature = "axum", feature = "actix-web")
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use farthershore_backend::{
    testing::{header_usage, Platform, PlatformCall},
    Client, Context, EventProperties, Method, Usage,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long the platform takes to answer a call.
const LATENCY: Duration = Duration::from_secs(1);

/// What the handler does once it has tracked its two events.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    Answers,
    /// It fails before it answers.
    Fails,
    /// It flushes the client, and answers with how many events the platform
    /// has by then.
    Flushes,
    /// The caller goes away before the response starts.
    NeverAnswers,
    /// It answers, and tracks a third event once the response has started.
    TracksOnceMore,
}

/// One request to a backend, and the platform the backend talks to.
#[derive(Clone)]
struct Scene {
    platform: Platform,
    client: Client,
    /// Whether the handler also reports usage, between its two events.
    usage: bool,
    then: Then,
    warnings: Arc<Mutex<Vec<String>>>,
    request: http::HeaderMap,
    /// The handler tracked, and will never answer.
    gone: Arc<Notify>,
    /// The caller has the start of the response.
    started: Arc<Notify>,
    /// The third event is tracked.
    tracked_once_more: Arc<Notify>,
    /// When the handler had tracked its two events.
    tracked_at: Arc<Mutex<Option<Instant>>>,
}

/// What the caller saw of the response.
struct Seen {
    status: u16,
    headers: http::HeaderMap,
    body: String,
}

impl Scene {
    /// Call it on a paused clock: the platform takes a second to answer, so
    /// the clock says who waited for it.
    fn new(usage: bool, then: Then) -> Self {
        let platform = Platform::new();
        platform.set_latency(LATENCY);
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&warnings);
        let builder = platform
            .client_builder()
            .on_warning(move |message| sink.lock().unwrap().push(message.to_owned()));
        let request = platform.request(Method::GET, "/events");
        Self {
            request: request.member("org_1", "mem_1", &[]).sign(),
            client: builder.build().unwrap(),
            platform,
            usage,
            then,
            warnings,
            gone: Arc::default(),
            started: Arc::default(),
            tracked_once_more: Arc::default(),
            tracked_at: Arc::default(),
        }
    }

    /// The handler every adapter runs.
    async fn handle(&self, context: &Context) -> Result<String, &'static str> {
        context.track("event.without_properties", EventProperties::new());
        if self.usage {
            let usage = Usage::meter("calls").value("calls", 1);
            context.report(usage).await.unwrap();
        }
        context.track(
            "report.exported",
            EventProperties::new().set("label", "東京😀"),
        );
        let tracked_at = Instant::now();
        *self.tracked_at.lock().unwrap() = Some(tracked_at);
        match self.then {
            Then::Answers => {}
            Then::Fails => return Err("the import failed"),
            Then::Flushes => {
                // It waits for both events, and not for this response.
                assert!(self.client.flush(Duration::from_secs(30)).await);
                assert_eq!(tracked_at.elapsed(), LATENCY);
                return Ok(self.platform.tracked().len().to_string());
            }
            Then::NeverAnswers => {
                self.gone.notify_one();
                std::future::pending::<()>().await;
            }
            Then::TracksOnceMore => {
                let (scene, context) = (self.clone(), context.clone());
                tokio::spawn(async move {
                    scene.started.notified().await;
                    context.track("report.downloaded", EventProperties::new());
                    scene.tracked_once_more.notify_one();
                });
            }
        }
        Ok("ok".to_owned())
    }

    /// How often the backend called the report address.
    fn report_calls(&self) -> usize {
        let calls = self.platform.calls();
        let reports = calls.iter().filter(|call| **call == PlatformCall::Usage);
        reports.count()
    }

    /// Checks what became of the request, given what the caller saw.
    async fn assert_delivered(&self, seen: Option<Seen>) {
        let flushed_in_the_handler = self.then == Then::Flushes;
        if self.then == Then::TracksOnceMore {
            self.started.notify_one();
            self.tracked_once_more.notified().await;
        }
        // An event is sent in the background: no response waited for the
        // platform to answer.
        let tracked_at = self.tracked_at.lock().unwrap().unwrap();
        if !flushed_in_the_handler {
            assert_eq!(tracked_at.elapsed(), Duration::ZERO, "{:?}", self.then);
        }
        if let Some(seen) = &seen {
            self.assert_response(seen);
        }
        // Flushing outside a handler waits for every send.
        assert!(self.client.flush(Duration::from_secs(30)).await);
        assert_eq!(tracked_at.elapsed(), LATENCY, "{:?}", self.then);

        let tracked = self.platform.tracked();
        let names: Vec<&str> = tracked.iter().map(|event| event.name.as_str()).collect();
        let mut expected = vec!["event.without_properties", "report.exported"];
        if self.then == Then::TracksOnceMore {
            expected.push("report.downloaded");
        }
        assert_eq!(names, expected, "{:?}", self.then);
        assert!(tracked[0].properties.is_empty());
        let label = EventProperties::new().set("label", "東京😀");
        assert_eq!(tracked[1].properties, label);
        let request_id = self.request["x-fs-request-id"].to_str().unwrap();
        for event in &tracked {
            assert_eq!(event.subscriber_id, "org_1", "{event:?}");
            assert_eq!(event.request_id.as_deref(), Some(request_id));
        }

        // Usage of a response the caller never got the start of is delivered
        // afterwards; a handler that failed reported none.
        let late_usage = usize::from(self.usage && self.then == Then::NeverAnswers);
        assert_eq!(self.platform.reports().len(), late_usage);
        // One call an event, and no event twice.
        assert_eq!(self.report_calls(), expected.len() + late_usage);
        let warnings = self.warnings.lock().unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// The response carries its usage, and never an event.
    fn assert_response(&self, seen: &Seen) {
        let failed = self.then == Then::Fails;
        assert_eq!(seen.status, if failed { 500 } else { 200 });
        if self.then == Then::Flushes {
            assert_eq!(seen.body, "2", "the platform had both events");
        }
        let payload = seen.headers.get("x-fs-metering");
        assert_eq!(payload.is_some(), self.usage && !failed, "{:?}", self.then);
        if let Some(payload) = payload {
            assert_eq!(header_usage(&seen.headers).unwrap()["calls"]["calls"], 1);
            let payload: Value = serde_json::from_slice(payload.as_bytes()).unwrap();
            assert!(payload.get("events").is_none(), "{payload}");
            assert!(payload.get("eventsVersion").is_none(), "{payload}");
        }
    }
}

/// Every way a request can go, with usage and without.
fn scenes() -> Vec<Scene> {
    let ways = [
        Then::Answers,
        Then::Fails,
        Then::Flushes,
        Then::NeverAnswers,
        Then::TracksOnceMore,
    ];
    let scene = |then| [false, true].map(|usage| Scene::new(usage, then));
    ways.into_iter().flat_map(scene).collect()
}

#[cfg(feature = "tower")]
#[tokio::test(start_paused = true)]
async fn tower_sends_each_event_on_its_own_call_whatever_the_response() {
    use http_body_util::{BodyExt, Full};
    use tower::{service_fn, Layer, ServiceExt};
    type Body = Full<bytes::Bytes>;
    for scene in scenes() {
        let handling = scene.clone();
        let service = service_fn(
            move |request: http::Request<farthershore_backend::tower::RequestBody<Body>>| {
                let scene = handling.clone();
                async move {
                    let context = request.extensions().get::<Context>().unwrap();
                    let body = scene.handle(context).await?;
                    Ok::<_, &'static str>(http::Response::new(Body::from(body)))
                }
            },
        );
        let layer = farthershore_backend::tower::FartherShoreLayer::new(scene.client.clone());
        let mut request = http::Request::new(Body::default());
        *request.uri_mut() = "/events".parse().unwrap();
        *request.headers_mut() = scene.request.clone();
        let serving = layer.layer(service).oneshot(request);
        let served = tokio::select! {
            biased;
            () = scene.gone.notified() => None,
            served = serving => served.ok(),
        };
        let seen = match served {
            None => None,
            Some(response) => {
                let (head, body) = response.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                Some(Seen {
                    status: head.status.as_u16(),
                    headers: head.headers,
                    body: String::from_utf8(body.to_vec()).unwrap(),
                })
            }
        };
        assert_eq!(
            seen.is_none(),
            matches!(scene.then, Then::Fails | Then::NeverAnswers)
        );
        scene.assert_delivered(seen).await;
    }
}

#[cfg(feature = "axum")]
fn axum_app(scene: &Scene) -> axum::Router {
    let handling = scene.clone();
    let handler = move |context: Context| async move {
        match handling.handle(&context).await {
            Ok(body) => body,
            // An axum handler that fails before it answers is one that
            // panicked.
            Err(failure) => panic!("{failure}"),
        }
    };
    axum::Router::new()
        .route("/events", axum::routing::get(handler))
        .layer(farthershore_backend::axum::FartherShoreLayer::new(
            scene.client.clone(),
        ))
}

#[cfg(feature = "axum")]
fn axum_request(signed: &http::HeaderMap) -> http::Request<axum::body::Body> {
    let mut request = http::Request::new(axum::body::Body::empty());
    *request.uri_mut() = "/events".parse().unwrap();
    *request.headers_mut() = signed.clone();
    request
}

#[cfg(feature = "axum")]
#[tokio::test(start_paused = true)]
async fn axum_sends_each_event_on_its_own_call_whatever_the_response() {
    use tower::ServiceExt;
    for scene in scenes() {
        let request = axum_request(&scene.request);
        let mut serving = tokio::spawn(axum_app(&scene).oneshot(request));
        let served = tokio::select! {
            biased;
            () = scene.gone.notified() => None,
            served = &mut serving => Some(served),
        };
        let seen = match served {
            // The caller went away: the request is dropped where it stands.
            None => {
                serving.abort();
                assert!(serving.await.unwrap_err().is_cancelled());
                None
            }
            Some(Err(panicked)) => {
                assert!(panicked.is_panic());
                None
            }
            Some(Ok(response)) => {
                let (head, body) = response.unwrap().into_parts();
                let body = axum::body::to_bytes(body, 64).await.unwrap();
                Some(Seen {
                    status: head.status.as_u16(),
                    headers: head.headers,
                    body: String::from_utf8(body.to_vec()).unwrap(),
                })
            }
        };
        assert_eq!(
            seen.is_none(),
            matches!(scene.then, Then::Fails | Then::NeverAnswers)
        );
        scene.assert_delivered(seen).await;
    }
}

/// A dedupe key is the customer's own, through the middleware: the same name
/// and key is one event for one customer and two for two.
#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_a_dedupe_key_is_the_customers_own() {
    use farthershore_backend::TrackOptions;
    use tower::ServiceExt;
    let platform = Platform::new();
    let client = platform.client();
    let app = axum::Router::new()
        .route(
            "/events",
            axum::routing::get(|context: Context| async move {
                let key = TrackOptions::new().dedupe_key("2026-12-26");
                context.track_with_options("sync.finished", EventProperties::new(), key);
                "ok"
            }),
        )
        .layer(farthershore_backend::axum::FartherShoreLayer::new(
            client.clone(),
        ));
    for customer in ["org_1", "org_2", "org_1"] {
        let signed = platform
            .request(Method::GET, "/events")
            .member(customer, "mem_1", &[])
            .sign();
        let response = app.clone().oneshot(axum_request(&signed)).await.unwrap();
        assert_eq!(response.status(), 200);
        drop(response);
        assert!(client.flush(Duration::from_secs(5)).await);
    }
    let tracked = platform.tracked();
    let customers: Vec<&str> = tracked
        .iter()
        .map(|event| event.subscriber_id.as_str())
        .collect();
    assert_eq!(customers, ["org_1", "org_2"]);
    assert_ne!(tracked[0].id, tracked[1].id);
}

#[cfg(feature = "actix-web")]
#[actix_web::test]
async fn actix_sends_each_event_on_its_own_call_whatever_the_response() {
    use actix_web::{test, web, App, HttpResponse};
    tokio::time::pause();
    for scene in scenes() {
        let handling = scene.clone();
        let handler = move |context: Context| {
            let scene = handling.clone();
            async move {
                let body = scene.handle(&context).await;
                let body = body.map_err(actix_web::error::ErrorInternalServerError)?;
                Ok::<_, actix_web::Error>(HttpResponse::Ok().body(body))
            }
        };
        let app = App::new()
            .wrap(farthershore_backend::actix::FartherShore::new(
                scene.client.clone(),
            ))
            .route("/events", web::get().to(handler));
        let app = test::init_service(app).await;
        let mut request = test::TestRequest::get().uri("/events");
        for (key, value) in &scene.request {
            request = request.insert_header((key.as_str(), value.to_str().unwrap()));
        }
        let serving = test::call_service(&app, request.to_request());
        let seen = tokio::select! {
            biased;
            () = scene.gone.notified() => None,
            response = serving => {
                let status = response.status().as_u16();
                let mut headers = http::HeaderMap::new();
                for (name, value) in response.headers() {
                    let name = http::HeaderName::from_bytes(name.as_str().as_bytes());
                    let value = http::HeaderValue::from_bytes(value.as_bytes());
                    headers.insert(name.unwrap(), value.unwrap());
                }
                let body = test::read_body(response).await;
                let body = String::from_utf8(body.to_vec()).unwrap();
                Some(Seen { status, headers, body })
            }
        };
        assert_eq!(seen.is_none(), scene.then == Then::NeverAnswers);
        scene.assert_delivered(seen).await;
    }
}
