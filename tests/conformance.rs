//! Runs the adapter cases shared by every Farther Shore backend SDK against
//! each supported framework, on a real server bound to a local port.
// The limits on library code do not apply to test drivers, which should
// fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use farthershore_backend::testing::{header_usage, Platform};
use farthershore_backend::{Caller, Client, Context, Error, Method, Usage};
use futures_util::stream;
use serde_json::{json, Value};

const SUITE: &str = include_str!("data/adapter-conformance.json");

type Stop = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// The reference app, started with the adapter under test. The JSON file
/// describes its five routes.
struct App {
    url: String,
    /// True when the adapter decodes the request body before the handler
    /// runs, so a malformed body never reaches it.
    parses_body: bool,
    stop: Stop,
}

fn call() -> Usage {
    Usage::meter("calls").value("calls", 1)
}

fn tokens(count: u64) -> Usage {
    Usage::meter("tokens").value("output_tokens", count)
}

fn platform_headers<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    names
        .filter(|name| name.to_ascii_lowercase().starts_with("x-fs-"))
        .map(str::to_owned)
        .collect()
}

async fn run<F, Fut>(start: F)
where
    F: Fn(Client, Arc<AtomicUsize>) -> Fut,
    Fut: Future<Output = App>,
{
    let suite: Value = serde_json::from_str(SUITE).unwrap();
    let caller = &suite["caller"];
    let permissions: Vec<&str> = caller["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let cases = suite["cases"].as_array().unwrap();
    assert_eq!(
        cases.len(),
        14,
        "the conformance file changed: update this driver"
    );

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let request = &case["request"];
        let expect = &case["expect"];
        let platform = Platform::new();
        let fs = platform.client();
        let handler_runs = Arc::new(AtomicUsize::new(0));
        let app = start(fs.clone(), Arc::clone(&handler_runs)).await;

        let body: Vec<u8> = match (request["bodyBytes"].as_u64(), request["body"].as_str()) {
            (Some(size), _) => vec![b'a'; size as usize],
            (None, Some(body)) => body.as_bytes().to_vec(),
            (None, None) => Vec::new(),
        };
        let method = request["method"].as_str().unwrap();
        let mut target = request["path"].as_str().unwrap().to_owned();
        if let Some(query) = request["query"].as_str() {
            target = format!("{target}?{query}");
        }
        let content_type = request["contentType"].as_str().unwrap_or_default();
        let signing = request["signing"].as_str().unwrap();

        let mut signed = platform
            .request(Method::from_bytes(method.as_bytes()).unwrap(), &target)
            .content_type(content_type)
            .body(&body);
        if signing == "valid-other-key" {
            signed = signed.secret_key("fsrt_test_another");
        }
        if [
            "valid",
            "valid-stream-marker",
            "valid-other-key",
            "bad-signature",
        ]
        .contains(&signing)
        {
            signed = signed.member(
                caller["org"].as_str().unwrap(),
                caller["subject"].as_str().unwrap(),
                &permissions,
            );
        }
        if let Some(signed_body) = request["signedBody"].as_str() {
            signed = signed.signed_body(signed_body.as_bytes());
        }
        if signing == "bad-signature" {
            signed = signed.sent_as("another-request");
        }
        let headers = match signing {
            "none" => http::HeaderMap::new(),
            _ => signed.sign(),
        };

        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let send = || {
            let mut builder = client
                .request(method.parse().unwrap(), format!("{}{target}", app.url))
                .headers(headers.clone());
            if !content_type.is_empty() {
                builder = builder.header("content-type", content_type);
            }
            if request["body"].is_string() || request["bodyBytes"].is_u64() {
                builder = builder.body(body.clone());
            }
            builder.send()
        };

        if request["sendTwice"].as_bool() == Some(true) {
            let first = send().await.unwrap();
            assert_eq!(first.status(), 200, "{id}: first send");
            first.bytes().await.unwrap();
        }
        let runs_before = handler_runs.load(Ordering::SeqCst);

        let mut response = send()
            .await
            .unwrap_or_else(|error| panic!("{id}: {error:?}"));
        assert_eq!(
            u64::from(response.status().as_u16()),
            expect["status"].as_u64().unwrap(),
            "{id}: status"
        );
        let response_headers = response.headers().clone();
        let response_body = if request["disconnectAfterFirstChunk"].as_bool() == Some(true) {
            let first = response.chunk().await.unwrap();
            assert!(
                first.is_some_and(|chunk| !chunk.is_empty()),
                "{id}: first chunk"
            );
            drop(response);
            Bytes::new()
        } else {
            response.bytes().await.unwrap()
        };
        drop(client);

        if !expect["json"].is_null() {
            let got: Value = serde_json::from_slice(&response_body)
                .unwrap_or_else(|_| panic!("{id}: response is not JSON: {response_body:?}"));
            assert_eq!(got, expect["json"], "{id}: body");
        }
        if let Some(text) = expect["text"].as_str() {
            assert_eq!(response_body, text.as_bytes(), "{id}: body");
        }
        let refused_before_handler = expect["handlerRuns"].as_bool() == Some(false)
            && (id != "malformed-json" || app.parses_body);
        if refused_before_handler {
            let ran = handler_runs.load(Ordering::SeqCst) - runs_before;
            assert_eq!(ran, 0, "{id}: the handler ran for a refused request");
        }

        (app.stop)().await;
        tokio::time::timeout(Duration::from_secs(15), fs.shutdown())
            .await
            .unwrap_or_else(|_| panic!("{id}: shutdown did not finish"));

        let in_headers = header_usage(&response_headers);
        let reports = platform.reports();
        let expected: Option<BTreeMap<String, BTreeMap<String, u64>>> =
            serde_json::from_value(expect["usageReportedOnce"].clone()).unwrap();
        match (expected, in_headers, reports.as_slice()) {
            (None, None, []) => {}
            (Some(expected), Some(usage), []) => assert_eq!(usage, expected, "{id}: header usage"),
            (Some(expected), None, [report]) => {
                assert_ne!(
                    expect["usageLane"], "response-headers",
                    "{id}: usage was delivered after the response; want it on the response headers"
                );
                assert_eq!(report.usage, expected, "{id}: reported usage");
            }
            (expected, in_headers, reports) => panic!(
                "{id}: usage must be reported exactly once: want {expected:?}, headers {in_headers:?}, reports {reports:?}"
            ),
        }
    }
}

fn chunks(fs: Context) -> impl stream::Stream<Item = Result<Bytes, Infallible>> + Send {
    let meter = fs.meter_stream();
    stream::unfold(0, move |sent| {
        let meter = meter.clone();
        async move {
            if sent == 3 {
                meter.end().await.unwrap();
                return None;
            }
            meter.add(tokens(2)).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            Some((
                Ok(Bytes::from_static(&[b"a", b"b", b"c"][sent][..])),
                sent + 1,
            ))
        }
    })
}

fn forever(fs: Context) -> impl stream::Stream<Item = Result<Bytes, Infallible>> + Send {
    fs.meter_stream().add(tokens(5)).unwrap();
    stream::once(async { Ok(Bytes::from_static(b"x")) }).chain(stream::pending())
}

use futures_util::StreamExt as _;

mod axum_app {
    use super::*;
    use ::axum::body::Body;
    use ::axum::extract::{RawQuery, State};
    use ::axum::routing::{get, post};
    use ::axum::{Json, Router};
    use farthershore_backend::axum::FartherShoreLayer;

    type Runs = Arc<AtomicUsize>;

    async fn echo(
        State(runs): State<Runs>,
        fs: Caller,
        RawQuery(query): RawQuery,
        headers: http::HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, Error> {
        runs.fetch_add(1, Ordering::SeqCst);
        fs.report(call()).await.expect("usage is recorded");
        Ok(Json(json!({
            "body": body,
            "org": fs.org_id(),
            "platformHeaders": platform_headers(headers.keys().map(|name| name.as_str())),
            "query": query.unwrap_or_default(),
        })))
    }

    async fn admin(State(runs): State<Runs>, fs: Caller) -> Result<Json<Value>, Error> {
        runs.fetch_add(1, Ordering::SeqCst);
        fs.require_permission("admin:write")?;
        Ok(Json(json!({ "ok": true })))
    }

    async fn upload(State(runs): State<Runs>, _fs: Caller, body: Body) -> Json<Value> {
        runs.fetch_add(1, Ordering::SeqCst);
        let mut bytes = 0;
        let mut body = body.into_data_stream();
        while let Some(Ok(chunk)) = body.next().await {
            bytes += chunk.len();
        }
        Json(json!({ "bytes": bytes }))
    }

    async fn streamed(State(runs): State<Runs>, fs: Caller) -> Body {
        runs.fetch_add(1, Ordering::SeqCst);
        Body::from_stream(chunks(fs.into_context()))
    }

    async fn stream_forever(State(runs): State<Runs>, fs: Caller) -> Body {
        runs.fetch_add(1, Ordering::SeqCst);
        Body::from_stream(forever(fs.into_context()))
    }

    pub(super) fn router(fs: Client, runs: Runs) -> Router {
        Router::new()
            .route("/v1/echo", post(echo))
            .route("/v1/admin", post(admin))
            .route("/v1/upload", post(upload))
            .route("/v1/stream", get(streamed))
            .route("/v1/stream-forever", get(stream_forever))
            .with_state(runs)
            .layer(FartherShoreLayer::new(fs))
    }

    pub(super) async fn start(router: Router) -> App {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            ::axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
        });
        App {
            url,
            parses_body: true,
            stop: Box::new(move || {
                Box::pin(async move {
                    let _ = stop.send(());
                    let _ = server.await;
                })
            }),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn axum_passes_every_case() {
    run(|fs, runs| axum_app::start(axum_app::router(fs, runs))).await;
}

mod tower_app {
    use super::*;
    use farthershore_backend::tower::{FartherShoreLayer, RequestBody};
    use http::{Request, Response, StatusCode};
    use http_body_util::combinators::BoxBody;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::{Frame, Incoming};
    use tower::{Layer, ServiceExt};

    type Body = BoxBody<Bytes, Infallible>;

    fn json(status: u16, body: String) -> Response<Body> {
        Response::builder()
            .status(StatusCode::from_u16(status).unwrap())
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)).boxed())
            .unwrap()
    }

    fn refused(error: &Error) -> Response<Body> {
        json(error.status().as_u16(), error.body())
    }

    fn streaming(
        stream: impl stream::Stream<Item = Result<Bytes, Infallible>> + Send + Sync + 'static,
    ) -> Response<Body> {
        Response::new(BodyExt::boxed(StreamBody::new(
            stream.map(|chunk| chunk.map(Frame::data)),
        )))
    }

    async fn handle(
        request: Request<RequestBody<Incoming>>,
        runs: Arc<AtomicUsize>,
    ) -> Result<Response<Body>, Infallible> {
        let context = request.extensions().get::<Context>().cloned();
        let fs = match context.ok_or(()).map(Caller::try_from) {
            Ok(Ok(caller)) => caller,
            Ok(Err(error)) => return Ok(refused(&error)),
            Err(()) => return Ok(json(500, r#"{"error":"unverified"}"#.into())),
        };
        runs.fetch_add(1, Ordering::SeqCst);
        let (parts, body) = request.into_parts();
        Ok(match (parts.method.as_str(), parts.uri.path()) {
            ("POST", "/v1/echo") => {
                let raw = body.collect().await.unwrap().to_bytes();
                let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
                    return Ok(json(400, r#"{"error":"invalid_json"}"#.into()));
                };
                fs.report(call()).await.expect("usage is recorded");
                let reply = json!({
                    "body": parsed,
                    "org": fs.org_id(),
                    "platformHeaders": platform_headers(parts.headers.keys().map(|name| name.as_str())),
                    "query": parts.uri.query().unwrap_or_default(),
                });
                json(200, reply.to_string())
            }
            ("POST", "/v1/admin") => match fs.require_permission("admin:write") {
                Ok(()) => json(200, r#"{"ok":true}"#.into()),
                Err(error) => refused(&error),
            },
            ("POST", "/v1/upload") => {
                let bytes = body.collect().await.unwrap().to_bytes().len();
                json(200, json!({ "bytes": bytes }).to_string())
            }
            ("GET", "/v1/stream") => streaming(Box::pin(chunks(fs.into_context()))),
            ("GET", "/v1/stream-forever") => streaming(Box::pin(forever(fs.into_context()))),
            _ => json(404, r#"{"error":"not_found"}"#.into()),
        })
    }

    pub(super) async fn start(fs: Client, runs: Arc<AtomicUsize>) -> App {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let service = FartherShoreLayer::new(fs).layer(tower::service_fn(move |request| {
            handle(request, Arc::clone(&runs))
        }));
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    accepted = listener.accept() => accepted.unwrap().0,
                    _ = &mut stopped => break,
                };
                let service = service.clone();
                connections.spawn(async move {
                    let service =
                        hyper::service::service_fn(move |request| service.clone().oneshot(request));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
            while connections.join_next().await.is_some() {}
        });
        App {
            url,
            parses_body: false,
            stop: Box::new(move || {
                Box::pin(async move {
                    let _ = stop.send(());
                    let _ = server.await;
                })
            }),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bare_tower_service_on_hyper_passes_every_case() {
    run(tower_app::start).await;
}

mod actix_app {
    use super::*;
    use actix_web::web::{self, Data};
    use actix_web::{App as ActixApp, HttpRequest, HttpResponse, HttpServer};
    use farthershore_backend::actix::FartherShore;

    type Runs = Data<Arc<AtomicUsize>>;

    async fn echo(
        runs: Runs,
        fs: Caller,
        request: HttpRequest,
        body: web::Json<Value>,
    ) -> Result<HttpResponse, Error> {
        runs.fetch_add(1, Ordering::SeqCst);
        fs.report(call()).await.expect("usage is recorded");
        Ok(HttpResponse::Ok().json(json!({
            "body": *body,
            "org": fs.org_id(),
            "platformHeaders": platform_headers(request.headers().keys().map(|name| name.as_str())),
            "query": request.query_string(),
        })))
    }

    async fn admin(runs: Runs, fs: Caller) -> Result<HttpResponse, Error> {
        runs.fetch_add(1, Ordering::SeqCst);
        fs.require_permission("admin:write")?;
        Ok(HttpResponse::Ok().json(json!({ "ok": true })))
    }

    async fn upload(runs: Runs, _fs: Caller, mut body: web::Payload) -> HttpResponse {
        runs.fetch_add(1, Ordering::SeqCst);
        let mut bytes = 0;
        while let Some(Ok(chunk)) = body.next().await {
            bytes += chunk.len();
        }
        HttpResponse::Ok().json(json!({ "bytes": bytes }))
    }

    async fn streamed(runs: Runs, fs: Caller) -> HttpResponse {
        runs.fetch_add(1, Ordering::SeqCst);
        HttpResponse::Ok().streaming(chunks(fs.into_context()))
    }

    async fn stream_forever(runs: Runs, fs: Caller) -> HttpResponse {
        runs.fetch_add(1, Ordering::SeqCst);
        HttpResponse::Ok().streaming(forever(fs.into_context()))
    }

    pub(super) async fn start(fs: Client, runs: Arc<AtomicUsize>) -> App {
        let server = HttpServer::new(move || {
            ActixApp::new()
                .wrap(FartherShore::new(fs.clone()))
                .app_data(Data::new(Arc::clone(&runs)))
                .route("/v1/echo", web::post().to(echo))
                .route("/v1/admin", web::post().to(admin))
                .route("/v1/upload", web::post().to(upload))
                .route("/v1/stream", web::get().to(streamed))
                .route("/v1/stream-forever", web::get().to(stream_forever))
        })
        .workers(1)
        .disable_signals()
        .shutdown_timeout(1)
        .bind(("127.0.0.1", 0))
        .unwrap();
        let url = format!("http://{}", server.addrs()[0]);
        let server = server.run();
        let handle = server.handle();
        let running = tokio::spawn(server);
        App {
            url,
            parses_body: true,
            stop: Box::new(move || {
                Box::pin(async move {
                    handle.stop(true).await;
                    let _ = running.await;
                })
            }),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn actix_web_passes_every_case() {
    run(actix_app::start).await;
}
