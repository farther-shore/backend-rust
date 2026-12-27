//! Behaviour of each framework integration beyond the shared cases.
// The limits on library code do not apply to test drivers, which should
// fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use farthershore_backend::testing::{header_usage, Platform};
use farthershore_backend::webhooks::{WebhookEventType, Webhooks};
use farthershore_backend::{Caller, Client, Context, Error, Method, Usage, MAX_BODY_BYTES};
use serde_json::{json, Value};

/// What an integration logs for a request with nothing but a signature.
const REFUSED: &str = "[farthershore] request rejected (malformed_signature): request is missing one or more required x-fs-* headers";

/// A client whose warnings are kept.
fn logged(platform: &Platform) -> (Client, Arc<Mutex<Vec<String>>>) {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&warnings);
    let fs = platform
        .client_builder()
        .on_warning(move |message| sink.lock().unwrap().push(message.to_owned()))
        .build()
        .unwrap();
    (fs, warnings)
}

/// A client for a backend whose origin is `<host>/api`.
fn under_base_path(platform: &Platform, handled: &Arc<AtomicUsize>) -> Client {
    let counter = Arc::clone(handled);
    let webhooks = Webhooks::new().on(WebhookEventType::PaymentFailed, move |_, _| {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
    });
    platform
        .client_builder()
        .base_path("/api")
        .webhooks(webhooks)
        .build()
        .unwrap()
}

/// The gateway signs `/v1/whoami` and delivers it, and webhooks, under `/api`.
async fn check_base_path(platform: &Platform, url: &str, handled: &AtomicUsize) {
    let client = reqwest::Client::new();
    let headers = platform
        .request(Method::POST, "/v1/whoami")
        .member("org_9", "mem_1", &[])
        .sign();
    let request = client.post(format!("{url}/api/v1/whoami")).headers(headers);
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "org_9");

    let delivery = platform
        .webhook(
            WebhookEventType::PaymentFailed,
            json!({ "invoiceId": "in_1" }),
        )
        .sign();
    let request = client
        .post(format!("{url}/api/_fs/webhooks"))
        .headers(delivery.headers)
        .body(delivery.body);
    assert_eq!(request.send().await.unwrap().status(), 200);
    assert_eq!(handled.load(Ordering::SeqCst), 1);
}

mod axum_integration {
    use super::*;
    use ::axum::body::Body;
    use ::axum::routing::{get, post};
    use ::axum::Router;
    use farthershore_backend::axum::FartherShoreLayer;

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { ::axum::serve(listener, router).await });
        url
    }

    async fn whoami(fs: Caller) -> String {
        fs.org_id().to_owned()
    }

    #[tokio::test]
    async fn a_nested_router_verifies_the_path_as_it_was_sent() {
        let platform = Platform::new();
        let api = Router::new()
            .route("/whoami", get(whoami))
            .layer(FartherShoreLayer::new(platform.client()));
        let url = serve(Router::new().nest("/api/v1", api)).await;

        let target = "/api/v1/whoami?a=%2F&b=c%20d";
        let headers = platform
            .request(Method::GET, target)
            .member("org_9", "mem_1", &[])
            .sign();
        let response = reqwest::Client::new()
            .get(format!("{url}{target}"))
            .headers(headers)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "org_9");

        let signed_for_inner_path = platform
            .request(Method::GET, "/whoami")
            .member("org_9", "mem_1", &[])
            .sign();
        let response = reqwest::Client::new()
            .get(format!("{url}/api/v1/whoami"))
            .headers(signed_for_inner_path)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
        assert_eq!(
            response.text().await.unwrap(),
            r#"{"error":"bad_signature"}"#
        );
    }

    #[tokio::test]
    async fn a_handler_outside_the_layer_gets_no_context() {
        let url = serve(Router::new().route("/open", get(whoami))).await;
        let response = reqwest::get(format!("{url}/open")).await.unwrap();
        assert_eq!(response.status(), 401);
        assert_eq!(
            response.text().await.unwrap(),
            r#"{"error":"context_unverified"}"#
        );
    }

    #[tokio::test]
    async fn the_handler_receives_the_exact_bytes_that_were_verified() {
        let platform = Platform::new();
        let app = Router::new()
            .route(
                "/echo",
                post(|_fs: Context, body: Bytes| async move { body }),
            )
            .layer(::axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
            .layer(FartherShoreLayer::new(platform.client()));
        let url = serve(app).await;
        let body: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let headers = platform.request(Method::POST, "/echo").body(&body).sign();
        let response = reqwest::Client::new()
            .post(format!("{url}/echo"))
            .headers(headers)
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.bytes().await.unwrap(), body);
    }

    #[tokio::test]
    async fn an_oversized_body_without_a_declared_length_is_refused() {
        let platform = Platform::new();
        let ran = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&ran);
        let app = Router::new()
            .route(
                "/echo",
                post(move |_fs: Context| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async {}
                }),
            )
            .layer(FartherShoreLayer::new(platform.client()));
        let url = serve(app).await;
        let chunk = Bytes::from(vec![b'a'; 1024 * 1024]);
        let chunks = futures_util::stream::iter(
            (0..11).map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
        );
        let headers = platform
            .request(Method::POST, "/echo")
            .body(&vec![b'a'; 11 * 1024 * 1024])
            .sign();
        let response = reqwest::Client::new()
            .post(format!("{url}/echo"))
            .headers(headers)
            .body(reqwest::Body::wrap_stream(chunks))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 413);
        assert_eq!(
            response.text().await.unwrap(),
            r#"{"error":"body_too_large"}"#
        );
        assert_eq!(ran.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_request_that_cannot_verify_is_refused_before_its_body_is_considered() {
        use tower::ServiceExt;

        let platform = Platform::new();
        let (fs, warnings) = logged(&platform);
        let app = Router::new()
            .route("/echo", post(|_fs: Context| async {}))
            .layer(FartherShoreLayer::new(fs));
        // Were the body considered first, its declared length would be
        // refused as too large.
        let request = ::axum::http::Request::post("/echo")
            .header("x-fs-signature-v2", "x")
            .header("content-type", "application/json")
            .header("content-length", MAX_BODY_BYTES + 1)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), 401);
        let body = ::axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(body, r#"{"error":"malformed_signature"}"#);
        assert!(platform.calls().is_empty());
        assert_eq!(*warnings.lock().unwrap(), [REFUSED]);
    }

    #[tokio::test]
    async fn usage_left_on_the_meter_rides_a_complete_response() {
        let platform = Platform::new();
        let fs = platform.client();
        let app = Router::new()
            .route(
                "/run",
                post(|fs: Caller| async move {
                    fs.meter_stream()
                        .add(Usage::meter("tokens").value("output_tokens", 4))
                        .unwrap();
                    "done"
                }),
            )
            .route(
                "/fail",
                post(|fs: Caller| async move {
                    fs.meter_stream()
                        .add(Usage::meter("tokens").value("output_tokens", 9))
                        .unwrap();
                    fs.require_permission("never:granted")?;
                    Ok::<_, Error>("unreachable")
                }),
            )
            .layer(FartherShoreLayer::new(fs.clone()));
        let url = serve(app).await;
        for (path, status, tokens) in [("/run", 200, 4), ("/fail", 403, 9)] {
            let headers = platform
                .request(Method::POST, path)
                .member("org_1", "mem_1", &[])
                .sign();
            let response = reqwest::Client::new()
                .post(format!("{url}{path}"))
                .headers(headers)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            let usage = header_usage(response.headers()).expect("usage on the response headers");
            assert_eq!(usage["tokens"]["output_tokens"], tokens);
        }
        fs.shutdown().await;
        assert!(platform.reports().is_empty());
    }

    #[tokio::test]
    async fn a_stream_that_ends_without_ending_its_meter_is_still_billed() {
        let platform = Platform::new();
        let fs = platform.client();
        let app = Router::new()
            .route(
                "/stream",
                get(|fs: Caller| async move {
                    let meter = fs.meter_stream();
                    Body::from_stream(futures_util::stream::unfold(0, move |sent| {
                        let meter = meter.clone();
                        async move {
                            (sent < 3).then(|| {
                                meter
                                    .add(Usage::meter("tokens").value("output_tokens", 2))
                                    .unwrap();
                                (Ok::<_, std::io::Error>(Bytes::from_static(b"x")), sent + 1)
                            })
                        }
                    }))
                }),
            )
            .layer(FartherShoreLayer::new(fs.clone()));
        let url = serve(app).await;
        let headers = platform
            .request(Method::GET, "/stream")
            .member("org_1", "mem_1", &[])
            .sign();
        let response = reqwest::Client::new()
            .get(format!("{url}/stream"))
            .headers(headers)
            .send()
            .await
            .unwrap();
        assert!(header_usage(response.headers()).is_none());
        assert_eq!(response.text().await.unwrap(), "xxx");
        tokio::time::timeout(Duration::from_secs(10), fs.shutdown())
            .await
            .unwrap();
        let reports = platform.reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].usage["tokens"]["output_tokens"], 6);
    }

    #[tokio::test]
    async fn a_backend_served_under_a_base_path() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let fs = super::under_base_path(&platform, &handled);
        let app = Router::new()
            .route("/api/v1/whoami", post(whoami))
            .layer(FartherShoreLayer::new(fs));
        super::check_base_path(&platform, &serve(app).await, &handled).await;
    }

    /// A client that counts the `payment.failed` webhooks it handles.
    fn counting(platform: &Platform, handled: &Arc<AtomicUsize>) -> Client {
        let counter = Arc::clone(handled);
        let webhooks = Webhooks::new().on(WebhookEventType::PaymentFailed, move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        });
        platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap()
    }

    async fn deliver(platform: &Platform, url: &str) -> reqwest::StatusCode {
        let delivery = platform
            .webhook(
                WebhookEventType::PaymentFailed,
                json!({ "invoiceId": "in_1" }),
            )
            .sign();
        let request = reqwest::Client::new()
            .post(format!("{url}/_fs/webhooks"))
            .headers(delivery.headers)
            .body(delivery.body);
        request.send().await.unwrap().status()
    }

    /// The app declares no webhook route: the layer answers from the
    /// router's fallback, which `Router::layer` wraps.
    #[tokio::test]
    async fn a_layer_around_the_whole_router_receives_webhooks_with_no_route() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let fs = counting(&platform, &handled);
        let health = Router::new().route("/healthz", get(|| async { "ok" }));
        let api = Router::new().route("/v1/whoami", get(whoami));

        let app = Router::new()
            .merge(health)
            .merge(api)
            .layer(FartherShoreLayer::new(fs));
        assert_eq!(deliver(&platform, &serve(app).await).await, 200);
        assert_eq!(handled.load(Ordering::SeqCst), 1);
    }

    /// Merging keeps the fallback of the router merged last, so a layered
    /// router receives webhooks only when it is that one.
    #[tokio::test]
    async fn a_layered_router_receives_webhooks_only_when_merged_last() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let fs = counting(&platform, &handled);
        let health = || Router::new().route("/healthz", get(|| async { "ok" }));
        let api = || {
            Router::new()
                .route("/v1/whoami", get(whoami))
                .layer(FartherShoreLayer::new(fs.clone()))
        };

        let merged_last = Router::new().merge(health()).merge(api());
        let url = serve(merged_last).await;
        assert_eq!(deliver(&platform, &url).await, 200);
        let open = reqwest::get(format!("{url}/healthz")).await.unwrap();
        assert_eq!(open.status(), 200);

        let merged_first = api().merge(health());
        assert_eq!(deliver(&platform, &serve(merged_first).await).await, 404);
        assert_eq!(handled.load(Ordering::SeqCst), 1);
    }

    /// The mounts the README warns about: the layer never sees the webhook
    /// path, so the platform's deliveries are answered 404.
    #[tokio::test]
    async fn a_route_layer_or_a_nested_layer_does_not_receive_webhooks() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let fs = counting(&platform, &handled);

        let route_layer = Router::new()
            .route("/v1/whoami", get(whoami))
            .route_layer(FartherShoreLayer::new(fs.clone()));
        assert_eq!(deliver(&platform, &serve(route_layer).await).await, 404);

        let api = Router::new()
            .route("/whoami", get(whoami))
            .layer(FartherShoreLayer::new(fs));
        let nested = Router::new().nest("/v1", api);
        assert_eq!(deliver(&platform, &serve(nested).await).await, 404);
        assert_eq!(handled.load(Ordering::SeqCst), 0);
    }

    async fn who(caller: Option<Caller>, context: Option<Context>) -> String {
        let org = caller.map(|fs| fs.org_id().to_owned());
        format!("{org:?} {}", context.is_some())
    }

    #[tokio::test]
    async fn an_optional_extractor_is_none_instead_of_a_refusal() {
        let platform = Platform::new();
        let inside = Router::new()
            .route("/in", get(who))
            .layer(FartherShoreLayer::new(platform.client()));
        let url = serve(inside.merge(Router::new().route("/out", get(who)))).await;
        let client = reqwest::Client::new();

        let member = platform
            .request(Method::GET, "/in")
            .member("org_9", "mem_1", &[])
            .sign();
        let request = client.get(format!("{url}/in")).headers(member);
        let answer = request.send().await.unwrap().text().await.unwrap();
        assert_eq!(answer, r#"Some("org_9") true"#);

        let anonymous = platform.request(Method::GET, "/in").sign();
        let request = client.get(format!("{url}/in")).headers(anonymous);
        let answer = request.send().await.unwrap().text().await.unwrap();
        assert_eq!(answer, "None true");

        let outside = reqwest::get(format!("{url}/out")).await.unwrap();
        assert_eq!(outside.status(), 200);
        assert_eq!(outside.text().await.unwrap(), "None false");
    }

    #[tokio::test]
    async fn the_layer_receives_platform_webhooks() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&handled);
        let webhooks = Webhooks::new().max_body_bytes(4096).on(
            WebhookEventType::PaymentFailed,
            move |_, _| {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
        );
        let fs = platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap();
        let app = Router::new()
            .route(
                "/_fs/webhooks",
                post(|| async { "the app must never see this" }),
            )
            .layer(FartherShoreLayer::new(fs));
        let url = format!("{}/_fs/webhooks", serve(app).await);
        let client = reqwest::Client::new();

        let delivery = platform
            .webhook(
                WebhookEventType::PaymentFailed,
                json!({ "invoiceId": "in_1" }),
            )
            .sign();
        let response = client
            .post(&url)
            .headers(delivery.headers.clone())
            .body(delivery.body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            body,
            json!({ "ok": true, "kind": "handled", "id": delivery.id })
        );
        assert_eq!(handled.load(Ordering::SeqCst), 1);

        let unsigned = client.post(&url).body("{}").send().await.unwrap();
        assert_eq!(unsigned.status(), 400);
        assert_eq!(
            unsigned.text().await.unwrap(),
            r#"{"error":"missing_headers"}"#
        );

        let large = client
            .post(&url)
            .headers(delivery.headers)
            .body(vec![b' '; 5000])
            .send()
            .await
            .unwrap();
        assert_eq!(large.status(), 413);
        assert_eq!(
            large.text().await.unwrap(),
            r#"{"error":"payload_too_large"}"#
        );

        let wrong_method = client.get(&url).send().await.unwrap();
        assert_eq!(wrong_method.status(), 405);
        assert_eq!(wrong_method.headers()["allow"], "POST");
        assert_eq!(handled.load(Ordering::SeqCst), 1);
    }
}

/// The isolation test the platform's documentation asks every backend to
/// have: production and two previews served by one process and one key, with
/// requests and webhooks interleaved under identical organization and record
/// ids. Each handler picks its store from the verified environment alone.
mod environment_isolation {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use ::axum::http::StatusCode;
    use ::axum::routing::post;
    use ::axum::Router;
    use farthershore_backend::axum::FartherShoreLayer;
    use farthershore_backend::Environment;

    /// One store per environment, keyed the way a pool map would be. There is
    /// no default: an environment without a store is an error.
    #[derive(Default)]
    struct Stores(BTreeMap<String, Mutex<Vec<String>>>);

    impl Stores {
        fn of(&self, environment: &Environment) -> Option<&Mutex<Vec<String>>> {
            self.0
                .get(environment.id.as_deref().unwrap_or("production"))
        }

        fn contents(&self) -> BTreeMap<&str, Vec<String>> {
            self.0
                .iter()
                .map(|(key, rows)| (key.as_str(), rows.lock().unwrap().clone()))
                .collect()
        }
    }

    #[tokio::test]
    async fn each_environment_touches_only_its_own_store() {
        let platform = Platform::new();
        platform.add_preview("env_a", "pr-1", Some("feature/a"));
        platform.add_preview("env_b", "pr-2", Some("feature/b"));
        // A preview that exists but has no store configured.
        platform.add_preview("env_c", "pr-3", None);
        let stores = Arc::new(Stores(
            ["production", "env_a", "env_b"]
                .map(|key| (key.to_owned(), Mutex::default()))
                .into(),
        ));

        let projected = Arc::clone(&stores);
        let webhooks = Webhooks::new().on(
            WebhookEventType::SubscriptionCreated,
            move |event, delivery| {
                let stores = Arc::clone(&projected);
                async move {
                    let environment = event.environment.ok_or("no environment")?;
                    let store = stores.of(&environment).ok_or("no store")?;
                    store
                        .lock()
                        .unwrap()
                        .push(format!("webhook {} sub_1", delivery.webhook_id));
                    Ok(())
                }
            },
        );
        let fs = platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap();
        let written = Arc::clone(&stores);
        let app = Router::new()
            .route(
                "/records",
                post(move |fs: Context| {
                    let stores = Arc::clone(&written);
                    async move {
                        let Some(store) = stores.of(fs.environment()) else {
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        };
                        let org = fs.principal().map(|caller| caller.org_id.clone());
                        store
                            .lock()
                            .unwrap()
                            .push(format!("request {} rec_1", org.unwrap_or_default()));
                        StatusCode::CREATED
                    }
                }),
            )
            .layer(FartherShoreLayer::new(fs));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { ::axum::serve(listener, app).await });
        let http = reqwest::Client::new();

        let environments = [
            (None, "production", ""),
            (Some("env_a"), "pr-1", "feature/a"),
            (Some("env_b"), "pr-2", "feature/b"),
        ];
        let mut calls = Vec::new();
        for round in 0..3 {
            for (id, slug, branch) in environments {
                let mut request = platform.request(Method::POST, "/records");
                let mut event = platform
                    .webhook(WebhookEventType::SubscriptionCreated, json!({}))
                    .id(&format!("wh_{round}"));
                if let Some(id) = id {
                    request = request.environment(id);
                    event = event.preview(id, slug, branch);
                }
                let headers = request.member("org_1", "mem_1", &[]).sign();
                let event = event.sign();
                calls.push(http.post(format!("{url}/records")).headers(headers).send());
                calls.push(
                    http.post(format!("{url}/_fs/webhooks"))
                        .headers(event.headers)
                        .body(event.body)
                        .send(),
                );
            }
        }
        for response in futures_util::future::join_all(calls).await {
            assert!(response.unwrap().status().is_success());
        }

        let mut expected: Vec<String> = (0..3)
            .map(|round| format!("webhook wh_{round} sub_1"))
            .collect();
        expected.extend((0..3).map(|_| "request org_1 rec_1".to_owned()));
        expected.sort();
        let contents = stores.contents();
        assert_eq!(contents.len(), 3);
        for (key, mut rows) in contents {
            rows.sort();
            assert_eq!(rows, expected, "{key}");
        }

        // No fallback: a preview without a store reaches no other store.
        let headers = platform
            .request(Method::POST, "/records")
            .environment("env_c")
            .member("org_1", "mem_1", &[])
            .sign();
        let response = http.post(format!("{url}/records")).headers(headers).send();
        assert_eq!(response.await.unwrap().status(), 500);
        let total: usize = stores.contents().values().map(Vec::len).sum();
        assert_eq!(total, 18);
    }
}

mod actix_integration {
    use super::*;
    use actix_web::{web, App, HttpResponse, HttpServer};
    use farthershore_backend::actix::FartherShore;

    async fn whoami(fs: Caller) -> String {
        fs.org_id().to_owned()
    }

    async fn serve<F>(configure: F) -> String
    where
        F: Fn(&mut web::ServiceConfig) + Clone + Send + 'static,
    {
        let server = HttpServer::new(move || App::new().configure(configure.clone()))
            .workers(1)
            .disable_signals()
            .bind(("127.0.0.1", 0))
            .unwrap();
        let url = format!("http://{}", server.addrs()[0]);
        tokio::spawn(server.run());
        url
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_scope_verifies_the_path_as_it_was_sent() {
        let platform = Platform::new();
        let fs = platform.client();
        let url = serve(move |config| {
            config
                .service(
                    web::scope("/api/v1")
                        .wrap(FartherShore::new(fs.clone()))
                        .route("/whoami", web::get().to(whoami)),
                )
                .route("/open", web::get().to(whoami));
        })
        .await;

        let target = "/api/v1/whoami?a=%2F&b=c%20d";
        let headers = platform
            .request(Method::GET, target)
            .member("org_7", "mem_1", &[])
            .sign();
        let response = reqwest::Client::new()
            .get(format!("{url}{target}"))
            .headers(headers)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "org_7");

        let outside = reqwest::get(format!("{url}/open")).await.unwrap();
        assert_eq!(outside.status(), 401);
        assert_eq!(
            outside.text().await.unwrap(),
            r#"{"error":"context_unverified"}"#
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_oversized_body_without_a_declared_length_is_refused() {
        let platform = Platform::new();
        let fs = platform.client();
        let url = serve(move |config| {
            config.service(web::scope("").wrap(FartherShore::new(fs.clone())).route(
                "/echo",
                web::post().to(|_fs: Context| async { HttpResponse::Ok().finish() }),
            ));
        })
        .await;
        let chunk = Bytes::from(vec![b'a'; 1024 * 1024]);
        let chunks = futures_util::stream::iter(
            (0..11).map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
        );
        let headers = platform
            .request(Method::POST, "/echo")
            .body(&vec![b'a'; 11 * 1024 * 1024])
            .sign();
        let response = reqwest::Client::new()
            .post(format!("{url}/echo"))
            .headers(headers)
            .body(reqwest::Body::wrap_stream(chunks))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 413);
        assert_eq!(
            response.text().await.unwrap(),
            r#"{"error":"body_too_large"}"#
        );
    }

    #[actix_web::test]
    async fn a_request_that_cannot_verify_is_refused_before_its_body_is_considered() {
        use actix_web::test::{call_service, init_service, read_body, TestRequest};

        let platform = Platform::new();
        let (fs, warnings) = logged(&platform);
        let app = init_service(App::new().service(
            web::scope("").wrap(FartherShore::new(fs)).route(
                "/echo",
                web::post().to(|_fs: Context| async { HttpResponse::Ok().finish() }),
            ),
        ))
        .await;
        // Were the body considered first, its declared length would be
        // refused as too large.
        let request = TestRequest::post()
            .uri("/echo")
            .insert_header(("x-fs-signature-v2", "x"))
            .insert_header(("content-type", "application/json"))
            .insert_header(("content-length", (MAX_BODY_BYTES + 1).to_string()))
            .to_request();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), 401);
        assert_eq!(
            read_body(response).await,
            r#"{"error":"malformed_signature"}"#
        );
        assert!(platform.calls().is_empty());
        assert_eq!(*warnings.lock().unwrap(), [REFUSED]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_backend_served_under_a_base_path() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let fs = super::under_base_path(&platform, &handled);
        let url = serve(move |config| {
            config.service(
                web::scope("/api")
                    .wrap(FartherShore::new(fs.clone()))
                    .route(
                        "/v1/whoami",
                        web::post().to(|fs: Caller| async move { fs.org_id().to_owned() }),
                    ),
            );
        })
        .await;
        super::check_base_path(&platform, &url, &handled).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_middleware_receives_platform_webhooks_and_rides_meter_usage() {
        let platform = Platform::new();
        let handled = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&handled);
        let webhooks = Webhooks::new().on(WebhookEventType::CustomerCreated, move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        });
        let fs: Client = platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap();
        let wrapped = fs.clone();
        let url = serve(move |config| {
            config.service(
                web::scope("")
                    .wrap(FartherShore::new(wrapped.clone()))
                    .route(
                        "/run",
                        web::post().to(|fs: Caller| async move {
                            fs.meter_stream()
                                .add(Usage::meter("tokens").value("output_tokens", 4))
                                .unwrap();
                            HttpResponse::Ok().body("done")
                        }),
                    ),
            );
        })
        .await;
        let client = reqwest::Client::new();

        let delivery = platform
            .webhook(
                WebhookEventType::CustomerCreated,
                json!({ "customerId": "cus_1", "createdAt": "2026-11-30T00:00:00Z" }),
            )
            .sign();
        let response = client
            .post(format!("{url}/_fs/webhooks"))
            .headers(delivery.headers)
            .body(delivery.body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(handled.load(Ordering::SeqCst), 1);

        let headers = platform
            .request(Method::POST, "/run")
            .member("org_1", "mem_1", &[])
            .sign();
        let response = client
            .post(format!("{url}/run"))
            .headers(headers)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let usage = header_usage(response.headers()).expect("usage on the response headers");
        assert_eq!(usage["tokens"]["output_tokens"], 4);
        fs.shutdown().await;
        assert!(platform.reports().is_empty());
    }
}

/// A handler that fails before it answers gave the caller no result, so the
/// usage it had reported is not billed: not on the response, not afterwards.
mod usage_on_failure {
    use super::*;

    fn job() -> Usage {
        Usage::meter("jobs").value("jobs", 1)
    }

    async fn report_everything(fs: &Context) {
        fs.report(job()).await.unwrap();
        fs.meter_stream()
            .add(Usage::meter("tokens").value("output_tokens", 9))
            .unwrap();
    }

    async fn settled(fs: &Client) {
        tokio::time::timeout(Duration::from_secs(10), fs.shutdown())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn an_error_from_a_tower_service_drops_the_usage() {
        use farthershore_backend::tower::{FartherShoreLayer, RequestBody};
        use http_body_util::Full;
        use tower::{Layer, ServiceExt};

        let platform = Platform::new();
        let fs = platform.client();
        let service = FartherShoreLayer::new(fs.clone()).layer(tower::service_fn(
            |request: http::Request<RequestBody<Full<Bytes>>>| async move {
                let context = request.extensions().get::<Context>().cloned().unwrap();
                report_everything(&context).await;
                Err::<http::Response<Full<Bytes>>, _>(std::io::Error::other("the database is down"))
            },
        ));
        let mut request = http::Request::new(Full::new(Bytes::new()));
        *request.uri_mut() = "/v1/widgets".parse().unwrap();
        *request.headers_mut() = platform
            .request(Method::GET, "/v1/widgets")
            .member("org_1", "mem_1", &[])
            .sign();
        assert!(service.oneshot(request).await.is_err());
        settled(&fs).await;
        assert!(platform.reports().is_empty(), "{:?}", platform.reports());
    }

    #[tokio::test]
    async fn a_panic_in_an_axum_handler_drops_the_usage() {
        use ::axum::routing::get;
        use farthershore_backend::axum::FartherShoreLayer;

        let platform = Platform::new();
        let fs = platform.client();
        let app = ::axum::Router::new()
            .route(
                "/v1/widgets",
                get(|fs: Context| async move {
                    report_everything(&fs).await;
                    if fs.request_id().len() < usize::MAX {
                        panic!("bug in the handler");
                    }
                    "unreachable"
                }),
            )
            .layer(FartherShoreLayer::new(fs.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { ::axum::serve(listener, app).await });
        let headers = platform
            .request(Method::GET, "/v1/widgets")
            .member("org_1", "mem_1", &[])
            .sign();
        let answer = reqwest::Client::new()
            .get(format!("{url}/v1/widgets"))
            .headers(headers)
            .send()
            .await;
        assert!(answer.is_err(), "the connection closes without an answer");
        settled(&fs).await;
        assert!(platform.reports().is_empty(), "{:?}", platform.reports());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_actix_error_answered_as_a_5xx_drops_the_usage_and_others_keep_it() {
        use actix_web::{web, App, HttpResponse, HttpServer};
        use farthershore_backend::actix::FartherShore;

        let platform = Platform::new();
        let fs = platform.client();
        let client = fs.clone();
        let server = HttpServer::new(move || {
            App::new()
                .wrap(FartherShore::new(client.clone()))
                .route(
                    "/broken",
                    web::get().to(|fs: Context| async move {
                        report_everything(&fs).await;
                        Err::<HttpResponse, _>(actix_web::error::ErrorInternalServerError("down"))
                    }),
                )
                .route(
                    "/refused",
                    web::get().to(|fs: Caller| async move {
                        fs.report(job()).await.unwrap();
                        fs.require_permission("never:granted")?;
                        Ok::<_, Error>(HttpResponse::Ok().finish())
                    }),
                )
                .route(
                    "/missing",
                    web::get().to(|fs: Context| async move {
                        fs.report(job()).await.unwrap();
                        Err::<HttpResponse, _>(actix_web::error::ErrorNotFound("no such widget"))
                    }),
                )
                .route(
                    "/chosen",
                    web::get().to(|fs: Context| async move {
                        fs.report(job()).await.unwrap();
                        HttpResponse::ServiceUnavailable().finish()
                    }),
                )
        })
        .workers(1)
        .disable_signals()
        .bind(("127.0.0.1", 0))
        .unwrap();
        let url = format!("http://{}", server.addrs()[0]);
        tokio::spawn(server.run());

        for (path, status, billed) in [
            ("/broken", 500, false),
            ("/refused", 403, true),
            ("/missing", 404, true),
            ("/chosen", 503, true),
        ] {
            let headers = platform
                .request(Method::GET, path)
                .member("org_1", "mem_1", &[])
                .sign();
            let response = reqwest::Client::new()
                .get(format!("{url}{path}"))
                .headers(headers)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(header_usage(response.headers()).is_some(), billed, "{path}");
        }
        settled(&fs).await;
        assert!(platform.reports().is_empty(), "{:?}", platform.reports());
    }
}
