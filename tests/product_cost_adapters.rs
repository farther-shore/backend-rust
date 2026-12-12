//! Analytics round trips without binding sockets.
#![cfg(all(
    feature = "testing",
    any(feature = "tower", feature = "axum", feature = "actix-web")
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use farthershore_backend::{
    testing::{Platform, BUSINESS_ID},
    Context, Method, Usage,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn signed(platform: &Platform) -> http::HeaderMap {
    let claims = json!({"cv":2,"sub":"mem_1","org":"org_1","businessId":BUSINESS_ID,"subjectKind":"member","environmentId":null,"capabilities":["events-v1","costs-v1"],"unknownClaim":{"ignored":true}});

    platform
        .request(Method::GET, "/events")
        .claims(claims)
        .sign()
}
fn client(platform: &Platform) -> (farthershore_backend::Client, Arc<Mutex<Vec<String>>>) {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = warnings.clone();
    let client = platform
        .client_builder()
        .on_warning(move |message| sink.lock().unwrap().push(message.to_owned()))
        .build()
        .unwrap();
    (client, warnings)
}
fn assert_warnings(warnings: &Mutex<Vec<String>>, usage: bool) {
    let warnings = warnings.lock().unwrap();
    assert_eq!(warnings.len(), if usage { 0 } else { 2 }, "{warnings:?}");
    if !usage {
        assert_eq!(
            warnings
                .iter()
                .filter(|v| v.contains("events were not sent"))
                .count(),
            1
        );
        assert_eq!(
            warnings
                .iter()
                .filter(|v| v.contains("costs were not sent"))
                .count(),
            1
        );
    }
}
async fn track(context: &Context, usage: bool) {
    let claims = context.signed_context().unwrap();
    assert_eq!(
        claims.claim("capabilities"),
        Some(&json!(["events-v1", "costs-v1"]))
    );
    assert_eq!(claims.claim("unknownClaim"), Some(&json!({"ignored":true})));
    context
        .track(
            "report.exported",
            Some(serde_json::Map::from_iter([(
                "label".into(),
                json!("東京😀"),
            )])),
        )
        .unwrap();
    context
        .cost(
            "inference.tokens",
            farthershore_backend::CostOptions::default()
                .amount("0.123456", "USD")
                .model("東京😀"),
        )
        .unwrap();
    if usage {
        context
            .report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
    }
}
fn assert_signature(headers: impl Iterator<Item = (String, String)>) {
    let mut copied = http::HeaderMap::new();
    for (key, value) in headers {
        copied.insert(
            http::HeaderName::from_bytes(key.as_bytes()).unwrap(),
            http::HeaderValue::from_str(&value).unwrap(),
        );
    }
    if copied.contains_key("x-fs-metering") {
        assert!(farthershore_backend::testing::header_usage(&copied).is_some());
    }
}
fn assert_payload(body: Option<&str>, expected: bool, usage: bool) {
    assert_eq!(body.is_some(), expected);
    if let Some(body) = body {
        assert!(body.is_ascii());
        let value: Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["eventsVersion"], 1);
        assert_eq!(value["costsVersion"], 1);
        assert_eq!(value["costs"][0]["model"], "東京😀");
        assert_eq!(value["costs"][0]["amount"], "0.123456");
        assert_eq!(value["events"][0]["properties"]["label"], "東京😀");
        assert_eq!(value.get("measurements").is_some(), usage);
    }
}
#[cfg(feature = "tower")]
#[tokio::test]
async fn tower_legacy_capabilities_product_cost_round_trip() {
    use tower::{service_fn, Layer, ServiceExt};
    {
        for usage in [false, true] {
            let platform = Platform::new();
            let (client, warnings) = client(&platform);
            let service = service_fn(
                move |request: http::Request<
                    farthershore_backend::tower::RequestBody<http_body_util::Full<bytes::Bytes>>,
                >| async move {
                    track(request.extensions().get::<Context>().unwrap(), usage).await;
                    Ok::<_, std::convert::Infallible>(http::Response::new(
                        http_body_util::Full::new(bytes::Bytes::new()),
                    ))
                },
            );
            let service =
                farthershore_backend::tower::FartherShoreLayer::new(client).layer(service);
            let mut request = http::Request::builder()
                .uri("/events")
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap();
            *request.headers_mut() = signed(&platform);
            let response = service.oneshot(request).await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.headers().get("x-fs-metering-token").is_some(),
                usage
            );
            assert_warnings(&warnings, usage);
            assert_signature(
                response
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned())),
            );
            assert_payload(
                response
                    .headers()
                    .get("x-fs-metering")
                    .map(|v| v.to_str().unwrap()),
                usage,
                usage,
            );
        }
    }
}
#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_legacy_capabilities_product_cost_round_trip() {
    use tower::ServiceExt;
    {
        for usage in [false, true] {
            let platform = Platform::new();
            let (client, warnings) = client(&platform);
            let app = axum::Router::new()
                .route(
                    "/events",
                    axum::routing::get(move |context: Context| async move {
                        track(&context, usage).await;
                        "ok"
                    }),
                )
                .layer(farthershore_backend::axum::FartherShoreLayer::new(client));
            let mut request = http::Request::builder()
                .uri("/events")
                .body(axum::body::Body::empty())
                .unwrap();
            *request.headers_mut() = signed(&platform);
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.headers().get("x-fs-metering-token").is_some(),
                usage
            );
            assert_warnings(&warnings, usage);
            assert_signature(
                response
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned())),
            );
            assert_payload(
                response
                    .headers()
                    .get("x-fs-metering")
                    .map(|v| v.to_str().unwrap()),
                usage,
                usage,
            );
        }
    }
}
#[cfg(feature = "actix-web")]
#[actix_web::test]
async fn actix_legacy_capabilities_product_cost_round_trip() {
    use actix_web::{test, web, App, HttpResponse};
    {
        for usage in [false, true] {
            let platform = Platform::new();
            let (client, warnings) = client(&platform);
            let app = test::init_service(
                App::new()
                    .wrap(farthershore_backend::actix::FartherShore::new(client))
                    .route(
                        "/events",
                        web::get().to(move |context: Context| async move {
                            track(&context, usage).await;
                            HttpResponse::Ok().finish()
                        }),
                    ),
            )
            .await;
            let mut request = test::TestRequest::get().uri("/events");
            for (key, value) in &signed(&platform) {
                request = request.insert_header((key.as_str(), value.to_str().unwrap()));
            }
            let response = test::call_service(&app, request.to_request()).await;
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.headers().get("x-fs-metering-token").is_some(),
                usage
            );
            assert_warnings(&warnings, usage);
            assert_signature(
                response
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned())),
            );
            assert_payload(
                response
                    .headers()
                    .get("x-fs-metering")
                    .map(|v| v.to_str().unwrap()),
                usage,
                usage,
            );
        }
    }
}

#[tokio::test]
async fn core_legacy_capabilities_without_usage_drops_analytics_once() {
    use farthershore_backend::{IncomingBody, IncomingRequest, ResponseLane};
    let platform = Platform::new();
    let (client, warnings) = client(&platform);
    let lane = ResponseLane::new();
    let headers = signed(&platform);
    let context = client
        .verify_request(IncomingRequest {
            method: Method::GET,
            path: "/events",
            raw_query: "",
            headers: &headers,
            body: IncomingBody::Bytes(b""),
            response: Some(lane.clone()),
        })
        .await
        .unwrap();
    track(&context, false).await;
    // Closing and repeated finish must drop each kind exactly once.
    let headers: http::HeaderMap = lane.close().into_iter().collect();
    context.finish();
    context.finish();
    assert!(!headers.contains_key("x-fs-metering"));
    assert!(!headers.contains_key("x-fs-metering-token"));
    assert!(lane.close().is_empty());
    assert_warnings(&warnings, false);
    assert!(platform.reports().is_empty());
}
