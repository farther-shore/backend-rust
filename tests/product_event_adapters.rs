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

fn signed(platform: &Platform) -> http::HeaderMap {
    let claims = json!({"cv":2,"sub":"mem_1","org":"org_1","businessId":BUSINESS_ID,"subjectKind":"member","environmentId":null});

    platform
        .request(Method::GET, "/events")
        .claims(claims)
        .sign()
}
async fn track(context: &Context, usage: bool) {
    context.track("event.without_properties", None).unwrap();
    context
        .track(
            "report.exported",
            Some(serde_json::Map::from_iter([(
                "label".into(),
                json!("東京😀"),
            )])),
        )
        .unwrap();
    if usage {
        context
            .report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
    }
}
fn assert_payload(body: Option<&str>, expected: bool, usage: bool) {
    assert_eq!(body.is_some(), expected);
    if let Some(body) = body {
        assert!(body.is_ascii());
        let value: Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["eventsVersion"], 1);
        assert!(value["events"][0].get("properties").is_none());
        assert_eq!(value["events"][1]["properties"]["label"], "東京😀");
        assert_eq!(value.get("measurements").is_some(), usage);
    }
}
#[cfg(feature = "tower")]
#[tokio::test]
async fn tower_product_event_round_trip() {
    use tower::{service_fn, Layer, ServiceExt};
    {
        for usage in [false, true] {
            let platform = Platform::new();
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
            let service = farthershore_backend::tower::FartherShoreLayer::new(platform.client())
                .layer(service);
            let mut request = http::Request::builder()
                .uri("/events")
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap();
            *request.headers_mut() = signed(&platform);
            let response = service.oneshot(request).await.unwrap();
            assert_eq!(response.status(), 200);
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
async fn axum_product_event_round_trip() {
    use tower::ServiceExt;
    {
        for usage in [false, true] {
            let platform = Platform::new();
            let app = axum::Router::new()
                .route(
                    "/events",
                    axum::routing::get(move |context: Context| async move {
                        track(&context, usage).await;
                        "ok"
                    }),
                )
                .layer(farthershore_backend::axum::FartherShoreLayer::new(
                    platform.client(),
                ));
            let mut request = http::Request::builder()
                .uri("/events")
                .body(axum::body::Body::empty())
                .unwrap();
            *request.headers_mut() = signed(&platform);
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), 200);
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
async fn actix_product_event_round_trip() {
    use actix_web::{test, web, App, HttpResponse};
    {
        for usage in [false, true] {
            let platform = Platform::new();
            let app = test::init_service(
                App::new()
                    .wrap(farthershore_backend::actix::FartherShore::new(
                        platform.client(),
                    ))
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
