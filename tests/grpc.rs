//! The layer around a gRPC server: unary calls only.
//!
//! The layer buffers a request's whole body to check its hash before the
//! service runs, so a call that streams its request would wait for the
//! caller to finish. The README says so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use farthershore_backend::testing::Platform;
use farthershore_backend::tower::FartherShoreLayer;
use farthershore_backend::Method;
use tonic::transport::server::TcpIncoming;
use tonic::transport::Server;

const CHECK: &str = "/grpc.health.v1.Health/Check";
const GRPC: &str = "application/grpc";
/// One uncompressed gRPC message holding an empty `HealthCheckRequest`.
const REQUEST: [u8; 5] = [0, 0, 0, 0, 0];
/// One uncompressed gRPC message holding `HealthCheckResponse { status: SERVING }`.
const SERVING: [u8; 7] = [0, 0, 0, 0, 2, 0x08, 0x01];

#[tokio::test]
async fn a_unary_grpc_call_is_verified_before_the_service_runs() {
    let platform = Platform::new();
    let (_reporter, health) = tonic_health::server::health_reporter();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{CHECK}", listener.local_addr().unwrap());
    let server = Server::builder()
        .layer(FartherShoreLayer::new(platform.client()))
        .add_service(health)
        .serve_with_incoming(TcpIncoming::from(listener));
    tokio::spawn(server);
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let call = |headers| {
        client
            .post(&url)
            .headers(headers)
            .header("content-type", GRPC)
            .header("te", "trailers")
            .body(REQUEST.to_vec())
            .send()
    };

    let signed = platform
        .request(Method::POST, CHECK)
        .content_type(GRPC)
        .body(&REQUEST)
        .service("org_9", "svc_1", "key_1", &[])
        .sign();
    let response = call(signed).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], GRPC);
    assert_eq!(response.bytes().await.unwrap().as_ref(), SERVING);

    // A refusal is the SDK's HTTP answer, not a gRPC status: the service,
    // and its codec, never ran.
    let unsigned = call(reqwest::header::HeaderMap::new()).await.unwrap();
    assert_eq!(unsigned.status(), 401);
    assert_eq!(
        unsigned.text().await.unwrap(),
        r#"{"error":"missing_signature"}"#
    );
}
