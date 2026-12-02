//! One shared client under many concurrent requests on a multi-thread
//! runtime.
// The limits on library code do not apply to test drivers, which should
// fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use farthershore_backend::testing::{Platform, PlatformCall};
use farthershore_backend::{
    Client, Context, Error, ErrorCode, IncomingBody, IncomingRequest, Method, Usage,
};
use http::HeaderMap;
use serde_json::json;

const TASKS: usize = 64;

async fn verify(fs: &Client, headers: &HeaderMap) -> Result<Context, Error> {
    fs.verify_request(IncomingRequest {
        method: Method::GET,
        path: "/v1/items",
        raw_query: "",
        headers,
        body: IncomingBody::Bytes(b""),
        response: None,
    })
    .await
}

fn count(platform: &Platform, call: PlatformCall) -> usize {
    platform
        .calls()
        .iter()
        .filter(|made| **made == call)
        .count()
}

fn client_is_shareable<T: Send + Sync + Clone + 'static>() {}

#[test]
fn the_client_and_context_cross_threads() {
    client_is_shareable::<Client>();
    client_is_shareable::<Context>();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_cold_client_under_load_loads_its_configuration_once() {
    let platform = Platform::new();
    let fs = platform.client();
    let handles: Vec<_> = (0..TASKS * 4)
        .map(|_| {
            let (fs, headers) = (
                fs.clone(),
                platform.request(Method::GET, "/v1/items").sign(),
            );
            tokio::spawn(async move { verify(&fs, &headers).await.map(|_| ()) })
        })
        .collect();
    for handle in handles {
        handle.await.unwrap().unwrap();
    }
    assert_eq!(count(&platform, PlatformCall::Configuration), 1);
    assert_eq!(count(&platform, PlatformCall::Keys), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn distinct_requests_all_verify_and_a_shared_id_is_accepted_exactly_once() {
    let platform = Platform::new();
    let fs = platform.client();
    for round in 0..20 {
        let replayed = platform
            .request(Method::GET, "/v1/items")
            .request_id(&format!("req_shared_{round}"))
            .member("org_1", "mem_1", &[])
            .sign();
        let accepted = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..TASKS)
            .map(|_| {
                let (fs, platform, replayed) = (fs.clone(), platform.clone(), replayed.clone());
                let accepted = Arc::clone(&accepted);
                tokio::spawn(async move {
                    match verify(&fs, &replayed).await {
                        Ok(_) => {
                            accepted.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(error) => assert_eq!(error.code(), ErrorCode::ReplayedNonce),
                    }
                    for _ in 0..25 {
                        let own = platform
                            .request(Method::GET, "/v1/items")
                            .member("org_1", "mem_1", &[])
                            .sign();
                        verify(&fs, &own).await.expect("a fresh request verifies");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.await.unwrap();
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "round {round}");
    }
    assert_eq!(count(&platform, PlatformCall::Configuration), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn requests_keep_verifying_while_the_configuration_refreshes() {
    let platform = Platform::new();
    let fs = platform.client();
    fs.ready().await.unwrap();
    let handles: Vec<_> = (0..TASKS)
        .map(|task| {
            let (fs, platform) = (fs.clone(), platform.clone());
            tokio::spawn(async move {
                for index in 0..50 {
                    if index == 10 && task == 0 {
                        platform.update_config(|config| {
                            config["routes"]
                                .as_array_mut()
                                .unwrap()
                                .push(json!({ "id": "route_new" }));
                        });
                    }
                    // An unknown route forces a refresh; they must share one.
                    let route = if index % 10 == 9 {
                        format!("route_missing_{}", index % 3)
                    } else {
                        "route_test".to_owned()
                    };
                    let headers = platform
                        .request(Method::GET, "/v1/items")
                        .route(&route)
                        .member("org_1", "mem_1", &[])
                        .sign();
                    match verify(&fs, &headers).await {
                        Ok(_) => assert_eq!(route, "route_test"),
                        Err(error) => assert_eq!(error.code(), ErrorCode::RouteUnknown),
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.await.unwrap();
    }
    let refreshes = count(&platform, PlatformCall::Configuration);
    assert!(
        (2..=4).contains(&refreshes),
        "{refreshes} configuration loads"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_cancelled_request_neither_poisons_state_nor_loses_usage() {
    let platform = Platform::new();
    let fs = platform.client();
    let handles: Vec<_> = (0..TASKS)
        .map(|task| {
            let (fs, platform) = (fs.clone(), platform.clone());
            tokio::spawn(async move {
                let headers = platform
                    .request(Method::GET, "/v1/items")
                    .member("org_1", "mem_1", &[])
                    .sign();
                let verified = verify(&fs, &headers).await.unwrap();
                let meter = verified.meter_stream();
                meter
                    .add(Usage::meter("tokens").value("output_tokens", 1))
                    .unwrap();
                if task % 2 == 0 {
                    // The caller went away: the handler is dropped mid-report.
                    let _ = tokio::time::timeout(std::time::Duration::ZERO, meter.end()).await;
                } else {
                    verified.finish();
                }
            })
        })
        .collect();
    for handle in handles {
        handle.await.unwrap();
    }
    fs.shutdown().await;
    assert_eq!(platform.reports().len(), TASKS);
    let headers = platform.request(Method::GET, "/v1/items").sign();
    verify(&fs, &headers)
        .await
        .expect("the client still verifies");
}
