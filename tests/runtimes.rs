//! One client shared by several Tokio runtimes, as under actix-web, where
//! every worker thread runs its own.
//!
//! A pooled connection is driven by a task on the runtime that opened it.
//! When that runtime stops, the connection must be dropped from the pool and
//! not handed to the next call: the SDK delivers usage from the runtime the
//! client was built on after the workers have stopped.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use farthershore_backend::HttpClient;
use http::{Request, Response};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::runtime::Builder;

/// Serves `ok` on keep-alive connections and counts the connections opened.
async fn serve(opened: Arc<AtomicUsize>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            opened.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let answer = service_fn(|_| async {
                    Ok::<_, Infallible>(Response::new(http_body_util::Full::new(Bytes::from("ok"))))
                });
                let connection = hyper::server::conn::http1::Builder::new();
                let _ = connection
                    .serve_connection(TokioIo::new(stream), answer)
                    .await;
            });
        }
    });
    url
}

async fn call(client: &reqwest::Client, url: &str) -> Bytes {
    let request = Request::get(url).body(Bytes::new()).unwrap();
    let response = HttpClient::send(client, request).await.unwrap();
    assert_eq!(response.status(), 200);
    response.into_body()
}

#[test]
fn a_connection_opened_on_a_stopped_runtime_is_not_reused() {
    let built_on = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let opened = Arc::new(AtomicUsize::new(0));
    let url = built_on.block_on(serve(Arc::clone(&opened)));
    let client = reqwest::Client::new();

    // A worker opens the connection, pools it, and stops.
    let worker = Builder::new_current_thread().enable_all().build().unwrap();
    assert_eq!(worker.block_on(call(&client, &url)), "ok");
    assert_eq!(worker.block_on(call(&client, &url)), "ok");
    assert_eq!(
        opened.load(Ordering::SeqCst),
        1,
        "the pool reuses a live connection"
    );
    drop(worker);

    // The next calls, from the runtime the client outlives its workers on,
    // succeed on a connection of their own.
    built_on.block_on(async {
        for _ in 0..3 {
            assert_eq!(call(&client, &url).await, "ok");
        }
    });
    assert_eq!(opened.load(Ordering::SeqCst), 2);
}
