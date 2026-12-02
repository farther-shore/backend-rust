//! Measures full request verification on one core and on every core.
//!
//! ```sh
//! cargo bench --features testing
//! ```

#![allow(clippy::print_stdout, clippy::expect_used, missing_docs)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use farthershore_backend::testing::Platform;
use farthershore_backend::{Client, IncomingBody, IncomingRequest, Method};
use http::HeaderMap;

const BODY: &[u8] = br#"{"model":"fast","input":"hello"}"#;
const TARGET: &str = "/v1/runs?trace=1";

fn signed(platform: &Platform, count: usize) -> Vec<HeaderMap> {
    (0..count)
        .map(|_| {
            platform
                .request(Method::POST, TARGET)
                .body(BODY)
                .member("org_1", "mem_1", &["runs:write"])
                .sign()
        })
        .collect()
}

async fn verify(fs: &Client, headers: &HeaderMap) {
    fs.verify_request(IncomingRequest {
        method: Method::POST,
        path: "/v1/runs",
        raw_query: "trace=1",
        headers,
        body: IncomingBody::Bytes(BODY),
        response: None,
    })
    .await
    .expect("a signed request verifies");
}

/// Verifies `per_task` fresh requests on each of `tasks` tasks and returns
/// requests per second.
fn run(threads: usize, tasks: usize, per_task: usize) -> f64 {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let platform = Platform::new();
        let fs = platform.client();
        verify(&fs, &signed(&platform, 1)[0]).await;
        let batches: Vec<Arc<Vec<HeaderMap>>> = (0..tasks)
            .map(|_| Arc::new(signed(&platform, per_task)))
            .collect();

        let started = Instant::now();
        let handles: Vec<_> = batches
            .into_iter()
            .map(|batch| {
                let fs = fs.clone();
                tokio::spawn(async move {
                    for headers in batch.iter() {
                        verify(&fs, headers).await;
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.await.expect("the task finishes");
        }
        (tasks * per_task) as f64 / started.elapsed().as_secs_f64()
    })
}

fn best(threads: usize, tasks: usize, per_task: usize) -> f64 {
    (0..5)
        .map(|_| run(threads, tasks, per_task))
        .fold(0.0, f64::max)
}

/// Ed25519 verification alone, on plain threads: what the hardware allows.
fn signature_only(threads: usize, per_thread: usize) -> f64 {
    use ed25519_dalek::{Signer as _, Verifier as _};
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let message = [b'm'; 400];
    let signature = key.sign(&message);
    let public = key.verifying_key();
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                for _ in 0..per_thread {
                    public
                        .verify(&message, &signature)
                        .expect("the signature verifies");
                }
            });
        }
    });
    (threads * per_thread) as f64 / started.elapsed().as_secs_f64()
}

fn main() {
    let cores = std::env::var("BENCH_THREADS")
        .ok()
        .and_then(|threads| threads.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
    let per_task = 8_000;
    let single = best(1, 1, per_task);
    let all = best(cores, cores, per_task);
    let per_request = Duration::from_secs_f64(1.0 / single);
    println!(
        "request verification, {} byte body, warm caches",
        BODY.len()
    );
    println!("  1 core:    {single:>10.0} requests/s  ({per_request:?} per request)");
    println!("  {cores} cores:  {all:>10.0} requests/s");
    let raw_single = (0..3)
        .map(|_| signature_only(1, 20_000))
        .fold(0.0, f64::max);
    let raw_all = (0..3)
        .map(|_| signature_only(cores, 20_000))
        .fold(0.0, f64::max);
    println!(
        "  Ed25519 verification alone: {:?} each, {:.2}x on {cores} threads",
        Duration::from_secs_f64(1.0 / raw_single),
        raw_all / raw_single
    );
    println!(
        "  scaling:   {:.2}x on {cores} cores ({:.0}% of linear)",
        all / single,
        all / single / cores as f64 * 100.0
    );
}
