# Farther Shore Backend SDK for Rust

[![Crates.io](https://img.shields.io/crates/v/farthershore-backend.svg)](https://crates.io/crates/farthershore-backend)
[![Documentation](https://docs.rs/farthershore-backend/badge.svg)](https://docs.rs/farthershore-backend)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

The official Rust SDK for backends that run behind [Farther Shore](https://farthershore.com).

Farther Shore's gateway authenticates your customers, enforces their plans and
forwards each request to your backend with a signature. This SDK does three
things on the receiving end:

- **Verifies** that every request came through the gateway and was not changed
  or replayed.
- **Identifies** the caller: which customer organization, and which member or
  service account.
- **Reports usage**, so the request is metered and billed.

It ships a [`tower`](#tower-and-hyper) layer, extractors for [axum](#axum) and
middleware for [actix-web](#actix-web), each behind a feature flag.

> This is the **backend** SDK: it runs inside your API, on your customers'
> requests. It is not a client for the Farther Shore management API.

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [The verified request](#the-verified-request)
- [Environments and preview databases](#environments-and-preview-databases)
- [Reporting usage](#reporting-usage)
- [Streaming responses](#streaming-responses)
- [Frameworks](#frameworks)
- [Webhooks](#webhooks)
- [Errors](#errors)
- [Testing](#testing)
- [Configuration](#configuration)
- [Concurrency](#concurrency)
- [Running several replicas](#running-several-replicas)
- [Versioning](#versioning)

## Installation

```sh
cargo add farthershore-backend --features axum
```

Pick the feature for your framework:

| Feature      | Enables                                                                  | Default |
| ------------ | ------------------------------------------------------------------------ | ------- |
| `axum`       | `farthershore_backend::axum`: the layer plus extractors for axum 0.8     | no      |
| `actix-web`  | `farthershore_backend::actix`: middleware and extractors for actix-web 4 | no      |
| `tower`      | `farthershore_backend::tower`: the layer alone, for hyper, tonic, others | no      |
| `testing`    | `farthershore_backend::testing`: a fake platform for your tests          | no      |
| `reqwest`    | Calls the Farther Shore API with `reqwest`                               | yes     |
| `rustls`     | TLS through rustls, for the `reqwest` client                             | yes     |
| `native-tls` | TLS through the system library, for the `reqwest` client                 | no      |

Requires Rust 1.89 or later and a [Tokio](https://tokio.rs) runtime.

## Quick start

Set your business's secret key in the environment:

```sh
export FS_SECRET_KEY=fsrt_live_...
```

Add the layer to your router, and take a `Caller` in your handlers:

```rust,no_run
use axum::{routing::post, Json, Router};
use farthershore_backend::axum::FartherShoreLayer;
use farthershore_backend::{Caller, Client, Error, Usage};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct NewWidget {
    name: String,
}

async fn create_widget(fs: Caller, Json(input): Json<NewWidget>) -> Result<Json<Value>, Error> {
    fs.require_permission("widgets:write")?;

    // ... create the widget for fs.org_id() ...

    fs.report(Usage::meter("widgets").value("created", 1)).await?;
    Ok(Json(json!({ "org": fs.org_id(), "name": input.name })))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fs = Client::from_env()?; // reads FS_SECRET_KEY

    let app = Router::new()
        .route("/v1/widgets", post(create_widget))
        .layer(FartherShoreLayer::new(fs));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

That is the whole integration. A request that did not come through the gateway
never reaches `create_widget`: the layer answers it with `401` and
`{"error":"missing_signature"}`. There is no option to turn verification off.

## The verified request

The layer attaches a `Context` to every request it lets through. Take it as a
handler argument, or take a `Caller` when the route needs to know who is
calling.

| Method             | What it returns                                                                 |
| ------------------ | ------------------------------------------------------------------------------- |
| `principal()`      | The caller: `org_id` plus a member or service account. `None` if there is none. |
| `permissions()`    | The caller's permissions.                                                       |
| `environment()`    | Which of your business's environments the request was made in.                  |
| `request_id()`     | The request's id across the platform, for logs and support.                     |
| `signed_context()` | The subscription, plan and subscriber the request is served under.              |

A signed request can arrive with no caller. A handler that takes a `Caller`
never runs for one: it is answered with `401 principal_required`. `Caller`
dereferences to `Context` and adds `org_id()`, `principal()` and `claims()`
that cannot be absent.

```rust,no_run
use farthershore_backend::{Caller, Error, Subject};

async fn whoami(fs: Caller) -> Result<String, Error> {
    Ok(match &fs.principal().subject {
        Subject::Member { member_id, .. } => format!("member {member_id} of {}", fs.org_id()),
        Subject::Service { service_account_id, .. } => format!("service {service_account_id}"),
        _ => "unknown".to_owned(),
    })
}
```

The gateway has already enforced each route's required permission. Use the
permission helpers for finer rules inside a handler:

| Method                    | Behaviour                                                    |
| ------------------------- | ------------------------------------------------------------ |
| `has_permission(key)`     | `true` when the caller holds `key`, `"<subject>:*"` or `"*"` |
| `require_permission(key)` | `403 permission_denied` unless the caller holds it           |
| `require_member()`        | The member id, or `403 member_subject_required`              |
| `require_service()`       | The service account id, or `403 service_subject_required`    |

A request with no permission set holds no permission.

## Environments and preview databases

One process with one secret key whose scope is `all` serves production and
every preview environment (a branch of your business). Every verified request
carries the environment it was signed for, including a public route with no
caller:

| `Environment` | Production     | A preview                             |
| ------------- | -------------- | ------------------------------------- |
| `id`          | `None`         | `Some`, and stable for its whole life |
| `slug`        | `"production"` | Its slug, such as `"pr-42"`           |
| `name`        | `"production"` | Its display name                      |
| `kind`        | `Production`   | `Preview`                             |
| `branch`      | `None`         | The branch it follows, when known     |

`is_production()` is true only for production. The label is read from the
signed request and checked against your business's environments; a header a
caller sets cannot change it.

A key scoped to production, or to particular previews, refuses a request for
any other environment with `environment_mismatch`. An environment your
business does not have is refused with `environment_unknown`.

### One environment or several

By default a client serves every environment its secret key serves. To limit
it in code, name the environments when you build it:

```rust,no_run
use farthershore_backend::{Client, EnvironmentSelector};

# fn main() -> Result<(), farthershore_backend::Error> {
// This deployment serves one preview and nothing else.
let fs = Client::builder()
    .environments([EnvironmentSelector::Preview("pr-42".into())])
    .build()?;
# let _ = fs;
# Ok(())
# }
```

| Selector                             | Matches                                |
| ------------------------------------ | -------------------------------------- |
| `EnvironmentSelector::Production`    | Production only                        |
| `EnvironmentSelector::Preview(name)` | The preview whose slug or id is `name` |
| `EnvironmentSelector::AllPreviews`   | Every preview, not production          |

A request or webhook for an environment no selector matches is refused with
`environment_mismatch`, and nothing from it reaches your handler. The limit
only narrows: it never admits an environment the key does not serve. A
`Preview` name is your data, not a keyword: `Preview("production")` never
matches production. A name no environment has is allowed and never matches.
An empty list, or a `Preview` with an empty name, is an error from `build()`.

The two common setups:

- **One deployment for everything.** Leave `environments` unset, use a key
  whose scope is `all`, and pick storage per request as below.
- **A deployment per environment.** Give each deployment its own selector,
  such as `[EnvironmentSelector::Production]` or
  `[EnvironmentSelector::Preview("pr-42".into())]`, so a request routed to the
  wrong deployment is refused, not served from the wrong database.

Pick storage per request from the label. Keep connection strings in your own
host's secrets: the platform does not deliver them. Two common shapes:

```rust
use std::collections::HashMap;

use farthershore_backend::Environment;

/// Supabase branches: one connection string per environment slug.
fn by_slug<'a>(urls: &'a HashMap<String, String>, environment: &Environment) -> Option<&'a str> {
    urls.get(&environment.slug).map(String::as_str)
}

/// Neon branches: production chosen by name, a preview by its branch.
fn by_branch<'a>(urls: &'a HashMap<String, String>, environment: &Environment) -> Option<&'a str> {
    let selector = match environment.is_production() {
        true => "production",
        false => environment.branch.as_deref()?,
    };
    urls.get(selector).map(String::as_str)
}
```

Treat `None` as an error. Never fall back from a preview to production or
the other way. Cache one pool per `environment.id`, and keep no "current
database" anywhere: two requests for different environments run at the same
time. The [Rust API template](https://github.com/farther-shore/api-template-rust)
has this built, with lazily created Postgres pools closed at shutdown.

Webhook handlers get the same label as `event.environment`, checked against
the key's scope and the signing secret's scope, so a handler picks its
database per event. It is always `Some` for a delivery received through the
client.

The SDK does not create, copy or delete databases or branches.

## Reporting usage

Report **measurements, never money**. Values are observed facts such as tokens
or rows; Farther Shore owns what they cost.

```rust,no_run
use farthershore_backend::{Context, ReportError, Usage};

async fn record(fs: &Context) -> Result<(), ReportError> {
    fs.report(
        Usage::meter("model_usage")
            .value("input_tokens", 1200)
            .value("output_tokens", 300)
            .dim("model", "fast"),
    )
    .await?;
    Ok(())
}
```

`report` is the one reporting verb, and it picks the transport:

- **Before the response starts**, usage is attached to the response as signed
  headers. No network call is made, so reporting adds no latency. The gateway
  reads the headers and removes them before your customer sees the response.
- **After the response has started**, such as when streaming or from a task
  that outlives the handler, usage is delivered with one signed call to the
  platform, retried on failure. Dropping the `report` future does not
  interrupt that call.

A request uses exactly one transport. Pass every measurement for a request
together, as an array, so they are recorded together. A request carries at
most 50 measurements in all; a report that would take it past 50 is refused
with `invalid_meter_value`, and what was already recorded is kept:

```rust,no_run
use farthershore_backend::{Context, ReportError, Usage};

async fn record(fs: &Context) -> Result<(), ReportError> {
    fs.report([
        Usage::meter("model_usage").value("output_tokens", 300),
        Usage::units("credits", "7.5"),
    ])
    .await?;
    Ok(())
}
```

`Usage::units` reports what the request consumed of your business's usage
unit, as an exact decimal string, for routes whose cost your backend reports.

## Streaming responses

For a response produced over time, take the request's stream meter and add to
it as output is produced:

```rust,no_run
use std::convert::Infallible;

use axum::body::Body;
use farthershore_backend::{Caller, Usage};
use futures_util::{stream, StreamExt};

async fn complete(fs: Caller) -> Body {
    let meter = fs.meter_stream();
    let words = stream::iter(["Hello", ", ", "world"]);

    Body::from_stream(words.map(move |word| {
        let _ = meter.add(Usage::meter("model_usage").value("output_tokens", 1));
        Ok::<_, Infallible>(word)
    }))
}
```

You do not have to end the meter. When the response body ends, or the caller
disconnects and the server drops it, the SDK reports whatever was added, once.
A caller that goes away mid-stream is billed for what it received. Call
`meter.end().await` yourself when you want the result.

A route that reports after its response has started must declare it in the
business (`postStream: true` on the route's metering). `meter.warning()` says
when the route does not.

## Frameworks

Every integration does the same five things: reads the raw body (up to
10 MiB), verifies the request, attaches the `Context`, removes the inbound
`x-fs-*` headers, and settles usage when the response closes. A body whose
content type is `multipart/form-data`, `application/octet-stream` or
`text/event-stream` is not read at all: it is left for your handler to stream.

Mount the integration outermost, around every route the gateway calls. Health
checks that the gateway does not call belong outside it.

### axum

Shown in the [quick start](#quick-start). `Context` and `Caller` are
extractors, and `Error` and `ReportError` are responses.

The layer buffers the body it verified and hands the same bytes on, so `Json`,
`Form` and `Bytes` work unchanged. axum's own 2 MiB `DefaultBodyLimit` still
applies to those extractors; raise it for routes that accept larger bodies.

### actix-web

```rust,no_run
use actix_web::{web, App, HttpResponse, HttpServer};
use farthershore_backend::actix::FartherShore;
use farthershore_backend::{Caller, Client, Error, Usage};
use serde_json::{json, Value};

async fn create_widget(fs: Caller, input: web::Json<Value>) -> Result<HttpResponse, Error> {
    fs.require_permission("widgets:write")?;
    fs.report(Usage::meter("widgets").value("created", 1)).await?;
    Ok(HttpResponse::Ok().json(json!({ "org": fs.org_id(), "input": *input })))
}

#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fs = Client::from_env()?;

    HttpServer::new(move || {
        App::new()
            .wrap(FartherShore::new(fs.clone()))
            .route("/v1/widgets", web::post().to(create_widget))
    })
    .bind(("0.0.0.0", 3000))?
    .run()
    .await?;
    Ok(())
}
```

Register `FartherShore` last so it runs first, before any middleware that
rewrites the path: the signature covers the path exactly as it was sent.

### tower and hyper

`FartherShoreLayer` is a plain `tower` layer over `http` 1 requests. The
wrapped service finds the `Context` in the request extensions:

```rust,no_run
use farthershore_backend::tower::FartherShoreLayer;
use farthershore_backend::{Client, Context};
use http::Request;
use tower_layer::Layer;

fn protect<S>(fs: Client, service: S) -> impl Sized {
    FartherShoreLayer::new(fs).layer(service)
}

fn caller_org<B>(request: &Request<B>) -> Option<&str> {
    let fs = request.extensions().get::<Context>()?;
    Some(&fs.principal()?.org_id)
}
```

### Other frameworks

The `integration` module holds the pieces every integration is built from,
and its documentation lists the steps. In short: `Client::verify_request`
takes the method, the raw path and query, the headers and the raw body, and
returns the `Context`. Pass it a `ResponseLane` and add what `lane.close()`
returns to the response headers, and hold an `integration::ResponseGuard`
until the response closes.

## Webhooks

The platform delivers subscription, payment, balance and customer events to
`POST /_fs/webhooks`. Every integration answers that path itself. Register
handlers on the client:

```rust,no_run
use farthershore_backend::webhooks::{WebhookEventType, Webhooks};
use farthershore_backend::Client;

fn client() -> Result<Client, farthershore_backend::Error> {
    let webhooks = Webhooks::new().on(WebhookEventType::SubscriptionCanceled, |event, delivery| async move {
        println!("{}: deprovision {}", delivery.webhook_id, event.data["subscriptionId"]);
        Ok(())
    });
    Client::builder().webhooks(webhooks).build()
}
```

`event.data` is the raw payload; `event.data_as::<webhooks::data::PaymentFailed>()`
and its siblings give you a typed one for each event.

Deliveries are verified with the [Standard Webhooks](https://www.standardwebhooks.com)
signature scheme before a handler runs. The platform delivers at least once,
and retries when a handler returns an error. The SDK keeps no state between
requests, so make each handler safe to repeat on `delivery.webhook_id`, or
give `Webhooks::store` a store backed by your database.

`Webhooks::on_rejected` is told about every delivery refused as unauthentic or
malformed, with a typed `WebhookRejectionReason`, and `Webhooks::on_duplicate`
about every delivery your store had already processed. Use them for logs and metrics; they cannot change the
answer.

## Errors

A refused request is answered with the status below and the JSON body
`{"error": "<code>"}`. Codes are stable and shared by every Farther Shore
backend SDK.

| Code                       | Status | Meaning                                                          |
| -------------------------- | ------ | ---------------------------------------------------------------- |
| `missing_signature`        | 401    | The request did not come through the gateway                     |
| `malformed_signature`      | 401    | A required platform header is missing or unreadable              |
| `bad_signature`            | 401    | The signature does not match the request                         |
| `body_hash_mismatch`       | 401    | The body is not the one that was signed                          |
| `expired_signature`        | 401    | The request is older than the replay window                      |
| `clock_skew`               | 401    | The request is just outside the replay window                    |
| `replayed_nonce`           | 401    | The request has been seen before                                 |
| `unknown_key_id`           | 401    | The signing key is not one the platform publishes                |
| `jwks_unavailable`         | 401    | Configuration or keys could not be loaded                        |
| `route_mismatch`           | 401    | The request was signed for another business or backend           |
| `environment_mismatch`     | 401    | The request is for an environment this secret key does not serve |
| `environment_unknown`      | 401    | The signed environment is not one of the business's              |
| `context_unverified`       | 401    | No verified context, or the caller claims are invalid            |
| `principal_required`       | 401    | The route needs a caller and the request has none                |
| `route_unknown`            | 403    | This backend does not serve the signed route                     |
| `permission_denied`        | 403    | The caller lacks a required permission                           |
| `member_subject_required`  | 403    | The route needs a member                                         |
| `service_subject_required` | 403    | The route needs a service account                                |
| `body_too_large`           | 413    | The body is larger than 10 MiB                                   |
| `internal_error`           | 500    | The handler failed, for example usage could not be recorded      |

In code, a refusal is an `Error` with `code()`, `status()` and a `message()`
for your logs; the message is never sent to the caller. `ReportError` says why
usage was not recorded: `Invalid` when the usage itself is malformed,
`NotRecorded` when delivery failed. It converts into a `500 internal_error`,
so `?` works in a handler that returns `Error`.

## Testing

The `testing` feature provides a fake platform that runs in process, with no
network. It signs requests the way the gateway does and records the usage your
backend reports.

```toml
[dev-dependencies]
farthershore-backend = { version = "0.1", features = ["axum", "testing"] }
tower = { version = "0.5", features = ["util"] }
```

```rust,no_run
use axum::body::Body;
use axum::{routing::post, Router};
use farthershore_backend::axum::FartherShoreLayer;
use farthershore_backend::testing::{header_usage, Platform};
use farthershore_backend::{Caller, Client, Error, Usage};
use http::Request;
use tower::ServiceExt;

async fn create_widget(fs: Caller) -> Result<&'static str, Error> {
    fs.report(Usage::meter("widgets").value("created", 1)).await?;
    Ok("created")
}

fn router(fs: Client) -> Router {
    Router::new()
        .route("/v1/widgets", post(create_widget))
        .layer(FartherShoreLayer::new(fs))
}

#[tokio::test]
async fn creating_a_widget_is_metered() {
    let platform = Platform::new();
    let app = router(platform.client());

    let body = br#"{"name":"a"}"#;
    let mut request = Request::post("/v1/widgets").body(Body::from(&body[..])).unwrap();
    request.headers_mut().extend(
        platform
            .request("POST", "/v1/widgets")
            .body(body)
            .member("org_1", "mem_1", &["widgets:write"])
            .sign(),
    );

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let usage = header_usage(response.headers()).unwrap();
    assert_eq!(usage["widgets"]["created"], 1);
}
```

To test environments, add previews and sign for them. Set the environment
before the caller:

```rust,no_run
use farthershore_backend::testing::Platform;
use farthershore_backend::webhooks::WebhookEventType;

let platform = Platform::new();
platform.add_preview("env_a", "pr-42", Some("feature/login"));

let request = platform
    .request("GET", "/v1/widgets")
    .environment("env_a")
    .member("org_1", "mem_1", &[])
    .sign();
let event = platform
    .webhook(WebhookEventType::SubscriptionCreated, serde_json::json!({}))
    .preview("env_a", "pr-42", "feature/login")
    .sign();
# let _ = (request, event);
```

`Platform::serve_production_only()` and `Platform::serve_previews_only(&[..])`
narrow the key's scope, so you can assert the refusals. Write one isolation
test with production and at least two previews: interleave requests and
webhooks that use the same organization and record ids, and assert each
handler touched only its own environment's store.

`Platform::reports()` returns usage delivered after a response started,
`Platform::fail_next_reports(n)` makes deliveries fail,
`Platform::fail_next(PlatformCall::Configuration, ..)` and its siblings fail
other calls to the platform, `Platform::calls()` lists the calls made, and
`Platform::webhook(WebhookEventType::..)` signs a webhook delivery.

## Configuration

`Client::from_env()` reads the secret key from `FS_SECRET_KEY`. Use the
builder to set options in code:

```rust,no_run
use farthershore_backend::Client;

fn client(secret_key: String) -> Result<Client, farthershore_backend::Error> {
    Client::builder()
        .secret_key(secret_key)
        .instance_id("api-1")
        .on_warning(|message| log::warn!("farther shore: {message}"))
        .build()
}
```

| Builder method | Default                    | Purpose                                       |
| -------------- | -------------------------- | --------------------------------------------- |
| `secret_key`   | `FS_SECRET_KEY`            | Your business's secret key                    |
| `http_client`  | a new `reqwest::Client`    | The client used to call the Farther Shore API |
| `nonce_store`  | in memory                  | Where accepted request ids are remembered     |
| `webhooks`     | none                       | Handlers for platform webhooks                |
| `on_warning`   | the `log` crate, at `warn` | Where warnings are written                    |
| `instance_id`  | none                       | Names this process in the health it reports   |

Build the client inside your Tokio runtime and share it; it is cheap to clone.
The client loads its configuration on the first request. Call
`fs.ready().await` at startup to load it eagerly and fail fast on a bad key,
and `fs.shutdown().await` after the server has stopped, to wait for usage
still being delivered.

Once its configuration and the gateway's public keys are cached, verifying a
request makes no network call. Keys are refreshed every five minutes; if a
refresh fails, cached keys keep working until they are fifteen minutes old,
and then requests are refused rather than trusting keys that may have been
revoked.

To use an HTTP client other than `reqwest`, disable default features and
implement the `HttpClient` trait.

## Concurrency

Build one `Client` at startup and share it. It is `Send + Sync` and cheap to
clone (a reference count), and one client serves every core of a
multi-threaded runtime and every actix-web worker.

- **No shared lock on the request path.** Configuration and the gateway's
  keys are read from a snapshot that a refresh swaps in; requests never wait
  for each other to read them. Concurrent refreshes share one call to the
  platform. The built-in replay store is split into independently locked
  shards.
- **Nothing blocks a worker thread.** Verifying a request is CPU work of
  roughly 25 microseconds, most of it the Ed25519 check, and makes no network
  call once the caches are warm. It runs inline; there is nothing to move to
  a blocking pool.
- **Safe to cancel.** If a request is dropped part-way (the caller
  disconnected), nothing is left half-updated. A request id is recorded only
  once the request has fully verified. Usage already handed to `report` or
  added to the stream meter is still delivered: delivery runs as its own
  task.

`cargo bench --features testing` measures full verification on one core and
on all of them. On the 14-core machine it was developed on: about 42,000
requests a second on one core and 290,000 on all cores with the system
allocator, and 460,000 (10.2x, the same factor as Ed25519 verification alone
on that machine) with a multi-threaded allocator such as `mimalloc`. If you
run at that scale, the allocator is the first thing to change.

## Running several replicas

The SDK holds no state that a replica cannot rebuild. Each process loads its
own configuration and keys, nothing needs a leader, and replicas can be added
or stopped at any time: any replica can serve any request.

Two things are per-process by default, and both take a shared store when you
want them enforced across replicas.

**Replay protection.** A request older than five minutes is refused
everywhere, with nothing to configure. Inside that window, each process
remembers the request ids it has accepted, so with the default in-memory
store a captured request could be replayed once against each other replica.
The default store holds one million ids for 610 seconds each, which is room
for about 1,600 requests a second sustained; when it is full it refuses new
requests rather than forget ids, so give a busier process more with
`MemoryNonceStore::with_capacity`.
To close that, implement `NonceStore` over a store your replicas share:

```rust,no_run
use farthershore_backend::{BoxError, Client, NonceStore};
use std::future::Future;
use std::pin::Pin;

struct SharedStore;

impl NonceStore for SharedStore {
    fn check_and_remember<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, BoxError>> + Send + 'a>> {
        Box::pin(async move {
            // SET {id} 1 NX EX 610 against your shared store.
            // Return Ok(true) when the id was already there.
            let _ = id;
            Ok(false)
        })
    }
}

fn client() -> Result<Client, farthershore_backend::Error> {
    Client::builder().nonce_store(SharedStore).build()
}
```

A store that returns an error refuses the request: the SDK never lets a
request through when it cannot check for a replay.
`fs.replay_protection()` reports which of the two is in effect.

**Webhook de-duplication.** The platform delivers each webhook at least once,
and the SDK remembers nothing between deliveries. Either make each handler
safe to repeat on `delivery.webhook_id` (a unique key on the row it writes is
enough), or give the receiver a `WebhookStore` backed by your database:

```rust,no_run
use farthershore_backend::webhooks::{WebhookClaim, WebhookSettlement, WebhookStore, Webhooks};
use farthershore_backend::BoxError;
use std::future::Future;
use std::pin::Pin;

struct Deliveries;

impl WebhookStore for Deliveries {
    fn claim<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<WebhookClaim, BoxError>> + Send + 'a>> {
        Box::pin(async move {
            // In one statement: insert {id} with a fresh token and a short
            // lease, unless a row exists. Then report what you found:
            // no row before        -> Fresh { token }
            // a row marked done    -> Processed
            // an unexpired lease   -> InFlight
            let _ = id;
            Ok(WebhookClaim::Fresh { token: "lease-token".to_owned() })
        })
    }

    fn settle<'a>(
        &'a self,
        id: &'a str,
        token: &'a str,
        outcome: WebhookSettlement,
    ) -> Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send + 'a>> {
        Box::pin(async move {
            // Only where the row still holds {token}: mark it done for
            // Processed, delete it for Release.
            let _ = (id, token, outcome);
            Ok(())
        })
    }
}

fn webhooks() -> Webhooks {
    Webhooks::new().store(Deliveries)
}
```

**Probes and shutdown.** `fs.is_ready()` says whether the configuration has
loaded; serve it from a readiness endpoint, separate from liveness. Name each
process with `instance_id` (a pod name works) so its health reports can be
told apart. On SIGTERM, stop the server first so requests in flight finish,
then `fs.shutdown().await`, which waits for responses still open and usage
still being delivered. Give it a timeout shorter than your host's
termination grace period.

## Versioning

This crate follows [semantic versioning](https://semver.org). Before 1.0, a
minor release may contain breaking changes; they are listed in the release
notes. The minimum supported Rust version is 1.89; raising it is a minor
release.

## Resources

- [API reference](https://docs.rs/farthershore-backend)
- [Farther Shore documentation](https://docs.farthershore.com)
- [Rust API template](https://github.com/farther-shore/api-template-rust)

## Contributing

This repository is published from Farther Shore's main source tree, and each
release replaces its contents. Please open an issue rather than a pull request.

## License

[MIT](LICENSE)
