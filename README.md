# Farther Shore Backend SDK for Rust

[![Crates.io](https://img.shields.io/crates/v/farthershore-backend.svg)](https://crates.io/crates/farthershore-backend)
[![Documentation](https://docs.rs/farthershore-backend/badge.svg)](https://docs.rs/farthershore-backend)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

The Rust SDK for backends that run behind [Farther Shore](https://farthershore.com).
Farther Shore's gateway authenticates your customers, enforces their plans and
forwards each request to your backend with a signature. This crate runs inside
your API server and does four things there: it **verifies** that each request
came through the gateway unchanged and only once, it says **who is calling**
(the customer organization and the member or service account), it **reports
usage** so the request is metered, and it **receives webhooks** about
subscriptions, payments and customers. It is not a client for the Farther
Shore management API.

[Documentation](https://docs.farthershore.com) ·
[API reference](https://docs.rs/farthershore-backend) ·
[Rust API template](https://github.com/farther-shore/api-template-rust)

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [The verified request](#the-verified-request)
- [Reporting usage](#reporting-usage)
- [Webhooks](#webhooks)
- [Frameworks](#frameworks)
- [Configuration](#configuration)
- [Errors](#errors)
- [Testing](#testing)
- [Concurrency and deployment](#concurrency-and-deployment)
- [Versioning and support](#versioning-and-support)
- [Contributing, security and license](#contributing-security-and-license)

## Requirements

- Version 0.4.0 or later of this crate. Earlier versions cannot verify the
  signatures the platform sends today.
- Rust 1.89 or later. The newest release of a dependency can need a newer Rust
  than this crate does; see [Versioning and support](#versioning-and-support).
- A [Tokio](https://tokio.rs) runtime. A host without one, such as a
  WebAssembly worker, is not supported.
- One of the supported frameworks, or your own integration
  ([Other frameworks](#other-frameworks)):

| Framework                           | Version                   | Cargo feature |
| ----------------------------------- | ------------------------- | ------------- |
| axum                                | 0.8                       | `axum`        |
| actix-web                           | 4                         | `actix-web`   |
| Any `tower` server (hyper, tonic …) | `http` 1, `tower` 0.3/0.5 | `tower`       |

With tonic, unary calls only: see [tower, hyper and tonic](#tower-hyper-and-tonic).

## Installation

```sh
cargo add farthershore-backend --features axum
```

Or in `Cargo.toml`:

```toml
[dependencies]
farthershore-backend = { version = "0.5", features = ["axum"] }
```

| Feature      | Enables                                                                       | Default |
| ------------ | ----------------------------------------------------------------------------- | ------- |
| `axum`       | `farthershore_backend::axum`: the layer and extractors for axum (and `tower`) | no      |
| `actix-web`  | `farthershore_backend::actix`: middleware and extractors for actix-web        | no      |
| `tower`      | `farthershore_backend::tower`: the layer alone, for hyper, tonic and others   | no      |
| `testing`    | `farthershore_backend::testing`: an in-process fake platform for your tests   | no      |
| `reqwest`    | Calls the Farther Shore API with `reqwest`                                    | yes     |
| `rustls`     | TLS through rustls, for the `reqwest` client                                  | yes     |
| `native-tls` | TLS through the system library, for the `reqwest` client                      | no      |

## Quick start

Set your business's secret key, `export FS_SECRET_KEY=fsrt_live_...`, and run:

```rust,no_run
use axum::{routing::post, Json, Router};
use farthershore_backend::axum::FartherShoreLayer;
use farthershore_backend::{Caller, Client, Error, Usage};
use serde_json::{json, Value};

async fn create_widget(fs: Caller, Json(input): Json<Value>) -> Result<Json<Value>, Error> {
    fs.require_permission("widgets:write")?;
    fs.report(Usage::meter("widgets").value("created", 1)).await?;
    Ok(Json(json!({ "org": fs.org_id(), "input": input })))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fs = Client::from_env()?; // reads FS_SECRET_KEY, and nothing else
    fs.ready().await?; // fails fast on a bad key

    let app = Router::new()
        .route("/v1/widgets", post(create_widget))
        .layer(FartherShoreLayer::new(fs));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

That is the whole integration. A request that did not come through the gateway
never reaches `create_widget`: the layer answers it with 401 and the body
`{"error":"missing_signature"}`. There is no option to turn verification off.

## The verified request

The integration attaches a `Context` to every request it lets through. Take it
as a handler argument, or take a `Caller`, which is a `Context` known to carry
a caller: a handler that takes a `Caller` never runs for a request without
one, which is answered with 401 `principal_required`.

| `Context` method      | What it returns                                                                    |
| --------------------- | ---------------------------------------------------------------------------------- |
| `principal()`         | The caller: `org_id` plus a member or service account. `None` if there is none.    |
| `permissions()`       | The caller's permissions.                                                          |
| `credential_kind()`   | `CredentialKind::PortalSession` or `CredentialKind::ApiKey`.                       |
| `environment()`       | The environment the request was made in: production or a preview.                  |
| `environment_epoch()` | The version of that environment. It changes when one is deleted and created again. |
| `request_id()`        | The request's id across the platform, for logs and support.                        |
| `signed_context()`    | The subscription, plan and subscriber the request is served under.                 |
| `report_url()`        | Where to report [usage that outlives the request](#background-usage-no-request).   |

A caller is a customer organization and exactly one subject. Branch on the
subject, or on its `SubjectKind`:

```rust,no_run
use farthershore_backend::{Caller, Error, MemberVia, Subject, SubjectKind};

async fn whoami(fs: Caller) -> Result<String, Error> {
    let text = match &fs.principal().subject {
        Subject::Member { member_id, via: MemberVia::Session, .. } => {
            format!("member {member_id}, signed in")
        }
        Subject::Member { member_id, .. } => format!("member {member_id}, with a key"),
        Subject::Service { service_account_id, .. } => format!("service {service_account_id}"),
        _ => format!("a {} subject", fs.principal().subject.kind()),
    };
    if fs.principal().subject.kind() == SubjectKind::Service {
        fs.require_permission("widgets:admin")?;
    }
    Ok(format!("{text} of {}", fs.org_id()))
}
```

The gateway has already enforced each route's required permission. Use these
for finer rules inside a handler:

| Method                    | Behaviour                                                    |
| ------------------------- | ------------------------------------------------------------ |
| `has_permission(key)`     | `true` when the caller holds `key`, `"<subject>:*"` or `"*"` |
| `require_permission(key)` | 403 `permission_denied` unless the caller holds it           |
| `require_member()`        | The member id, or 403 `member_subject_required`              |
| `require_service()`       | The service account id, or 403 `service_subject_required`    |
| `route_permission(s, &m)` | The conventional permission for subject `s` and `Method` `m` |

A request with no permission set holds no permission.

### Environments

One process with one secret key whose scope is `all` serves production and
every preview environment. Every verified request carries the environment it
was signed for, read from the signed request and checked against your
business's environments, so a header a caller sets cannot change it:

| `Environment` | Production                    | A preview                             |
| ------------- | ----------------------------- | ------------------------------------- |
| `id`          | `None`                        | `Some`, and stable for its whole life |
| `slug`        | the production slug           | Its generated slug, always the same   |
| `kind`        | `EnvironmentKind::Production` | `EnvironmentKind::Preview`            |
| `branch`      | `None`                        | The branch it follows, when known     |

Pick storage per request from the label, never from a global "current
database": two requests for different environments run at the same time.
Keep connection strings in your own host's secrets; the platform does not
deliver them.

```rust
use std::collections::HashMap;

use farthershore_backend::Environment;

/// One connection string per environment slug.
fn by_slug<'a>(urls: &'a HashMap<String, String>, environment: &Environment) -> Option<&'a str> {
    urls.get(&environment.slug).map(String::as_str)
}

/// One connection string per branch, with production under its slug.
fn by_branch<'a>(urls: &'a HashMap<String, String>, environment: &Environment) -> Option<&'a str> {
    let key = if environment.is_production() {
        environment.slug.as_str()
    } else {
        environment.branch.as_deref()?
    };
    urls.get(key).map(String::as_str)
}
```

Treat `None` as an error, and never fall back from a preview to production or
the other way. An environment your business does not have is refused with
`environment_unknown`. When each environment has a deployment of its own, say
in code which one each process is ([Configuration](#one-process-per-deployment));
a request for any other is then refused with `environment_mismatch`.

## Reporting usage

Report **measurements, never money**. Values are observed facts such as tokens
or rows; Farther Shore owns what they cost. `Context::report` is the one
reporting verb, and it picks the transport, which the returned `ReportResult`
names as a `Transport`:

- **In-band** (`Transport::ResponseHeaders`). Before the response starts,
  usage rides the response as signed headers. No network call is made; the
  gateway reads the headers and removes them before your customer sees the
  response.
- **After the response** (`Transport::PostStream`). Once the response has
  started, such as when streaming or from a task that outlives the handler,
  usage is delivered with one signed call to the address the gateway signed
  into the request, retried on failure. Dropping the `report` future does not
  interrupt that call.

```rust,no_run
use farthershore_backend::{Context, ReportError, Transport, Usage};

async fn record(fs: &Context) -> Result<(), ReportError> {
    let result = fs
        .report(
            Usage::meter("model_usage")
                .value("input_tokens", 1200)
                .value("output_tokens", 300)
                .dim("model", "fast"),
        )
        .await?;
    if result.transport == Transport::PostStream {
        log::debug!("usage was delivered after the response started");
    }
    Ok(())
}
```

A request uses exactly one transport. Pass every measurement for a request to
one `report` call, as an array, so they are recorded together. A request
carries at most 50 measurements in all.

To break usage down in analytics by something you do not price by, add
`.property("region", "eu")` or `.property("cached", true)`. Properties are
booleans or text of up to 64 bytes on one line, up to 3 on a measurement. They
need a meter and values, and no declaration.

**Units only.** For a route whose cost your backend reports in the business's
usage unit, report the units with no meter, as an exact decimal string:

```rust,no_run
use farthershore_backend::{Context, ReportError, Usage};

async fn record(fs: &Context) -> Result<(), ReportError> {
    fs.report([
        Usage::meter("model_usage").value("output_tokens", 300),
        Usage::default().units_consumed("credits", "7.5"),
    ])
    .await?;
    Ok(())
}
```

**Streaming.** For a response produced over time, take the request's stream
meter and add to it as output is produced:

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
disconnects and the server drops it, the integration reports whatever was
added, once, so a caller that goes away mid-stream is billed for what it
received. Call `meter.end().await` for the result, or `meter.abort().await`
when you stop the stream early (usage already added is still reported). A
route that reports after its response has started must declare it in the
business (`postStream: true` on the route's metering); `meter.warning()` says
when it does not.

Malformed usage is a `ReportError::Invalid` with `invalid_meter_key`,
`invalid_meter_value` or `invalid_units_consumed`, and nothing is sent.

### Background usage: no request

Some usage has no request behind it: a running sandbox, stored data, a nightly
job. Declare it in your business with `fs.backgroundUsage()`, save the
customer's `subscriber_id` and the report address when they start the work, and
report while it runs:

```rust,no_run
use std::time::SystemTime;

use farthershore_backend::{BackgroundUsage, Caller, Client, ReportError, Usage};

/// Save this with the work: it outlives the request and the process.
struct Sandbox {
    id: String,
    subscriber_id: String,
    report_url: String,
}

/// Runs in the request that starts the work.
fn start_sandbox(fs: &Caller, id: String) -> Option<Sandbox> {
    Some(Sandbox {
        id,
        subscriber_id: fs.claims().subscriber_id.clone()?,
        report_url: fs.report_url().to_owned(),
    })
}

/// Returns whether the sandbox must stop.
async fn report_minute(
    fs: &Client,
    sandbox: &Sandbox,
    minute: u64,
    ended_at: SystemTime,
) -> Result<bool, ReportError> {
    let result = fs
        .report_background_usage(BackgroundUsage {
            source: "sandbox_compute".into(),
            subscriber_id: sandbox.subscriber_id.clone(),
            report_url: sandbox.report_url.clone(),
            event_id: format!("{}:{minute}", sandbox.id),
            occurred_at: ended_at,
            usage: Usage::default().units_consumed("compute_ms", "60000"),
        })
        .await?;
    Ok(result.stop)
}
```

Any verified request of that customer has the right `report_url`. The amount is
the same `Usage` a request reports. It is drawn from the same balance and
counted against the same limits as the customer's requests. The work has already
happened, so a report is counted even when nothing is left, and `stop` tells you
to end the work. Await it: nothing is sent until you do. A report that has
started is not cancelled when the future is dropped: it is delivered by its own
task. `stop_reason` is a `BackgroundUsageStopReason`. The work can
only stop when a report is answered, so report often.

`ReportError::NotRecorded` means the usage is not confirmed. When its `status` is
`None`, 429 or 5xx, report it again with the same `event_id`, within 7 days of
`occurred_at`: the same `event_id` never counts twice. Any other status is a
refusal: keep the report and fix its cause first.

### Analytics events

Usage is what you bill. An event is anything else worth counting: an export, a
search, a failed import. Track it from a handler and chart it later. Events are
never billed and need no declaration in your business.

```rust,no_run
use farthershore_backend::{Caller, EventProperties};

fn exported(fs: &Caller, pages: u64) {
    fs.track(
        "report.exported",
        EventProperties::new().set("format", "pdf").set("pages", pages),
    );
}
```

A name is lowercase words joined by dots. The properties describe the event:
up to 8 values, each a number, a boolean or up to 64 bytes of text on one line,
under names of lowercase letters, digits and `_`. Group and filter by text; sum
numbers.

`track` can never break a request. It returns nothing and never panics: an
event or a property that cannot be recorded is left out, and a warning says
which and why. Warnings go to the `log` crate, so install a logger or set
[`on_warning`](#configuration) to see them.

The SDK sends the event to Farther Shore in the background. Your response
never waits for it. Nothing about the response changes that: the event is sent
whether or not the request reports usage, when the handler fails, and when the
caller has gone away. On the client, `fs.flush(..)` waits for every event being
sent when it is called, and `fs.shutdown()` for every event still being sent.
On a host that freezes your code once it has answered, do the handler's work in
a function of its own, then flush on its result before the handler returns: see
[Hosts that freeze after the response](#hosts-that-freeze-after-the-response).

The event is recorded for the customer who made the request. A request with no
customer records none, and a warning says so.

Work with no request behind it, such as a nightly job, tracks with the client's
`fs.track` and the two values you saved from the customer's request, as
background usage does. Await it: nothing is sent until you do, and it returns
once Farther Shore has the event.

```rust,no_run
use std::time::SystemTime;

use farthershore_backend::{AnalyticsEvent, Client, EventProperties};

/// Saved from the request that started the job.
struct Export {
    id: String,
    /// `fs.claims().subscriber_id.clone()?`: `None` when the request names no
    /// customer.
    subscriber_id: String,
    /// `fs.report_url().to_owned()`
    report_url: String,
    finished_at: SystemTime,
}

async fn export_finished(fs: &Client, job: Export, rows: u64) {
    fs.track(AnalyticsEvent {
        subscriber_id: job.subscriber_id,
        report_url: job.report_url,
        name: "export.finished".to_owned(),
        properties: EventProperties::new().set("format", "csv").set("rows", rows),
        // The same on every retry, so a retried job records the event once.
        dedupe_key: Some(job.id),
        at: Some(job.finished_at),
    })
    .await;
}
```

A dedupe key is the same on every retry: the same name and key for the same
customer records it once. Two customers can use the same key, and an empty key
is no key. With a key, also pass the time the event happened, so a retry on a
later day is not counted again on that day. In a request, `track_with_options`
takes both:

```rust,no_run
use std::time::SystemTime;

use farthershore_backend::{Caller, EventProperties, TrackOptions};

fn imported(fs: &Caller, upload_id: &str, received_at: SystemTime) {
    fs.track_with_options(
        "import.finished",
        EventProperties::new().set("source", "csv"),
        // A retried import records the event once.
        TrackOptions::new().dedupe_key(upload_id).at(received_at),
    );
}
```

Only events from production are kept: an event from a preview is discarded,
with no warning. An event appears in analytics about a minute after it is
tracked:

```sh
farthershore analytics catalog fields my-business
farthershore analytics query my-business --metric "event_count(name=report.exported)" --by property.format --grain none --last 7d
```

The first command lists every event and property you sent, each with a query
that charts it. A breakdown or a filter by a property hides groups with fewer
than five customers.

## Webhooks

The platform delivers subscription, payment, balance and customer events to
`POST /_fs/webhooks` (`WEBHOOK_PATH`). Every integration answers that path
itself, before your routes, and reads the **raw body**: the signature covers
the exact bytes, so nothing may parse or re-serialize the body first. Register
handlers by `WebhookEventType` on the client:

```rust,no_run
use farthershore_backend::webhooks::{data, WebhookEventType, Webhooks};
use farthershore_backend::Client;

fn client() -> Result<Client, farthershore_backend::Error> {
    let webhooks = Webhooks::new()
        .on(WebhookEventType::PaymentFailed, |event, delivery| async move {
            let payment: data::PaymentFailed = event.data_as()?;
            log::info!("{}: payment failed for {:?}", delivery.webhook_id, payment.subscription_id);
            Ok(())
        })
        .on_rejected(|rejection| log::warn!("webhook refused: {}", rejection.reason));
    Client::builder().webhooks(webhooks).build()
}
```

A handler runs only for a delivery that Farther Shore signed for your secret
key within the last 60 seconds. There is no webhook secret to store or rotate,
and the check makes no network call. An accepted delivery is answered 200 with
a `WebhookOutcome`: `Handled`, `Ignored` (no handler for the type),
`UnknownType` (a type newer than this SDK; see `Webhooks::on_unknown`) or
`Duplicate`. A handler that returns an error or panics is answered 500
`handler_error`, and the platform retries. The failure is logged as a warning
with the delivery id, the event type and the error, and so is a `WebhookStore`
that fails.

The platform delivers at least once. Make each handler safe to repeat on
`delivery.webhook_id`, or give `Webhooks::store` a `WebhookStore` backed by
your database (see [Concurrency and deployment](#concurrency-and-deployment)).
`Webhooks::on_rejected` and `Webhooks::on_duplicate` observe refusals and
duplicates for logs and metrics; they cannot change the answer, even when they
panic.

To receive on a route of your own, with no client, give the receiver your
secret key with `Webhooks::secret_key` and call `Webhooks::handle`. To check a
signature alone, use `verify_webhook`, which returns a `WebhookVerifyError`:

```rust
use farthershore_backend::webhooks::{verify_webhook, WebhookVerifyError};
use farthershore_backend::PINNED_PLATFORM_ROOTS;

/// Returns the delivery's id. `body` is the raw body, exactly as received.
fn check(
    headers: &http::HeaderMap,
    body: &[u8],
    secret_key: &str,
) -> Result<String, WebhookVerifyError> {
    let verified = verify_webhook(headers, body, secret_key, PINNED_PLATFORM_ROOTS)?;
    Ok(verified.id)
}
```

It says only that Farther Shore signed the delivery for your key. Which
business and environment it is for is in the body, and comparing those with
your own is up to you. To test a receiver, see [Testing](#testing).

## Frameworks

Every integration does the same things: it refuses a request that cannot
verify from its headers alone, reads the raw body (up to 10 MiB), verifies the
request, attaches the `Context`, removes the inbound `x-fs-*` headers so the
context is the only source of identity, and settles usage when the response
closes. A request it refuses is logged as a warning with the error code and an
explanation, never with a header, key or body. A body whose content type is `multipart/form-data`,
`application/octet-stream` or `text/event-stream` is not read: it is left for
your handler to stream.

Mount the integration outermost, around every route the gateway calls, and
before any layer that reads the request body. Health checks the gateway does
not call belong outside it. A body that a layer in front already read is
refused with `400 raw_body_unavailable` when the request declares its length.
A body sent with no `Content-Length` (chunked, or over HTTP/2 without one) and
read in front of the integration cannot be told from a request with no body,
so the SDK verifies an empty one.

A failed request is not billed. When the service inside the integration
returns an error, or a handler panics, before the response starts, the usage
it had reported and its open stream meter are dropped: the caller got no
result. Under Actix that is a handler's error answered as a `5xx`; one answered
with a lower status, a refusal such as `403 permission_denied`, and a response
your handler built itself keep the usage. An axum handler cannot return an
error to the layer, so whatever it returns is a response and keeps the usage.
A caller that goes away before the response starts changes nothing: the usage
is delivered afterwards.

### axum

Shown in the [quick start](#quick-start). `Context` and `Caller` are
extractors, and `Error` and `ReportError` are responses, so `?` answers a
refused request correctly. The layer hands the verified bytes on, so `Json`,
`Form` and `Bytes` work unchanged; axum's own 2 MiB `DefaultBodyLimit` still
applies to them. `Option<Caller>` and `Option<Context>` are `None` where the
plain extractor would refuse, for a handler that also serves requests without
a caller.

**Put the layer around the whole router.** The layer receives webhooks at
`/_fs/webhooks` without a route of yours, from the router's fallback, so it
has to be where axum sends an unmatched path:

- `Router::layer`, called after the last `route`, wraps the routes and the
  fallback. Use it.
- `Router::route_layer` wraps matched routes only: webhooks are answered 404.
- A layered router under `Router::nest` only sees paths below its prefix:
  webhooks are answered 404. Layer the outer router instead.
- `a.merge(b)` keeps the fallback of `b`. To keep routes such as health
  checks outside the layer, merge the layered router last:
  `Router::new().merge(health).merge(api)`.

Check it with a test that posts a signed webhook
(`Platform::webhook` in [Testing](#testing)) through the router you serve.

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

Wrap the `App`, not a `web::scope`. Middleware on a scope only runs for
paths under it, so it never receives the webhooks sent to `/_fs/webhooks`.

The middleware hands the verified bytes on, up to 10 MiB, and actix-web's
extractors then apply their own smaller limits: 2 MiB for `web::Json`,
256 KiB for `web::Bytes` and `String`, and 32 KiB for `web::Form` (16 KiB
before actix-web 4.10). Raise the
ones you use with `web::JsonConfig`, `web::PayloadConfig` and
`web::FormConfig`.

### tower, hyper and tonic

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

**hyper.** hyper 1 has its own service trait. Wrap your `tower` service in
the layer once, and give each connection a clone of it:

```rust,no_run
use std::convert::Infallible;

use bytes::Bytes;
use farthershore_backend::tower::{FartherShoreLayer, RequestBody};
use farthershore_backend::{Client, Context};
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tower::{Layer, ServiceExt};

async fn whoami(request: Request<RequestBody<Incoming>>) -> Result<Response<Full<Bytes>>, Infallible> {
    let org = request
        .extensions()
        .get::<Context>()
        .and_then(|fs| fs.principal())
        .map(|principal| principal.org_id.clone())
        .unwrap_or_default();
    Ok(Response::new(Full::new(Bytes::from(org))))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fs = Client::from_env()?;
    let service = FartherShoreLayer::new(fs).layer(tower::service_fn(whoami));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", 3000)).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let service = service.clone();
        tokio::spawn(async move {
            let service =
                hyper::service::service_fn(move |request| service.clone().oneshot(request));
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
```

**tonic.** `Server::builder().layer(FartherShoreLayer::new(fs))` verifies
unary calls. The layer reads a request's whole body to check it before your
service runs, so a call that streams its request waits until the caller has
finished sending; do not put client-streaming or bidirectional calls behind
it. A request it refuses is answered with the HTTP status and JSON body
described under [Errors](#errors), not with a gRPC status.

### Other frameworks

The framework-neutral call is `Client::verify_request`. It takes the method,
the raw path and query, the headers and the raw body, and returns the
`Context` or an `Error` to answer with:

```rust,no_run
use farthershore_backend::{
    Client, Context, Error, IncomingBody, IncomingRequest, Method, ResponseLane,
};

async fn verify(
    fs: &Client,
    headers: &http::HeaderMap,
    body: &[u8],
    lane: &ResponseLane,
) -> Result<Context, Error> {
    fs.verify_request(IncomingRequest {
        method: Method::POST,
        path: "/v1/widgets",
        raw_query: "",
        headers,
        body: IncomingBody::Bytes(body),
        response: Some(lane.clone()),
    })
    .await
}
```

Answer an `Error` with `error.status()` and `error.body()`. After the handler,
add what `lane.close()` returns to the response headers, and hold an
`integration::ResponseGuard` until the response closes. Call
`integration::log_refusal` for each request you refuse. When
`fs.public_path(path)` equals `WEBHOOK_PATH`, hand the raw body to
`fs.handle_webhook` instead of verifying a request. The `integration` module's
documentation lists every step, and the three built-in integrations use nothing
else. One of those steps is `fs.check_signature`, which proves the signature
from the headers before you read a body; pass its proof to `fs.verify_checked`
in place of `verify_request`.

Where the other frameworks stand:

- **poem and salvo** each have a `tower-compat` feature that mounts a `tower`
  layer; use `FartherShoreLayer` through it. This crate does not test them.
- **warp** filters become a `tower` service with `warp::service`; wrap that
  service in `FartherShoreLayer`. This crate does not test it.
- **Rocket** has no middleware that can answer a request, so write a request
  guard that follows the steps above: buffer the body, call `verify_request`,
  and return the `Context`. Mount a route at `WEBHOOK_PATH` for webhooks.
- **AWS Lambda** with `lambda_http` runs a `tower` service, so an axum router
  with the layer works as it is. Read
  [Hosts that freeze after the response](#hosts-that-freeze-after-the-response).

## Configuration

**Only the secret key comes from the environment.** `Client::from_env()`, or a
builder with no `secret_key`, reads `FS_SECRET_KEY` (`SECRET_KEY_ENV`); the
SDK reads no other variable. Every other option is set in code:

```rust,no_run
use farthershore_backend::{Client, EnvironmentSelector, MemoryNonceStore};

fn client(secret_key: String) -> Result<Client, farthershore_backend::Error> {
    Client::builder()
        .secret_key(secret_key)
        .instance_id("api-1")
        .nonce_store(MemoryNonceStore::with_capacity(2_000_000))
        .backend("api")
        .environment(EnvironmentSelector::production())
        .on_warning(|message| log::warn!("farther shore: {message}"))
        .build()
}
```

| `ClientBuilder` method | Type                                     | Default                                        | Purpose                                                                         |
| ---------------------- | ---------------------------------------- | ---------------------------------------------- | ------------------------------------------------------------------------------- |
| `secret_key`           | `impl Into<String>`                      | the `FS_SECRET_KEY` environment variable       | Your business's secret key: `fsrt_live_…` or `fsrt_test_…`                      |
| `backend`              | `impl Into<String>`                      | the one the key is for                         | The one backend this process is. Needs `environment`                            |
| `environment`          | `EnvironmentSelector`                    | every environment the key serves               | The one environment this process serves                                         |
| `base_path`            | `impl Into<String>`                      | none                                           | The path of this backend's origin, such as `/api`, when your host passes it on  |
| `api_url`              | `impl Into<String>`                      | the production Farther Shore API               | The API base URL, for a non-production platform                                 |
| `http_client`          | `impl HttpClient`                        | a new `reqwest::Client`                        | The client used to call the Farther Shore API                                   |
| `nonce_store`          | `impl NonceStore`                        | `MemoryNonceStore`: 1,000,000 ids              | Where accepted request ids are remembered                                       |
| `webhooks`             | `Webhooks`                               | no handlers                                    | Handlers for platform webhooks                                                  |
| `on_warning`           | `impl Fn(&str)`                          | the `log` crate, `warn`, target `farthershore` | Where warnings are written; must not block (it runs on the usage delivery task) |
| `instance_id`          | `impl Into<String>`                      | none                                           | Names this process in the health it reports                                     |
| `trusted_roots`        | `impl IntoIterator<Item = PlatformRoot>` | `PINNED_PLATFORM_ROOTS`                        | Whose signatures are trusted. Only tests change it                              |

Write `base_path` as it appears in the URL, percent-encoded: `/caf%C3%A9`, not
`/café`, which `build` refuses with `invalid_configuration`.

`Webhooks` has its own options: `max_body_bytes` (default 1 MiB,
`WEBHOOK_MAX_BODY_BYTES`), `store`, `on_unknown`, `on_rejected` and
`on_duplicate`. `secret_key` and `trusted_roots` are for a receiver used with
no client; one given to a client uses the client's.

### One process per deployment

By default a client serves every environment its secret key serves. When each
environment has its own deployment, say in code which backend and which
environment this process is:

```rust
use farthershore_backend::{Client, EnvironmentSelector};

let production = Client::builder()
    .backend("api")
    .environment(EnvironmentSelector::production());
let preview = Client::builder()
    .backend("api")
    .environment(EnvironmentSelector::preview("pr-42")); // its name, slug or id
# let _ = (production, preview);
```

Such a client is for exactly that one deployment. A request for another backend
is refused with `route_mismatch`. A request or webhook for another environment
is refused with `environment_mismatch`, and so is a request for an environment
that was since deleted and created again under the same name. Read the two names
from your own settings if you like; the SDK reads no variable but the secret
key.

`environment` without `backend` only narrows what the key serves; it never
widens it. A name that fits more than one preview, one's name and another's
slug, selects none of them, and their requests are refused with
`environment_mismatch`: use the id. `build` returns `invalid_configuration` for
`backend` without `environment`, and for a name that is empty, has space around
it or means more than one environment, such as `*` or `all`.

A process stays the deployment it started as. If the platform's configuration
ever comes back for another business, backend or environment, the SDK refuses it
with `environment_mismatch`, never uses it, and refuses requests until the
platform answers for this deployment again.

### Loading the configuration

The client loads its configuration on the first request; `fs.ready().await`
loads it eagerly. After that, verifying a request makes no network call: the
SDK carries the public keys it trusts, `PINNED_PLATFORM_ROOTS`, and each request
brings a short-lived certificate signed by one of them. The configuration is
refreshed as often as the platform asks.

If a refresh fails, the cached configuration keeps working for five minutes
after the refresh was due, and then requests are refused with
`jwks_unavailable`. An outage costs your customers little: a request waits at
most 2 seconds for a due refresh before it goes on with the cached
configuration, and after a failure the next attempt is 30 seconds later. An
answer that is not a configuration, such as a proxy's HTML page, counts as a
failure. With nothing cached to use, or for a route or environment the client
does not know, a request waits up to 10 seconds.

Two answers are decisions, not failures: a rejected secret key
(`invalid_token`) and a configuration for another deployment
(`environment_mismatch`). After either, every request is refused, whatever is
cached, until a load succeeds.

`fs.ready_with_routes(..)` also compares the routes your app serves with the
ones your business declares. A router cannot be asked for its routes, so pass
them:

```rust,no_run
use farthershore_backend::{Client, Error, Method};

async fn start(fs: &Client) -> Result<(), Error> {
    let report = fs
        .ready_with_routes([
            (Method::POST, "/v1/widgets"),
            (Method::GET, "/v1/widgets/{id}"),
        ])
        .await?;
    if !report.in_sync {
        log::warn!("this app does not serve the routes its business declares");
    }
    Ok(())
}
```

The returned `RouteReport` says what was found. A declared route that was
waiting to be served is confirmed, and a difference is reported to the platform.
Neither a difference nor a failed report stops your app from starting; only a
configuration that cannot be loaded is an error.

To use an HTTP client other than `reqwest`, disable default features and
implement `HttpClient`.

## Errors

The tree is small:

- **`Error`** is what verification, the `require_*` helpers and
  `ClientBuilder::build` return, and what the integrations answer with. It
  carries `code()` (an `ErrorCode`), `status()` (an `http::StatusCode`),
  `message()` for your logs (never sent to the caller), and
  `std::error::Error::source()` when there is an underlying cause. Its body is
  `{"error": "<code>"}`, and a refusal may add details such as a `reason`.
- **`ReportError`** says why usage was not recorded: `Invalid { code, .. }`
  for malformed usage, `NotRecorded { transport, reason, platform_code, status }`
  when delivery failed. It converts into a 500 `internal_error` `Error`, with
  the `ReportError` as its source, so `?` works in a handler that returns
  `Error`.
- **`WebhookVerifyError`** is why `verify_webhook` refused a signature:
  `MissingHeaders` (400), `InvalidTimestamp`, `TimestampOutOfTolerance` or
  `NoMatchingSignature` (401).

Branch on the code with `match`:

```rust
use farthershore_backend::{Error, ErrorCode};

fn log_refusal(error: &Error) {
    match error.code() {
        ErrorCode::ExpiredSignature => {
            log::warn!("check this server's clock: {error}");
        }
        ErrorCode::PermissionDenied => {
            log::info!("missing {:?}", error.required_permission());
        }
        code => log::debug!("refused with {code} ({})", error.status()),
    }
}
```

Every code is shared by the four Farther Shore backend SDKs, and
`ErrorCode::status()` gives its HTTP status from this table (`None` for the
codes that are never an HTTP answer). `tests/vocabulary.rs` checks the table
against the shared vocabulary.

| Code                          | `ErrorCode::`               | Status | Meaning                                                          |
| ----------------------------- | --------------------------- | ------ | ---------------------------------------------------------------- |
| `missing_signature`           | `MissingSignature`          | 401    | The request did not come through the gateway                     |
| `malformed_signature`         | `MalformedSignature`        | 401    | A required platform header is missing or unreadable              |
| `unknown_key_id`              | `UnknownKeyId`              | 401    | The request was signed for another secret key than this one      |
| `jwks_unavailable`            | `JwksUnavailable`           | 401    | The configuration could not be loaded                            |
| `bad_signature`               | `BadSignature`              | 401    | The signature or its certificate does not match the request      |
| `body_hash_mismatch`          | `BodyHashMismatch`          | 401    | The body is not the one that was signed, or could not be read    |
| `route_mismatch`              | `RouteMismatch`             | 401    | The request was signed for another business or backend           |
| `clock_skew`                  | `ClockSkew`                 | 401    | Not used by this version                                         |
| `expired_signature`           | `ExpiredSignature`          | 401    | The request is over a minute old, or its certificate has expired |
| `replayed_nonce`              | `ReplayedNonce`             | 401    | The request has been seen before                                 |
| `body_too_large`              | `BodyTooLarge`              | 413    | The body is larger than 10 MiB                                   |
| `environment_mismatch`        | `EnvironmentMismatch`       | 401    | The request is for an environment this process does not serve    |
| `environment_unknown`         | `EnvironmentUnknown`        | 401    | The signed environment is not one of the business's              |
| `missing_token`               | `MissingToken`              | 401    | No secret key was set (from `build`)                             |
| `invalid_token`               | `InvalidToken`              | 401    | The secret key is malformed or the platform rejected it          |
| `context_unverified`          | `ContextUnverified`         | 401    | No verified context, or its caller claims are invalid            |
| `principal_required`          | `PrincipalRequired`         | 401    | The route needs a caller and the request has none                |
| `member_subject_required`     | `MemberSubjectRequired`     | 403    | The operation needs a member                                     |
| `service_subject_required`    | `ServiceSubjectRequired`    | 403    | The operation needs a service account                            |
| `surface_not_allowed`         | `SurfaceNotAllowed`         | 403    | The platform refused the request's surface                       |
| `route_unknown`               | `RouteUnknown`              | 403    | This backend does not serve the signed route                     |
| `permission_denied`           | `PermissionDenied`          | 403    | The caller lacks a required permission                           |
| `invalid_json`                | `InvalidJson`               | 400    | A body that must be JSON is not                                  |
| `internal_error`              | `InternalError`             | 500    | The handler failed, for example usage could not be recorded      |
| `webhook_secrets_unavailable` | `WebhookSecretsUnavailable` | 503    | Not used by this version                                         |
| `webhook_secret_missing`      | `WebhookSecretMissing`      | 503    | A `Webhooks` receiver used with no client has no secret key      |
| `method_not_allowed`          | `MethodNotAllowed`          | 405    | A webhook delivery used a method other than `POST`               |
| `payload_too_large`           | `PayloadTooLarge`           | 413    | A webhook body is larger than the limit                          |
| `raw_body_unavailable`        | `RawBodyUnavailable`        | 400    | The request or webhook body was read before the SDK saw it       |
| `invalid_envelope`            | `InvalidEnvelope`           | 400    | A webhook body is not a well-formed platform event               |
| `business_mismatch`           | `BusinessMismatch`          | 401    | A webhook is for another business                                |
| `store_unavailable`           | `StoreUnavailable`          | 503    | Your `WebhookStore` returned an error or panicked                |
| `in_flight`                   | `InFlight`                  | 503    | Another delivery of the same webhook is still running            |
| `handler_error`               | `HandlerError`              | 500    | Your webhook handler returned an error or panicked               |
| `invalid_meter_key`           | `InvalidMeterKey`           | none   | A meter, measure or dimension key is malformed                   |
| `invalid_meter_value`         | `InvalidMeterValue`         | none   | A usage value is malformed, or a request has too many            |
| `invalid_units_consumed`      | `InvalidUnitsConsumed`      | none   | A `units_consumed` entry is malformed                            |
| `invalid_background_usage`    | `InvalidBackgroundUsage`    | none   | A `BackgroundUsage` field is missing or malformed                |
| `invalid_configuration`       | `InvalidConfiguration`      | none   | The client was built with an option it cannot honour             |

A refused signature may say more in `error.reason()`, a
`SignatureRefusalReason`, which is also in the response body, as in
`{"error": "unknown_key_id", "reason": "key_not_authorized"}`:

| Reason                  | With                | What to do                                                         |
| ----------------------- | ------------------- | ------------------------------------------------------------------ |
| `key_not_authorized`    | `unknown_key_id`    | Check that `FS_SECRET_KEY` is this backend's current key           |
| `unknown_platform_root` | `bad_signature`     | Update this crate: the platform signs with a root it does not know |
| `certificate_expired`   | `expired_signature` | Check the host's clock                                             |
| `certificate_invalid`   | `bad_signature`     | Nothing: the request did not come from the platform                |

## Testing

The `testing` feature provides a fake platform that runs in process, with no
network and no real key. It signs requests and webhooks the way the platform
does, under a root of its own, and records the usage your backend reports.

```toml
[dev-dependencies]
farthershore-backend = { version = "0.5", features = ["axum", "testing"] }
tower = { version = "0.5", features = ["util"] }
```

```rust,no_run
use axum::body::Body;
use axum::{routing::post, Router};
use farthershore_backend::axum::FartherShoreLayer;
use farthershore_backend::testing::{header_usage, Platform};
use farthershore_backend::{Caller, Error, Method, StatusCode, Usage};
use http::Request;
use tower::ServiceExt;

async fn create_widget(fs: Caller) -> Result<&'static str, Error> {
    fs.report(Usage::meter("widgets").value("created", 1)).await?;
    Ok("created")
}

#[tokio::test]
async fn creating_a_widget_is_metered() {
    let platform = Platform::new();
    let app = Router::new()
        .route("/v1/widgets", post(create_widget))
        .layer(FartherShoreLayer::new(platform.client()));

    let body = br#"{"name":"a"}"#;
    let mut request = Request::post("/v1/widgets").body(Body::from(&body[..])).unwrap();
    request.headers_mut().extend(
        platform
            .request(Method::POST, "/v1/widgets")
            .body(body)
            .member("org_1", "mem_1", &["widgets:write"])
            .sign(),
    );

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let usage = header_usage(response.headers()).unwrap();
    assert_eq!(usage["widgets"]["created"], 1);
}
```

Environments and webhooks are signed the same way. Set the environment before
the caller:

```rust,no_run
use farthershore_backend::testing::Platform;
use farthershore_backend::webhooks::WebhookEventType;
use farthershore_backend::Method;

let platform = Platform::new();
platform.add_preview("env_a", "pr-42", Some("feature/login"));

let request = platform
    .request(Method::GET, "/v1/widgets")
    .environment("env_a")
    .member("org_1", "mem_1", &[])
    .sign();
let event = platform
    .webhook(WebhookEventType::SubscriptionCreated, serde_json::json!({}))
    .preview("env_a", "pr-42", "feature/login")
    .sign();
# let _ = (request, event);
```

**Analytics events.** Flush the client, then read the fake platform's tracked
events. `platform.tracked()` lists each event your code sent once, with its
customer (`subscriber_id`) and, for an event of a request, that request
(`request_id`):

```rust,no_run
use std::time::Duration;

use axum::body::Body;
use axum::{routing::post, Router};
use farthershore_backend::axum::FartherShoreLayer;
use farthershore_backend::testing::Platform;
use farthershore_backend::{Caller, EventProperties, Method};
use http::Request;
use tower::ServiceExt;

async fn search(fs: Caller) -> &'static str {
    fs.track("search.empty", EventProperties::new().set("terms", 3));
    "nothing found"
}

#[tokio::test]
async fn an_empty_search_is_tracked() {
    let platform = Platform::new();
    let fs = platform.client();
    let app = Router::new()
        .route("/v1/searches", post(search))
        .layer(FartherShoreLayer::new(fs.clone()));

    let mut request = Request::post("/v1/searches").body(Body::empty()).unwrap();
    let signed = platform.request(Method::POST, "/v1/searches");
    request.headers_mut().extend(signed.member("org_1", "mem_1", &[]).sign());
    app.oneshot(request).await.unwrap();

    assert!(fs.flush(Duration::from_secs(5)).await);
    let events = platform.tracked();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].name, "search.empty");
    assert_eq!(events[0].properties, EventProperties::new().set("terms", 3));
    assert_eq!(events[0].subscriber_id, "org_1");
}
```

`platform.client()` and `platform.client_builder()` trust the fake platform's
root. A client or a `Webhooks` receiver you build yourself needs
`.trusted_roots(platform.trusted_roots())`.

To test that your app refuses what it should, sign for something else:
`secret_key(..)` for another secret key, `backend(..)` for another backend,
`environment_epoch(..)` for an environment that was deleted and created again,
and `at(..)` for another time. `serve_production_only()` and
`serve_previews_only(&[..])` narrow what the key serves.

`Platform::reports()` returns usage delivered after a response started;
`fail_next_reports(n)` and
`fail_next(PlatformCall::Configuration, n, StatusCode::SERVICE_UNAVAILABLE)`
make calls fail; `calls()` lists the calls made.

## Concurrency and deployment

**Share one client.** Build one `Client` at startup, inside your Tokio
runtime, and share it. It is `Send + Sync` and cheap to clone (a reference
count); one client serves every core of a multi-threaded runtime and every
actix-web worker.

- The configuration is read from a snapshot that a refresh swaps in, so
  requests never wait for each other to read them, and concurrent refreshes
  share one call to the platform.
- Verifying a request is CPU work of roughly 25 microseconds, most of it the
  Ed25519 check. It runs inline; there is nothing to move to a blocking pool.
- A request dropped part-way leaves nothing half-updated: its id is recorded
  only once it has fully verified, and usage already handed to `report` or a
  stream meter is delivered by its own task.

`cargo bench --features testing` measures full verification. On a 14-core
machine: about 42,000 requests a second on one core and 290,000 on all cores
with the system allocator, and 460,000 with a multi-threaded allocator such
as `mimalloc`.

**Replicas.** The SDK holds no state a replica cannot rebuild: nothing needs a
leader, and any replica can serve any request. Two things are per process by
default, and each takes a shared store:

- **Replay protection.** A request outside the replay window (60 seconds,
  plus 5 seconds of clock skew) is refused everywhere. Inside it, each process
  remembers the request ids it accepted, so with the default in-memory store a
  captured request could be replayed once against each other replica.
  `fs.replay_protection()` returns `ReplayMode::SingleInstance` or
  `ReplayMode::Shared`. To enforce it across replicas, implement `NonceStore`
  over a store they share, and **keep each id for at least 70 seconds**, as the
  built-in store does: the window, plus the 5 seconds of clock difference
  allowed on either side. A store that returns an error refuses the request.
- **Webhook de-duplication.** Make each handler safe to repeat on
  `delivery.webhook_id`, or give the receiver a `WebhookStore`.

```rust,no_run
use farthershore_backend::webhooks::{WebhookClaim, WebhookSettlement, WebhookStore};
use farthershore_backend::{BoxError, BoxFuture, Client, NonceStore};

struct SharedNonces;

impl NonceStore for SharedNonces {
    fn check_and_remember<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, BoxError>> {
        Box::pin(async move {
            // SET {id} 1 NX EX 70; return Ok(true) when the id was already there.
            let _ = id;
            Ok(false)
        })
    }
}

struct Deliveries;

impl WebhookStore for Deliveries {
    fn claim<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<WebhookClaim, BoxError>> {
        Box::pin(async move {
            // In one statement: insert {id} with a fresh token and a short
            // lease unless a row exists, then answer Fresh { token },
            // Processed (a row marked done) or InFlight (a live lease).
            let _ = id;
            Ok(WebhookClaim::Fresh { token: "lease-1".to_owned() })
        })
    }

    fn settle<'a>(
        &'a self,
        id: &'a str,
        token: &'a str,
        outcome: WebhookSettlement,
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move {
            // Only where the row still holds {token}: mark it done for
            // Processed, delete it for Release.
            let _ = (id, token, outcome);
            Ok(())
        })
    }
}

fn client() -> Result<Client, farthershore_backend::Error> {
    Client::builder().nonce_store(SharedNonces).build()
}
```

**Probes and shutdown.** `fs.is_ready()` says whether the configuration has
loaded; serve it from a readiness endpoint, separate from liveness, and name
each process with `instance_id`. On SIGTERM, stop the server first so requests
in flight finish, then call `fs.shutdown().await`, which waits for responses
still open and usage still being delivered. It has no deadline of its own:
wrap it in `tokio::time::timeout` shorter than your host's grace period.
A terminal post-stream usage delivery failure emits one warning through the
configured `on_warning` sink (by default, the `log` facade with target
`farthershore`), even if every report future was dropped.
The warning names the lane and error code without logging request bodies or keys.
Automatic stream completion does not log that delivery failure again; failures
before delivery emit `stream usage was not recorded: <code>` without error text.

### Hosts that freeze after the response

Some hosts stop running your process once a response is complete, between
invocations or after an idle period: function platforms, and container
platforms that bill by request. Work still in flight then waits for the next
request, or is lost with the instance.

- **Usage reported before the response starts is safe.** It rides the
  response headers and needs no call of its own.
- **Usage reported after the response has started needs delivering first.**
  Deliver it as the last step of the response body, so the response is not
  complete, and the host cannot freeze the process, before the platform has
  the usage:

```rust,no_run
use std::convert::Infallible;

use axum::body::Body;
use farthershore_backend::{Caller, Usage};
use futures_util::{stream, StreamExt};

async fn complete(fs: Caller) -> Body {
    let meter = fs.meter_stream();
    let counting = meter.clone();
    let words = stream::iter(["Hello", ", ", "world"]).map(move |word| {
        let _ = counting.add(Usage::meter("model_usage").value("output_tokens", 1));
        word
    });
    // Runs after the last word and before the body ends.
    let delivered = stream::once(async move {
        let _ = meter.end().await;
        ""
    });
    Body::from_stream(words.chain(delivered).map(Ok::<_, Infallible>))
}
```

- **An analytics event needs delivering too.** Every tracked event is sent in
  the background, which a frozen process does not finish. Flush before the
  handler returns, whether it succeeded or failed, as shown below.
- **Do not report from a task that outlives the response** on such a host,
  and await every `report_background_usage` and `Client::track` call before
  you return.
- **Replay protection needs a shared `NonceStore`,** as for
  [replicas](#concurrency-and-deployment): every instance is its own process.
- **`fs.flush(timeout)` waits for the events and the usage being delivered
  when it is called**, and leaves the client open for the next invocation. It
  waits for nothing that starts later, and not for a response to finish, so a
  handler can await it. It returns `false` if those deliveries were still in
  flight after `timeout`.
- **Flush when the handler fails too.** Do the handler's work in a function
  of its own and flush after it, whatever it returned. In a handler `fs` is
  the request, so take the client from your state:

```rust,no_run
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use farthershore_backend::{Caller, Client, EventProperties};

async fn search(
    State(client): State<Client>,
    fs: Caller,
) -> Result<&'static str, StatusCode> {
    let answer = find(&fs).await;
    // Runs whatever `find` returned: the event is delivered before the host
    // can freeze.
    if !client.flush(Duration::from_secs(5)).await {
        eprintln!("usage or events were still being delivered");
    }
    answer
}

async fn find(fs: &Caller) -> Result<&'static str, StatusCode> {
    fs.track("search.empty", EventProperties::new());
    Err(StatusCode::NOT_FOUND)
}
```

- `fs.shutdown()` is for the end of the process, not the end of an
  invocation.

## Versioning and support

This crate follows [semantic versioning](https://semver.org). Before 1.0, a
minor release (0.x) may contain breaking changes; each is listed in
[CHANGELOG.md](CHANGELOG.md). Fixes go into the latest release only. The
minimum supported Rust version is 1.89 and is tested in CI; raising it is a
minor release, noted in the changelog. On a Rust older than the newest, let
Cargo choose dependencies it can build, with `resolver = "3"` in your
`Cargo.toml`. If a build still asks for a newer Rust because of `parking_lot`,
run `cargo update tokio --precise 1.54.0`. The error codes and value sets are
shared with the Node, Go and Python SDKs and change in all four together.

**Other crates in the public API.** Types from these crates appear in this
crate's signatures, so the major version of each (before 1.0, the minor) is
part of this crate's own API, and moving to a new one is a breaking release
here: `http` 1 and `bytes` 1 always; `axum` 0.8, `tower-layer` 0.3,
`tower-service` 0.3 and `http-body` 1 with the `axum` or `tower` feature;
`actix-web` 4 with `actix-web`; `reqwest` 0.13 with `reqwest`. Your
application must use the same versions for the types to match. CI compares
each change with the last release using `cargo-semver-checks`.

## Contributing, security and license

This repository is published from Farther Shore's main source tree, and each
release replaces its contents, so please open an issue rather than a pull
request. Report a security problem privately to Farther Shore through
[farthershore.com](https://farthershore.com), not in a public issue.

Licensed under the [MIT license](LICENSE).
