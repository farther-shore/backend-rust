# Farther Shore Backend SDK for Rust

> [!WARNING]
> **Currently broken — not suitable for production use yet.** This SDK has not yet been updated for Farther Shore's platform signatures v2 cutover and will reject live gateway requests and webhooks. Use [`@farthershore/backend`](https://www.npmjs.com/package/@farthershore/backend) (`0.32.0+`) for production backends until v2 support lands here.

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

- Rust 1.89 or later.
- A [Tokio](https://tokio.rs) runtime.
- One of the supported frameworks, or your own integration
  ([Other frameworks](#other-frameworks)):

| Framework                           | Version                   | Cargo feature |
| ----------------------------------- | ------------------------- | ------------- |
| axum                                | 0.8                       | `axum`        |
| actix-web                           | 4                         | `actix-web`   |
| Any `tower` server (hyper, tonic …) | `http` 1, `tower` 0.3/0.5 | `tower`       |

## Installation

```sh
cargo add farthershore-backend --features axum
```

Or in `Cargo.toml`:

```toml
[dependencies]
farthershore-backend = { version = "0.1", features = ["axum"] }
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

| `Context` method    | What it returns                                                                 |
| ------------------- | ------------------------------------------------------------------------------- |
| `principal()`       | The caller: `org_id` plus a member or service account. `None` if there is none. |
| `permissions()`     | The caller's permissions.                                                       |
| `credential_kind()` | `CredentialKind::PortalSession` or `CredentialKind::ApiKey`.                    |
| `environment()`     | The environment the request was made in: production or a preview.               |
| `request_id()`      | The request's id across the platform, for logs and support.                     |
| `signed_context()`  | The subscription, plan and subscriber the request is served under.              |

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
| `slug`        | the production slug           | Its slug, such as `pr-42`             |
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
the other way. To limit a deployment to some environments, use
[`ClientBuilder::environments`](#configuration); anything else is refused with
`environment_mismatch`. An environment your business does not have is refused
with `environment_unknown`.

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
  usage is delivered with one signed call, retried on failure. Dropping the
  `report` future does not interrupt that call.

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

> **Not available yet.** This SDK does not yet read the report address from a
> verified request, so its reports cannot reach the platform. Background usage
> reporting works only in the Node SDK for now.

Some usage has no request behind it: a running sandbox, stored data, a nightly
job. Declare it in your business with `fs.backgroundUsage()`, save the
customer's `subscriber_id` and the report address when they start the work, and
report while it runs:

```rust,no_run
use std::time::SystemTime;

use farthershore_backend::{BackgroundUsage, Client, ReportError, Usage};

struct Sandbox {
    id: String,
    subscriber_id: String,
    report_url: String,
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

`report_url` is the report address of one of the customer's requests. The amount
is the same `Usage` a request reports. It is drawn from the same balance and
counted against the same limits as the customer's requests. The work has already
happened, so a report is counted even when nothing is left, and `stop` tells you
to end the work. `stop_reason` is a `BackgroundUsageStopReason`. The work can
only stop when a report is answered, so report often.

`ReportError::NotRecorded` means the usage is not confirmed. When its `status` is
`None`, 429 or 5xx, report it again with the same `event_id`, within 7 days of
`occurred_at`: the same `event_id` never counts twice. Any other status is a
refusal: keep the report and fix its cause first.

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

Deliveries are verified with the [Standard Webhooks](https://www.standardwebhooks.com)
scheme (HMAC-SHA256, constant-time, 300 second tolerance) before a handler
runs; the signing secrets are loaded with your secret key. An accepted
delivery is answered 200 with a `WebhookOutcome`: `Handled`, `Ignored` (no
handler for the type), `UnknownType` (a type newer than this SDK; see
`Webhooks::on_unknown`) or `Duplicate`. A handler that returns an error is
answered 500 `handler_error` and the platform retries.

The platform delivers at least once. Make each handler safe to repeat on
`delivery.webhook_id`, or give `Webhooks::store` a `WebhookStore` backed by
your database (see [Concurrency and deployment](#concurrency-and-deployment)).
`Webhooks::on_rejected` and `Webhooks::on_duplicate` observe refusals and
duplicates for logs and metrics; they cannot change the answer.

To receive on a route of your own, with no client, set the endpoint's secret
with `Webhooks::secret` and call `Webhooks::handle`, or check a signature
alone with `webhooks::verify_webhook`, which returns a `WebhookVerifyError`.
To test a receiver, sign deliveries with `testing::webhook` ([Testing](#testing)).

## Frameworks

Every integration does the same things: it refuses a request that cannot
verify from its headers alone, reads the raw body (up to 10 MiB), verifies the
request, attaches the `Context`, removes the inbound `x-fs-*` headers so the
context is the only source of identity, and settles usage when the response
closes. A body whose content type is `multipart/form-data`,
`application/octet-stream` or `text/event-stream` is not read: it is left for
your handler to stream.

Mount the integration outermost, around every route the gateway calls. Health
checks the gateway does not call belong outside it.

### axum

Shown in the [quick start](#quick-start). `Context` and `Caller` are
extractors, and `Error` and `ReportError` are responses, so `?` answers a
refused request correctly. The layer hands the verified bytes on, so `Json`,
`Form` and `Bytes` work unchanged; axum's own 2 MiB `DefaultBodyLimit` still
applies to them.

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
`integration::ResponseGuard` until the response closes. The `integration`
module's documentation lists every step, and the three built-in integrations
use nothing else.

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
        .environments([EnvironmentSelector::Production])
        .on_warning(|message| log::warn!("farther shore: {message}"))
        .build()
}
```

| `ClientBuilder` method | Type                                            | Default                                        | Purpose                                                                         |
| ---------------------- | ----------------------------------------------- | ---------------------------------------------- | ------------------------------------------------------------------------------- |
| `secret_key`           | `impl Into<String>`                             | the `FS_SECRET_KEY` environment variable       | Your business's secret key: `fsrt_live_…` or `fsrt_test_…`                      |
| `api_url`              | `impl Into<String>`                             | the production Farther Shore API               | The API base URL, for a non-production platform                                 |
| `http_client`          | `impl HttpClient`                               | a new `reqwest::Client`                        | The client used to call the Farther Shore API                                   |
| `nonce_store`          | `impl NonceStore`                               | `MemoryNonceStore`: 1,000,000 ids              | Where accepted request ids are remembered                                       |
| `environments`         | `impl IntoIterator<Item = EnvironmentSelector>` | every environment the key serves               | Narrows the environments this client serves                                     |
| `webhooks`             | `Webhooks`                                      | no handlers                                    | Handlers for platform webhooks                                                  |
| `on_warning`           | `impl Fn(&str)`                                 | the `log` crate, `warn`, target `farthershore` | Where warnings are written; must not block (it runs on the usage delivery task) |
| `instance_id`          | `impl Into<String>`                             | none                                           | Names this process in the health it reports                                     |

`EnvironmentSelector::Production`, `EnvironmentSelector::Preview(slug_or_id)`
and `EnvironmentSelector::AllPreviews` only narrow: they never admit an
environment the key does not serve. An empty list or an empty preview name is
an `invalid_configuration` error from `build`, as is a malformed webhook
secret.

`Webhooks` has its own options: `secret` (set secrets in code instead of
loading them), `max_body_bytes` (default 1 MiB, `WEBHOOK_MAX_BODY_BYTES`),
`store`, `on_unknown`, `on_rejected` and `on_duplicate`.

The client loads its configuration on the first request; `fs.ready().await`
loads it eagerly. Once its configuration and the gateway's public keys are
cached, verifying a request makes no network call. Keys are refreshed every
five minutes; if a refresh fails, cached keys keep working until they are
fifteen minutes old, and then requests are refused rather than trusting keys
that may have been revoked. To use an HTTP client other than `reqwest`,
disable default features and implement `HttpClient`.

## Errors

The tree is small:

- **`Error`** is what verification, the `require_*` helpers and
  `ClientBuilder::build` return, and what the integrations answer with. It
  carries `code()` (an `ErrorCode`), `status()` (an `http::StatusCode`),
  `message()` for your logs (never sent to the caller), and
  `std::error::Error::source()` when there is an underlying cause. Its body is
  `{"error": "<code>"}`.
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
        ErrorCode::ExpiredSignature | ErrorCode::ClockSkew => {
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

| Code                          | `ErrorCode::`               | Status | Meaning                                                       |
| ----------------------------- | --------------------------- | ------ | ------------------------------------------------------------- |
| `missing_signature`           | `MissingSignature`          | 401    | The request did not come through the gateway                  |
| `malformed_signature`         | `MalformedSignature`        | 401    | A required platform header is missing or unreadable           |
| `unknown_key_id`              | `UnknownKeyId`              | 401    | The signing key is not one the platform publishes             |
| `jwks_unavailable`            | `JwksUnavailable`           | 401    | The configuration or the gateway's keys could not be loaded   |
| `bad_signature`               | `BadSignature`              | 401    | The signature does not match the request                      |
| `body_hash_mismatch`          | `BodyHashMismatch`          | 401    | The body is not the one that was signed, or could not be read |
| `route_mismatch`              | `RouteMismatch`             | 401    | The request was signed for another business or backend        |
| `clock_skew`                  | `ClockSkew`                 | 401    | The request is just outside the replay window                 |
| `expired_signature`           | `ExpiredSignature`          | 401    | The request is older than the replay window                   |
| `replayed_nonce`              | `ReplayedNonce`             | 401    | The request has been seen before                              |
| `body_too_large`              | `BodyTooLarge`              | 413    | The body is larger than 10 MiB                                |
| `environment_mismatch`        | `EnvironmentMismatch`       | 401    | The request is for an environment this backend does not serve |
| `environment_unknown`         | `EnvironmentUnknown`        | 401    | The signed environment is not one of the business's           |
| `missing_token`               | `MissingToken`              | 401    | No secret key was set (from `build`)                          |
| `invalid_token`               | `InvalidToken`              | 401    | The secret key is malformed or the platform rejected it       |
| `context_unverified`          | `ContextUnverified`         | 401    | No verified context, or its caller claims are invalid         |
| `principal_required`          | `PrincipalRequired`         | 401    | The route needs a caller and the request has none             |
| `member_subject_required`     | `MemberSubjectRequired`     | 403    | The operation needs a member                                  |
| `service_subject_required`    | `ServiceSubjectRequired`    | 403    | The operation needs a service account                         |
| `surface_not_allowed`         | `SurfaceNotAllowed`         | 403    | The platform refused the request's surface                    |
| `route_unknown`               | `RouteUnknown`              | 403    | This backend does not serve the signed route                  |
| `permission_denied`           | `PermissionDenied`          | 403    | The caller lacks a required permission                        |
| `invalid_json`                | `InvalidJson`               | 400    | A body that must be JSON is not                               |
| `internal_error`              | `InternalError`             | 500    | The handler failed, for example usage could not be recorded   |
| `webhook_secrets_unavailable` | `WebhookSecretsUnavailable` | 503    | The webhook signing secrets could not be loaded               |
| `webhook_secret_missing`      | `WebhookSecretMissing`      | 503    | No webhook signing secret is available for this key           |
| `method_not_allowed`          | `MethodNotAllowed`          | 405    | A webhook delivery used a method other than `POST`            |
| `payload_too_large`           | `PayloadTooLarge`           | 413    | A webhook body is larger than the limit                       |
| `raw_body_unavailable`        | `RawBodyUnavailable`        | 400    | A webhook body could not be read                              |
| `invalid_envelope`            | `InvalidEnvelope`           | 400    | A webhook body is not a well-formed platform event            |
| `business_mismatch`           | `BusinessMismatch`          | 401    | A webhook is for another business                             |
| `store_unavailable`           | `StoreUnavailable`          | 503    | Your `WebhookStore` returned an error                         |
| `in_flight`                   | `InFlight`                  | 503    | Another delivery of the same webhook is still running         |
| `handler_error`               | `HandlerError`              | 500    | Your webhook handler returned an error                        |
| `invalid_meter_key`           | `InvalidMeterKey`           | none   | A meter, measure or dimension key is malformed                |
| `invalid_meter_value`         | `InvalidMeterValue`         | none   | A usage value is malformed, or a request has too many         |
| `invalid_units_consumed`      | `InvalidUnitsConsumed`      | none   | A `units_consumed` entry is malformed                         |
| `invalid_background_usage`    | `InvalidBackgroundUsage`    | none   | A `BackgroundUsage` field is missing or malformed             |
| `invalid_configuration`       | `InvalidConfiguration`      | none   | The client was built with an option it cannot honour          |

A failure to load the configuration keeps the status the platform answered
with, so `jwks_unavailable` or `invalid_token` can arrive with another status
during an outage.

## Testing

The `testing` feature provides a fake platform that runs in process, with no
network. It signs requests the way the gateway does, signs webhooks the way
the platform does, and records the usage your backend reports.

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

`testing::webhook(..)` signs a delivery with no `Platform`, for a receiver
built with `Webhooks::secret`. `Platform::reports()` returns usage delivered
after a response started; `fail_next_reports(n)` and
`fail_next(PlatformCall::Configuration, n, StatusCode::SERVICE_UNAVAILABLE)`
make calls fail; `calls()` lists the calls made; `serve_production_only()` and
`serve_previews_only(&[..])` narrow the key's scope so you can assert the
refusals.

## Concurrency and deployment

**Share one client.** Build one `Client` at startup, inside your Tokio
runtime, and share it. It is `Send + Sync` and cheap to clone (a reference
count); one client serves every core of a multi-threaded runtime and every
actix-web worker.

- Configuration and keys are read from a snapshot that a refresh swaps in, so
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

- **Replay protection.** A request outside the replay window (300 seconds,
  plus 5 seconds of clock skew) is refused everywhere. Inside it, each process
  remembers the request ids it accepted, so with the default in-memory store a
  captured request could be replayed once against each other replica.
  `fs.replay_protection()` returns `ReplayMode::SingleInstance` or
  `ReplayMode::Shared`. To enforce it across replicas, implement `NonceStore`
  over a store they share, and **keep each id for at least 605 seconds** (the
  built-in store keeps 610). A store that returns an error refuses the
  request.
- **Webhook de-duplication.** Make each handler safe to repeat on
  `delivery.webhook_id`, or give the receiver a `WebhookStore`.

```rust,no_run
use farthershore_backend::webhooks::{WebhookClaim, WebhookSettlement, WebhookStore};
use farthershore_backend::{BoxError, BoxFuture, Client, NonceStore};

struct SharedNonces;

impl NonceStore for SharedNonces {
    fn check_and_remember<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, BoxError>> {
        Box::pin(async move {
            // SET {id} 1 NX EX 605; return Ok(true) when the id was already there.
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

## Versioning and support

This crate follows [semantic versioning](https://semver.org). Before 1.0, a
minor release (0.x) may contain breaking changes; each is listed in
[CHANGELOG.md](CHANGELOG.md). Fixes go into the latest release only. The
minimum supported Rust version is 1.89 and is tested in CI; raising it is a
minor release, noted in the changelog. The error codes and value sets are
shared with the Node, Go and Python SDKs and change in all four together.

## Contributing, security and license

This repository is published from Farther Shore's main source tree, and each
release replaces its contents, so please open an issue rather than a pull
request. Report a security problem privately to Farther Shore through
[farthershore.com](https://farthershore.com), not in a public issue.

Licensed under the [MIT license](LICENSE).
