# Changelog

Every notable change to `farthershore-backend`. The crate follows
[semantic versioning](https://semver.org); before 1.0, a minor release may
break the API, and each break is listed here.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requests and webhooks are verified with platform signatures v2, the only ones
the platform sends. Earlier versions refuse every real request and webhook, so
update to this one.

### Breaking

- A request is checked against the platform roots this crate pins, a short-lived
  certificate, a 60 second window with 5 seconds of clock skew, and this secret
  key's id. The SDK no longer fetches public keys. Nothing to change in your
  code.
- `ClientBuilder::environments` and `EnvironmentSelector::{Production, Preview,
AllPreviews}` are removed. Write
  `.environment(EnvironmentSelector::production())` or
  `.environment(EnvironmentSelector::preview("pr-42"))`, with the preview's
  name, slug or id. To serve several
  environments from one process, leave it out. There is no selector for "every
  preview": run a process for each, or one for everything the key serves.
- When the platform cannot be reached, the cached configuration keeps working
  for five minutes after its refresh was due, not five minutes after it was
  loaded.
- A preview name that fits more than one environment, one's name and another's
  slug, selects none of them when no backend is set: the request is refused with
  `environment_mismatch`. Use the id.
- Webhooks have no secrets. Remove `Webhooks::secret` from a receiver used with
  a client, and write `Webhooks::secret_key(FS_SECRET_KEY)` on one used without.
- `webhooks::verify_webhook` takes `(headers, body, secret_key, roots)`. Pass
  this backend's `FS_SECRET_KEY` and `PINNED_PLATFORM_ROOTS`.
- A shared `NonceStore` must keep each id for at least 70 seconds. It was 605;
  a longer time still works.
- `ErrorCode::ClockSkew` and `ErrorCode::WebhookSecretsUnavailable` are no
  longer raised. Match `ExpiredSignature` for a request outside the window.
  `UnknownKeyId` now means the request was signed for another secret key.
- Testing: `testing::webhook`, `webhook_secret` and `set_webhook_environments`
  are removed. Sign with `Platform::webhook(..)`, and give a receiver used
  without a client `.secret_key(testing::SECRET_KEY)` and
  `.trusted_roots(platform.trusted_roots())`. `SignedRequest::key_id` and
  `WebhookBuilder::secret` are now `secret_key`. `PlatformCall` has
  `Configuration`, `Usage`, `Health` and `Drift`.

### Added

- `ClientBuilder::backend` with `ClientBuilder::environment` binds a process to
  exactly one deployment. The first configuration fixes the business, backend
  and environment; a refresh that changes any of them is refused with
  `environment_mismatch` and never used.
- `ClientBuilder::base_path("/api")` serves a backend whose origin has a path,
  such as `https://example.com/api`. The gateway signs the path your customer
  called, so every request, webhook and usage report was refused when your host
  passed the prefix on. `Client::public_path` gives an integration of your own
  the path without it. Write the path percent-encoded, as in the URL: a
  character outside printable ASCII is `invalid_configuration`.
- `Context::report_url` and `Context::environment_epoch`.
- `Client::report_background_usage` works: save `Context::report_url` when the
  customer starts the work.
- `Client::ready_with_routes` compares the routes your app serves with the ones
  your business declares, and returns a `RouteReport`.
- `Error::reason` returns a `SignatureRefusalReason`, which is also in the
  response body.
- `PINNED_PLATFORM_ROOTS`, `PlatformRoot` and, for tests,
  `ClientBuilder::trusted_roots`.
- Every refused request is logged as a warning with its error code and an
  explanation, never with a header, key or body.
  `integration::log_refusal` does the same for an integration of your own.
- A webhook handler or `WebhookStore` that returns an error or panics is logged
  as a warning with the delivery id, the event type and the error.
- `Client::flush(timeout)` waits for usage still being delivered and leaves
  the client open. Await it before the response is handed to a host that
  freezes the process afterwards. It returns `false` if deliveries were still
  in flight.
- `Client::check_signature` and `Client::verify_checked` prove a signature
  from the headers alone and then verify the request without repeating that
  work, for an integration of your own. `integration::BoundedBody::discarding`
  reads a refused request's body without keeping it.
- `testing::SignedRequest::sent_as` signs a request whose signature does not
  verify.
- axum: `Option<Caller>` and `Option<Context>` are extractors, `None` where
  the plain extractor refuses.
- README: where the layer must sit in an axum router or an actix-web app to
  receive webhooks, a hyper example, what works with tonic (unary calls),
  other frameworks, hosts that freeze after the response, and which other
  crates' versions are part of this crate's API.

### Changed

- A failed request is not billed. When the service inside an integration
  returns an error (under Actix, a handler's error answered as a `5xx`), or a
  handler panics, before the response starts, the usage reported for the
  response and an open stream meter are dropped, where they were delivered
  afterwards. `ResponseGuard::fail` does the same for an integration of your
  own.
- The integrations prove the signature from the headers before they read the
  request body. A request without a valid signature is refused with its `401`
  whatever its size, where one with a body over 10 MiB was answered `413`,
  and none of its body is kept. A changed body signed for another secret key
  is `unknown_key_id`, where it was `body_hash_mismatch`.
- A request whose body arrives after its signature window has closed is
  refused with `401 expired_signature`, though its headers arrived in time.
- A body shorter than the request's `Content-Length` is refused with
  `400 raw_body_unavailable`: a layer in front read it. A request signed as
  having no body was verified against the nothing that was left, so a body
  added on the way passed.
- `Client::verify_request` refuses a body for itself (`raw_body_unavailable`,
  `body_too_large`) only once the signature holds. A request with no valid
  signature is refused with its `401` first, as the integrations do.

### Fixed

- A `WebhookStore` that panics no longer reaches the server. A panic in `claim`
  is answered with `store_unavailable`, and one in `settle` does not change the
  answer.
- An outage of the platform no longer slows every request down once a refresh is
  due. A request waits 2 seconds for it, not 10, and goes on with the cached
  configuration; the next attempt is 30 seconds later.
- Once the platform rejects the secret key, or answers for another deployment,
  every request is refused until a load succeeds. The cached configuration was
  still served until its next refresh, for up to an hour.
- A request signed under a newer policy version, for a route the client knows,
  waits at most 2 seconds for the new configuration, not 10.
- A successful answer that is not a configuration, such as a proxy's HTML page,
  no longer refuses requests while the cached configuration is usable.
- Usage reported after the response goes to the address the gateway signed into
  the request.
- Dropping the `report_background_usage` future no longer cancels the report.
- A webhook handler that panics releases its claim on the delivery and answers
  500 `handler_error`, so the platform retries. An observer that panics no
  longer changes the answer.
- actix-web: a request whose method cannot be read is refused instead of
  being verified as a `GET`. No known request reaches this.

## [0.3.2] - 2026-12-18

- `Client::report_background_usage` reports usage that no request caused, such
  as a running sandbox or stored data. The result says whether the customer's
  work should stop and what is left of their balance. Not available yet: this
  SDK does not yet read the report address from a verified request, so
  background usage reporting works only in the Node SDK for now.
- A request that arrives just as the first key fetch finishes is verified. It
  could be refused with a 401 saying the keys were not loaded yet.

## [0.3.1] - 2026-12-14

- Webhook timestamps with an impossible date, a malformed time zone offset or a 60th second are refused. They were accepted before and could be read as another time.

## [0.3.0] - 2026-12-11

- Post-stream usage delivery continues when you drop the report future. A terminal delivery failure sends one warning to `on_warning`.

## 0.2.2

### Documentation

- Added a README warning noting that this SDK is currently broken and not suitable for production use until platform signatures v2 support lands.

## 0.2.1

### Fixed

- A malformed permission token now means nothing: a requirement such as `a:` (empty verb), `*:read` (starred subject) or the empty string is denied, and a malformed or non-string grant satisfies nothing. The same rule now holds in every SDK.

## 0.2.0

The SDK now shares one vocabulary of error codes, statuses and value sets
with the Node, Go and Python SDKs. Verification, signing, configuration
loading, usage delivery and health reporting are unchanged.

### Breaking

- `ErrorCode` covers every shared code. New: the webhook codes
  (`WebhookSecretsUnavailable`, `WebhookSecretMissing`, `MethodNotAllowed`,
  `PayloadTooLarge`, `RawBodyUnavailable`, `InvalidEnvelope`,
  `BusinessMismatch`, `StoreUnavailable`, `InFlight`, `HandlerError`), the
  usage codes (`InvalidMeterKey`, `InvalidMeterValue`, `InvalidUnitsConsumed`)
  and `InvalidConfiguration`. `Internal` is renamed `InternalError`.
- `ErrorCode::status()` returns `Option<http::StatusCode>` from one table, and
  is `None` for the codes that are never an HTTP answer.
- `Error::status()` returns `http::StatusCode` instead of `u16`, and
  `std::error::Error::source()` now returns the underlying cause.
- A failure to load the configuration is answered with its code's status from
  the shared table: a rejected secret key is 401 `invalid_token` (it was the
  platform's 401 or 403), and any other failure is its code's status, usually
  401 `jwks_unavailable` (it was the platform's own status, such as 500).
- `ClientBuilder::build` and `Webhooks` report a bad option (an empty
  environment list, a malformed webhook secret, no HTTP client) with
  `invalid_configuration`; these were `invalid_token`, `jwks_unavailable` or
  `internal`. A missing secret key is still `missing_token`.
- `ReplayProtection` is renamed `ReplayMode`.
- `WebhookEventType::Test` is renamed `WebhookEventType::WebhookTest`.
- `WebhookRejectionReason` is now `Verify(WebhookVerifyError)` or
  `Refused(ErrorCode)`, and its `status()` returns `StatusCode`.
- `WebhookResponse::status` and `WebhookRejection::status` are `StatusCode`;
  `WebhookResponse::allow` is `Option<Method>`.
- Methods are `http::Method` (re-exported as `farthershore_backend::Method`)
  in `IncomingRequest::method`, `Client::handle_webhook`, `route_permission`
  and `testing::Platform::request`.
- `Usage::units` is removed. Report units with no meter as
  `Usage::default().units_consumed(unit, amount)`.
- `Health` no longer carries the secret key.
- The client no longer reads `FS_CORE_URL`. Set a non-production API with
  `ClientBuilder::api_url`; `FS_SECRET_KEY` is the only variable the SDK reads.
- `integration::body_unreadable` answers 401 `body_hash_mismatch` (it was
  400), with the read error as its source.
- A webhook body the integration cannot read is answered 400
  `raw_body_unavailable` (it was `invalid_body`).
- `testing::Platform::fail_next` takes a `StatusCode`.
- `#[must_use]` is added to builders, accessors and pure functions, so an
  ignored result is now a warning.

### Added

- `SubjectKind` and `Subject::kind()`.
- `WebhookOutcome`: `Handled`, `Ignored`, `UnknownType` or `Duplicate`.
- `ALL`, `as_str`, `parse` and `Display` on every value set: `ErrorCode`,
  `Transport`, `SubjectKind`, `MemberVia`, `CredentialKind`,
  `EnvironmentKind`, `ReplayMode`, `WebhookVerifyError`, `WebhookOutcome` and
  `WebhookEventType`.
- `SECRET_KEY_ENV` and `WEBHOOK_PATH` at the crate root, and `Method`,
  `StatusCode` and `BoxFuture` re-exported there.
- `WebhookVerifyError::status()` and `WebhookResponse::raw_body_unavailable()`.

## 0.1.1

The release this changelog starts from.
