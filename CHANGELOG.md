# Changelog

Every notable change to `farthershore-backend`. The crate follows
[semantic versioning](https://semver.org); before 1.0, a minor release may
break the API, and each break is listed here.

## [Unreleased]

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
