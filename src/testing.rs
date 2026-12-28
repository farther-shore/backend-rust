//! Helpers for testing a backend that uses this SDK.
//!
//! A [`Platform`] stands in for Farther Shore, in process and with no
//! network: it serves the configuration the SDK loads, signs requests and
//! webhooks the way the platform does, and records the usage the backend
//! reports. It signs under a root key of its own, which only the clients it
//! builds trust.
//!
//! ```
//! use farthershore_backend::testing::Platform;
//! use farthershore_backend::{IncomingBody, IncomingRequest, Method};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! let platform = Platform::new();
//! let fs = platform.client();
//!
//! let body = br#"{"name":"a"}"#;
//! let headers = platform
//!     .request(Method::POST, "/v1/widgets")
//!     .body(body)
//!     .member("org_1", "mem_1", &["widgets:write"])
//!     .sign();
//!
//! let verified = fs
//!     .verify_request(IncomingRequest {
//!         method: Method::POST,
//!         path: "/v1/widgets",
//!         raw_query: "",
//!         headers: &headers,
//!         body: IncomingBody::Bytes(body),
//!         response: None,
//!     })
//!     .await
//!     .unwrap();
//! assert_eq!(verified.principal().unwrap().org_id, "org_1");
//! # });
//! ```
//!
//! In a test of a real server, build the app with [`Platform::client`], add
//! the signed headers to the request you send it, and assert on
//! [`Platform::reports`] and [`header_usage`].

// A test kit fails loudly: a broken fixture should stop the test at once.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use serde_json::{json, Value};

use crate::client::ClientBuilder;
use crate::http_client::{BoxError, HttpClient};
use crate::instant::format_rfc3339;
use crate::signing::issue::{self, Certificate};
use crate::signing::{self, PlatformRoot, Purpose, SignedDelivery, SignedRequest as Signed};
use crate::tracked::Tracked;
pub use crate::tracked::TrackedEvent;
use crate::usage::{lock, BoxFuture};
use crate::vocabulary::{EnvironmentKind, ErrorCode, SubjectKind, WebhookEventType};
use crate::{names, wire, Client};

/// A call the SDK makes to the platform, as recorded by
/// [`Platform::calls`] and failed on purpose by [`Platform::fail_next`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlatformCall {
    /// Loading the business's configuration.
    Configuration,
    /// Delivering usage reported after a response started.
    Usage,
    /// Reporting this process's health, or that it serves a declared route.
    Health,
    /// Reporting that the routes served are not the ones declared.
    Drift,
}

/// Where the fake platform receives usage: the address it signs into every
/// request.
const USAGE_PATH: &str = "/_fs/usage/reports";
const REPORT_URL: &str = "https://api.test/_fs/usage/reports";

/// The fake platform's own error codes, which are not the SDK's.
const PLATFORM_UNAVAILABLE: &str = "unavailable";
const PLATFORM_SIGNATURE_MISMATCH: &str = "signature_mismatch";
const PLATFORM_INVALID_EVENT: &str = "invalid_metering_event";
const PLATFORM_ALREADY_BILLED: &str = "post_stream_usage_already_billed";
const PLATFORM_NOT_FOUND: &str = "not_found";

/// Which environments a secret key serves, as the platform states it.
fn accepts(production: bool, non_production: Value) -> Value {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Accepts {
        production: bool,
        non_production: Value,
    }
    serde_json::to_value(Accepts {
        production,
        non_production,
    })
    .expect("the accepted environments serialize")
}

/// The production environment's label.
fn production_label() -> Value {
    let production = EnvironmentKind::Production.as_str();
    json!({ "id": null, "slug": production, "name": production, "kind": production, "branch": null })
}

impl PlatformCall {
    fn path(self) -> &'static str {
        match self {
            Self::Configuration => wire::BOOTSTRAP_PATH,
            Self::Usage => USAGE_PATH,
            Self::Health => wire::HEALTH_PATH,
            Self::Drift => wire::DRIFT_PATH,
        }
    }

    fn of(path: &str) -> Option<Self> {
        [Self::Configuration, Self::Usage, Self::Health, Self::Drift]
            .into_iter()
            .find(|call| call.path() == path)
    }
}

/// The secret key a [`Platform`] accepts.
pub const SECRET_KEY: &str = "fsrt_test_backendtest";
/// The business a [`Platform`] serves.
pub const BUSINESS_ID: &str = "biz_test";
/// The backend a [`Platform`] serves.
pub const BACKEND_ID: &str = "be_test";
/// The route a [`Platform`] serves.
pub const ROUTE_ID: &str = "route_test";

const API_URL: &str = "http://platform.test";
const JSON: &str = "application/json";
const POLICY_VERSION: &str = "pv_1";
const ENVIRONMENT_EPOCH: i64 = 1;

const ROOT_KID: &str = "backendtest-root";
const REQUEST_KID: &str = "backendtest-request";
const WEBHOOK_KID: &str = "backendtest-webhook";
/// A certificate is valid from a minute before it is used until an hour after.
const CERTIFICATE_LEAD_SECONDS: i64 = 60;
const CERTIFICATE_LIFETIME_SECONDS: i64 = 60 * 60;

/// The test platform's keys: a root, and the two keys it certifies.
#[derive(Clone)]
pub(crate) struct Signer {
    pub root: [u8; 32],
    pub request: [u8; 32],
    pub webhook: [u8; 32],
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer")
    }
}

impl Signer {
    /// The certificate for one of the two keys, as sent at `at`.
    pub(crate) fn certificate(&self, purpose: Purpose, at: i64) -> Certificate<'_> {
        let (kid, seed) = match purpose {
            Purpose::Request => (REQUEST_KID, &self.request),
            Purpose::Webhook => (WEBHOOK_KID, &self.webhook),
        };
        let not_before = (at - CERTIFICATE_LEAD_SECONDS).max(0);
        Certificate {
            purpose,
            kid,
            seed,
            not_before,
            not_after: at + CERTIFICATE_LIFETIME_SECONDS,
            root_kid: ROOT_KID,
            root_seed: &self.root,
        }
    }
}

fn certificate_header(signer: &Signer, purpose: Purpose, at: i64) -> String {
    signer
        .certificate(purpose, at)
        .header()
        .expect("the test certificate can be written")
}

/// Usage the backend delivered after a response had started.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// The request the usage belongs to.
    pub request_id: String,
    /// The caller's subscription.
    pub subscription_id: String,
    /// The usage, keyed by meter, then by measure.
    pub usage: BTreeMap<String, BTreeMap<String, u64>>,
    /// Usage-unit amounts, keyed by unit.
    pub units_consumed: BTreeMap<String, String>,
}

/// A stand-in for Farther Shore, for tests. Clones share one platform.
#[derive(Clone)]
pub struct Platform {
    inner: Arc<Inner>,
}

struct Inner {
    signer: Signer,
    state: Mutex<State>,
}

struct State {
    config: Value,
    reports: Vec<Report>,
    tracked: Tracked,
    failures: Vec<(PlatformCall, usize, StatusCode)>,
    calls: Vec<PlatformCall>,
    latency: Duration,
    nonces: Vec<(String, String)>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the system random source is available");
    bytes
}

fn unix_now() -> u64 {
    signing::unix_seconds(SystemTime::now()) as u64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Default for Platform {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Platform").finish_non_exhaustive()
    }
}

impl Platform {
    /// Starts a fake platform with fresh keys.
    pub fn new() -> Self {
        let config = json!({
            "business": { "id": BUSINESS_ID, "slug": "test" },
            "backend": { "id": BACKEND_ID, "slug": "backend", "name": "Backend" },
            "environments": [production_label()],
            "environment": {
                "id": null, "kind": "test", "scope": names::SCOPE_ALL,
                "accepts": accepts(true, json!(names::SCOPE_ALL)),
            },
            "metering": {
                "enabled": true, "credential": SECRET_KEY,
                "allowedMeters": [], "allowedRoutes": [], "perEventMax": 1_000_000_000,
            },
            "transport": { "mode": "direct", "runner": null },
            "routes": [{ "id": ROUTE_ID, "method": Method::POST.as_str(), "path": "/", "backendId": BACKEND_ID }],
            "policyVersion": POLICY_VERSION,
            "lock": { "surfaceHash": "sha256:test", "lockVersion": 1 },
            "refreshAfterSeconds": 3600,
        });
        Self {
            inner: Arc::new(Inner {
                signer: Signer {
                    root: random(),
                    request: random(),
                    webhook: random(),
                },
                state: Mutex::new(State {
                    config,
                    reports: Vec::new(),
                    tracked: Tracked::default(),
                    failures: Vec::new(),
                    calls: Vec::new(),
                    latency: Duration::ZERO,
                    nonces: Vec::new(),
                }),
            }),
        }
    }

    /// An SDK client that talks to this platform.
    pub fn client(&self) -> Client {
        self.client_builder()
            .build()
            .expect("the test platform's client configuration is valid")
    }

    /// A client builder that talks to this platform, for setting further
    /// options such as webhooks or a nonce store.
    pub fn client_builder(&self) -> ClientBuilder {
        Client::builder()
            .secret_key(SECRET_KEY)
            .api_url(API_URL)
            .http_client(self.clone())
            .trusted_roots(self.trusted_roots())
            .on_warning(|_| {})
    }

    /// The root this platform signs under. [`client_builder`] sets it. Pass
    /// it yourself to a [`Webhooks`](crate::webhooks::Webhooks) receiver
    /// used without a client, or to
    /// [`verify_webhook`](crate::webhooks::verify_webhook).
    ///
    /// [`client_builder`]: Self::client_builder
    pub fn trusted_roots(&self) -> Vec<PlatformRoot> {
        vec![PlatformRoot::new(
            ROOT_KID,
            issue::public_key(&self.inner.signer.root),
        )]
    }

    #[cfg(test)]
    pub(crate) fn signer(&self) -> &Signer {
        &self.inner.signer
    }

    /// Starts signing a request the way the gateway does. `target` is the
    /// path and query exactly as the request will be sent, such as
    /// `"/v1/widgets?limit=10"`.
    pub fn request(&self, method: Method, target: &str) -> SignedRequest {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        SignedRequest {
            signer: self.inner.signer.clone(),
            method,
            path: path.to_owned(),
            query: query.to_owned(),
            content_type: String::new(),
            body: Vec::new(),
            signed_body: None,
            claims: None,
            request_id: format!("req_{}", hex(&random::<12>())),
            sent_as: None,
            route_id: ROUTE_ID.to_owned(),
            business_id: BUSINESS_ID.to_owned(),
            backend_id: BACKEND_ID.to_owned(),
            policy_version: POLICY_VERSION.to_owned(),
            environment_id: None,
            environment_epoch: ENVIRONMENT_EPOCH,
            report_url: REPORT_URL.to_owned(),
            secret_key: SECRET_KEY.to_owned(),
            at: SystemTime::now(),
        }
    }

    /// The usage delivered after responses had started, oldest first.
    pub fn reports(&self) -> Vec<Report> {
        lock(&self.inner.state).reports.clone()
    }

    /// The analytics events the backend tracked, each with its customer and,
    /// when a request tracked it, that request. One entry per event id: an
    /// event sent twice is listed once, as the platform counts it. Each event
    /// is a call of its own, so two events of one request can be listed in
    /// either order.
    ///
    /// The SDK sends an event in the background, so flush the client first:
    ///
    /// ```
    /// # use farthershore_backend::testing::Platform;
    /// # use farthershore_backend::Client;
    /// # use std::time::Duration;
    /// # async fn example(platform: Platform, fs: Client) {
    /// assert!(fs.flush(Duration::from_secs(1)).await);
    /// assert_eq!(platform.tracked()[0].name, "report.exported");
    /// # }
    /// ```
    pub fn tracked(&self) -> Vec<TrackedEvent> {
        lock(&self.inner.state).tracked.list()
    }

    /// Makes the next `count` usage deliveries fail with HTTP 503. Analytics
    /// events go to the same address, so they count too.
    pub fn fail_next_reports(&self, count: usize) {
        self.fail_next(PlatformCall::Usage, count, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Makes the next `count` calls of this kind fail with HTTP `status`.
    pub fn fail_next(&self, call: PlatformCall, count: usize, status: StatusCode) {
        lock(&self.inner.state).failures.push((call, count, status));
    }

    /// Makes every call to the platform take this long to answer, to model
    /// a slow network.
    pub fn set_latency(&self, latency: Duration) {
        lock(&self.inner.state).latency = latency;
    }

    /// The calls the SDK has made to the platform, oldest first. Use it to
    /// assert that a code path makes no call to the platform.
    pub fn calls(&self) -> Vec<PlatformCall> {
        lock(&self.inner.state).calls.clone()
    }

    /// Changes the configuration the platform serves, for example to add a
    /// route or an environment. A client picks it up on its next refresh.
    pub fn update_config(&self, change: impl FnOnce(&mut Value)) {
        change(&mut lock(&self.inner.state).config);
    }

    /// Adds a preview environment to the business, alongside production.
    /// Sign a request for it with [`SignedRequest::environment`] and a
    /// webhook with [`WebhookBuilder::preview`]. Its name is its slug.
    pub fn add_preview(&self, id: &str, slug: &str, branch: Option<&str>) {
        self.update_config(|config| {
            if let Some(environments) = config["environments"].as_array_mut() {
                environments.push(json!({
                    "id": id, "slug": slug, "name": slug,
                    "kind": EnvironmentKind::Preview.as_str(), "branch": branch,
                }));
            }
        });
    }

    /// Makes the secret key one that serves production only, so requests
    /// and webhooks for a preview are refused. By default the key's scope is
    /// `all`: production and every preview.
    pub fn serve_production_only(&self) {
        self.update_config(|config| {
            config["environment"]["scope"] = json!(names::SCOPE_PRODUCTION);
            config["environment"]["accepts"] = accepts(true, json!([]));
        });
    }

    /// Makes the secret key one that serves only these previews, so requests
    /// and webhooks for production or any other preview are refused.
    pub fn serve_previews_only(&self, ids: &[&str]) {
        self.update_config(|config| {
            config["environment"]["scope"] = json!("environment");
            config["environment"]["accepts"] = accepts(false, json!(ids));
        });
    }

    /// Starts a webhook delivery signed the way the platform signs one. By
    /// default it is a production event of this platform's business.
    ///
    /// ```
    /// use bytes::Bytes;
    /// use farthershore_backend::testing::{Platform, SECRET_KEY};
    /// use farthershore_backend::webhooks::{WebhookEventType, Webhooks};
    /// use serde_json::json;
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let platform = Platform::new();
    /// let receiver = Webhooks::new()
    ///     .secret_key(SECRET_KEY)
    ///     .trusted_roots(platform.trusted_roots())
    ///     .on(WebhookEventType::SubscriptionCreated, |_event, _delivery| async { Ok(()) });
    ///
    /// let delivery = platform
    ///     .webhook(WebhookEventType::SubscriptionCreated, json!({ "subscriptionId": "sub_1" }))
    ///     .sign();
    /// let response = receiver.handle(&delivery.headers, Bytes::from(delivery.body)).await;
    /// assert_eq!(response.status, farthershore_backend::StatusCode::OK);
    /// # });
    /// ```
    pub fn webhook(&self, event_type: WebhookEventType, data: Value) -> WebhookBuilder {
        WebhookBuilder {
            signer: self.inner.signer.clone(),
            secret_key: SECRET_KEY.to_owned(),
            event_type: event_type.as_str().to_owned(),
            data,
            id: format!("test_{}", hex(&random::<12>())),
            business_id: BUSINESS_ID.to_owned(),
            environment: production_label(),
            created_at: None,
            timestamp: None,
        }
    }

    fn respond(&self, request: &Request<Bytes>) -> (StatusCode, Value) {
        let path = request.uri().path().to_owned();
        let call = PlatformCall::of(&path);
        let mut state = lock(&self.inner.state);
        state.calls.extend(call);
        if let Some(failure) = state
            .failures
            .iter_mut()
            .find(|(failing, count, _)| Some(*failing) == call && *count > 0)
        {
            failure.1 -= 1;
            return (
                failure.2,
                json!({ "error": { "code": PLATFORM_UNAVAILABLE } }),
            );
        }
        let authorized = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .is_some_and(|value| value.as_bytes() == format!("Bearer {SECRET_KEY}").as_bytes());
        let Some(call) = call else {
            return (
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": PLATFORM_NOT_FOUND } }),
            );
        };
        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                json!({ "error": { "code": ErrorCode::InvalidToken.as_str(), "message": "unknown secret key" } }),
            );
        }
        match call {
            PlatformCall::Configuration => configuration(&state.config, request.body()),
            PlatformCall::Health | PlatformCall::Drift => (StatusCode::OK, json!({ "ok": true })),
            PlatformCall::Usage => {
                let body = request.body();
                let signature = request
                    .headers()
                    .get(names::HEADER_METERING_SIGNATURE)
                    .and_then(|value| value.to_str().ok());
                if signature != Some(wire::hmac_base64url(body, SECRET_KEY).as_str()) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": { "code": PLATFORM_SIGNATURE_MISMATCH } }),
                    );
                }
                let invalid = (
                    StatusCode::BAD_REQUEST,
                    json!({ "error": { "code": PLATFORM_INVALID_EVENT } }),
                );
                let Ok(event) = serde_json::from_slice::<Value>(body) else {
                    return invalid;
                };
                if Tracked::is_report(&event) {
                    return state.tracked.receive(&event);
                }
                // The platform requires these, and records one report per
                // request.
                let present =
                    |key: &str| event[key].as_str().is_some_and(|value| !value.is_empty());
                if !(present("requestId") && present("subscriptionId") && present("nonce")) {
                    return invalid;
                }
                // As on the platform: sending the same report again is
                // accepted and recorded once; a different second report for
                // the same request is refused.
                let nonce = event["nonce"].as_str().unwrap_or_default().to_owned();
                if let Some(first) = state
                    .nonces
                    .iter()
                    .find(|(request_id, _)| event["requestId"] == request_id.as_str())
                {
                    if first.1 == nonce {
                        return (StatusCode::ACCEPTED, json!({ "ok": true }));
                    }
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        json!({ "error": { "code": PLATFORM_ALREADY_BILLED } }),
                    );
                }
                state.nonces.push((
                    event["requestId"].as_str().unwrap_or_default().to_owned(),
                    nonce,
                ));
                state.reports.push(Report {
                    request_id: event["requestId"].as_str().unwrap_or_default().to_owned(),
                    subscription_id: event["subscriptionId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    usage: usage_of(&event),
                    units_consumed: serde_json::from_value(event["unitsConsumed"].clone())
                        .unwrap_or_default(),
                });
                (StatusCode::ACCEPTED, json!({ "ok": true }))
            }
        }
    }
}

/// The configuration for a client, narrowed to the one environment it asked
/// for when it named its exact deployment. This platform has one backend,
/// which answers to any name.
fn configuration(config: &Value, request: &[u8]) -> (StatusCode, Value) {
    let mut config = config.clone();
    let request: Value = serde_json::from_slice(request).unwrap_or_default();
    let Some(wanted) = request["target"]["environment"].as_str() else {
        return (StatusCode::OK, config);
    };
    let label = config["environments"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|label| match label["id"].as_str() {
            None => wanted == EnvironmentKind::Production.as_str(),
            Some(id) => id == wanted || label["slug"] == wanted || label["name"] == wanted,
        })
        .cloned();
    let Some(label) = label else {
        return (
            StatusCode::NOT_FOUND,
            json!({ "error": { "code": ErrorCode::EnvironmentUnknown.as_str() } }),
        );
    };
    let environment = &mut config["environment"];
    if environment["epoch"].is_null() {
        environment["epoch"] = ENVIRONMENT_EPOCH.into();
    }
    environment["accepts"] = match label["id"].as_str() {
        None => accepts(true, json!([])),
        Some(id) => accepts(false, json!([id])),
    };
    environment["id"] = label["id"].clone();
    (StatusCode::OK, config)
}

fn usage_of(payload: &Value) -> BTreeMap<String, BTreeMap<String, u64>> {
    payload["measurements"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|measurement| {
            Some((
                measurement["meter"].as_str()?.to_owned(),
                serde_json::from_value(measurement["values"].clone()).ok()?,
            ))
        })
        .collect()
}

impl HttpClient for Platform {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, BoxError>> {
        let (status, body) = self.respond(&request);
        let latency = lock(&self.inner.state).latency;
        Box::pin(async move {
            if !latency.is_zero() {
                tokio::time::sleep(latency).await;
            }
            Ok(Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, JSON)
                .body(Bytes::from(body.to_string()))?)
        })
    }
}

/// The usage a response carries in its headers, keyed by meter then measure,
/// as the gateway would read it. `None` when the response carries none or
/// its signature does not match.
pub fn header_usage(headers: &HeaderMap) -> Option<BTreeMap<String, BTreeMap<String, u64>>> {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let payload = text(names::HEADER_METERING)?;
    if text(names::HEADER_METERING_TOKEN)? != SECRET_KEY
        || text(names::HEADER_METERING_SIGNATURE)?
            != wire::hmac_base64url(payload.as_bytes(), SECRET_KEY)
    {
        return None;
    }
    Some(usage_of(&serde_json::from_str(payload).ok()?))
}

/// A request being signed. Create one with [`Platform::request`] and finish
/// with [`sign`](Self::sign). With no [`member`](Self::member) or
/// [`service`](Self::service) the request carries no caller.
#[derive(Clone, Debug)]
#[must_use]
pub struct SignedRequest {
    signer: Signer,
    method: Method,
    path: String,
    query: String,
    content_type: String,
    body: Vec<u8>,
    signed_body: Option<Vec<u8>>,
    claims: Option<Value>,
    request_id: String,
    sent_as: Option<String>,
    route_id: String,
    business_id: String,
    backend_id: String,
    policy_version: String,
    environment_id: Option<String>,
    environment_epoch: i64,
    report_url: String,
    secret_key: String,
    at: SystemTime,
}

impl SignedRequest {
    /// The body the request will be sent with.
    pub fn body(mut self, body: &[u8]) -> Self {
        self.body = body.to_vec();
        self
    }

    /// The content type the request will be sent with. A content type that
    /// is exempt from hashing is signed with the streaming marker.
    pub fn content_type(mut self, content_type: &str) -> Self {
        self.content_type = content_type.to_owned();
        self
    }

    /// Signs as a member of a customer organization, holding the given
    /// permissions.
    pub fn member(self, org_id: &str, member_id: &str, permissions: &[&str]) -> Self {
        self.caller(org_id, member_id, SubjectKind::Member, permissions)
    }

    /// Signs as a service account of a customer organization, holding the
    /// given permissions.
    pub fn service(
        self,
        org_id: &str,
        service_account_id: &str,
        key_id: &str,
        permissions: &[&str],
    ) -> Self {
        let mut signed = self.caller(
            org_id,
            service_account_id,
            SubjectKind::Service,
            permissions,
        );
        if let Some(claims) = &mut signed.claims {
            claims["client_id"] = key_id.into();
        }
        signed
    }

    fn caller(
        mut self,
        org_id: &str,
        subject: &str,
        kind: SubjectKind,
        permissions: &[&str],
    ) -> Self {
        let kind = kind.as_str();
        self.claims = Some(json!({
            "cv": 2, "sub": subject, "org": org_id, "businessId": BUSINESS_ID,
            "compiledPlanId": "plan_test", "subscriptionId": "sub_test", "subscriberId": org_id,
            "environmentId": self.environment_id, "subjectKey": format!("{kind}:{subject}"),
            "subjectKind": kind, "permissions": permissions,
        }));
        self
    }

    /// Replaces the caller claims with your own, to model claims the helpers
    /// do not produce.
    pub fn claims(mut self, claims: Value) -> Self {
        self.claims = Some(claims);
        self
    }

    /// Signs these bytes instead of the request's body, to model a body
    /// changed after it was signed.
    pub fn signed_body(mut self, body: &[u8]) -> Self {
        self.signed_body = Some(body.to_vec());
        self
    }

    /// Sets the request id. The default is unique per request.
    pub fn request_id(mut self, id: &str) -> Self {
        self.request_id = id.to_owned();
        self
    }

    /// Sends the request with another request id than the one that is
    /// signed, so its headers are well formed but its signature does not
    /// verify.
    pub fn sent_as(mut self, request_id: &str) -> Self {
        self.sent_as = Some(request_id.to_owned());
        self
    }

    /// Signs for a route other than [`ROUTE_ID`].
    pub fn route(mut self, id: &str) -> Self {
        self.route_id = id.to_owned();
        self
    }

    /// Signs for a business other than [`BUSINESS_ID`].
    pub fn business(mut self, id: &str) -> Self {
        self.business_id = id.to_owned();
        self
    }

    /// Signs for a backend other than [`BACKEND_ID`].
    pub fn backend(mut self, id: &str) -> Self {
        self.backend_id = id.to_owned();
        self
    }

    /// Signs with another policy version.
    pub fn policy_version(mut self, version: &str) -> Self {
        self.policy_version = version.to_owned();
        self
    }

    /// Signs for a preview environment. The default is production. Call it
    /// before [`member`](Self::member) or [`service`](Self::service), so the
    /// caller claims name the same environment.
    pub fn environment(mut self, id: &str) -> Self {
        self.environment_id = Some(id.to_owned());
        self
    }

    /// Signs for another version of the environment, such as one that was
    /// deleted and created again. The default is 1.
    pub fn environment_epoch(mut self, epoch: i64) -> Self {
        self.environment_epoch = epoch;
        self
    }

    /// Signs another address for usage reported after the response.
    pub fn report_url(mut self, url: &str) -> Self {
        self.report_url = url.to_owned();
        self
    }

    /// Signs for a deployment that holds another secret key than
    /// [`SECRET_KEY`].
    pub fn secret_key(mut self, key: &str) -> Self {
        self.secret_key = key.to_owned();
        self
    }

    /// Sets when the request is signed. The default is now.
    pub fn at(mut self, time: SystemTime) -> Self {
        self.at = time;
        self
    }

    /// Returns the headers the gateway adds, so the request passes
    /// verification. Add them to the request you send.
    pub fn sign(self) -> HeaderMap {
        let body = self.signed_body.as_deref().unwrap_or(&self.body);
        let body_hash = signed_body_hash(&self.content_type, body);
        let context = self
            .claims
            .as_ref()
            .map(wire::encode_context)
            .unwrap_or_default();
        let timestamp = signing::unix_seconds(self.at);
        // Production is signed as an empty environment id, and the header is
        // still sent.
        let environment = self.environment_id.clone().unwrap_or_default();
        let key_ids = [signing::key_id(&self.secret_key)];
        let canonical = Signed {
            method: self.method.as_str(),
            path: &self.path,
            query: &self.query,
            body_hash: &body_hash,
            request_id: &self.request_id,
            timestamp,
            business_id: &self.business_id,
            backend_id: &self.backend_id,
            environment_id: &environment,
            environment_epoch: self.environment_epoch,
            route_id: &self.route_id,
            policy_version: &self.policy_version,
            context_hash: &wire::sha256_hex(context.as_bytes()),
            key_ids: &key_ids,
            report_url: &self.report_url,
        }
        .canonical(REQUEST_KID)
        .expect("the gateway could sign this request");
        let certificate = certificate_header(&self.signer, Purpose::Request, timestamp);
        let mut headers = HeaderMap::new();
        let mut set = |name: &'static str, value: &str| {
            let value =
                HeaderValue::from_str(value).expect("signed header values are visible ASCII");
            headers.insert(HeaderName::from_static(name), value);
        };
        set(
            names::HEADER_SIGNATURE,
            &issue::sign(&canonical, &self.signer.request),
        );
        set(names::HEADER_CERTIFICATE, &certificate);
        set(names::HEADER_KEY_IDS, &key_ids.join(","));
        set(
            names::HEADER_ENVIRONMENT_EPOCH,
            &self.environment_epoch.to_string(),
        );
        set(names::HEADER_REPORT_URL, &self.report_url);
        set(
            names::HEADER_REQUEST_ID,
            self.sent_as.as_deref().unwrap_or(&self.request_id),
        );
        set(names::HEADER_TIMESTAMP, &timestamp.to_string());
        set(names::HEADER_BUSINESS_ID, &self.business_id);
        set(names::HEADER_BACKEND_ID, &self.backend_id);
        set(names::HEADER_ROUTE_ID, &self.route_id);
        set(names::HEADER_POLICY_VERSION, &self.policy_version);
        set(names::HEADER_BODY_HASH, &body_hash);
        set(names::HEADER_ENVIRONMENT_ID, &environment);
        if !context.is_empty() {
            set(names::HEADER_CONTEXT, &context);
        }
        headers
    }
}

/// The body hash the gateway signs for a body of this content type.
fn signed_body_hash(content_type: &str, body: &[u8]) -> String {
    if wire::body_hash_exempt(content_type) || body.len() > wire::MAX_BODY_BYTES {
        return wire::STREAMING_BODY_HASH.to_owned();
    }
    if body.is_empty() {
        return wire::EMPTY_BODY_SHA256.to_owned();
    }
    wire::sha256_hex(body)
}

/// A webhook delivery being signed. Create one with [`Platform::webhook`].
#[derive(Clone, Debug)]
#[must_use]
pub struct WebhookBuilder {
    signer: Signer,
    secret_key: String,
    event_type: String,
    data: Value,
    id: String,
    business_id: String,
    environment: Value,
    created_at: Option<String>,
    timestamp: Option<u64>,
}

impl WebhookBuilder {
    /// Signs for a deployment that holds another secret key than
    /// [`SECRET_KEY`].
    pub fn secret_key(mut self, key: &str) -> Self {
        self.secret_key = key.to_owned();
        self
    }

    /// Sets the delivery id. The default is unique per delivery.
    pub fn id(mut self, id: &str) -> Self {
        self.id = id.to_owned();
        self
    }

    /// Sets the business id on the envelope.
    pub fn business_id(mut self, id: &str) -> Self {
        self.business_id = id.to_owned();
        self
    }

    /// Sends the event from a preview environment. The default is
    /// production.
    pub fn preview(mut self, id: &str, slug: &str, branch: &str) -> Self {
        self.environment = json!({
            "id": id, "slug": slug, "name": slug,
            "kind": EnvironmentKind::Preview.as_str(), "branch": branch,
        });
        self
    }

    /// Sends the event as a type this SDK does not know, as a newer platform
    /// might, to test an [`on_unknown`](crate::webhooks::Webhooks::on_unknown)
    /// handler.
    pub fn unknown_type(mut self, name: &str) -> Self {
        self.event_type = name.to_owned();
        self
    }

    /// Sets the envelope's `createdAt`. The default is now.
    pub fn created_at(mut self, created_at: &str) -> Self {
        self.created_at = Some(created_at.to_owned());
        self
    }

    /// Sets the signing time, in unix seconds. The default is now.
    pub fn timestamp(mut self, timestamp: u64) -> Self {
        self.timestamp = Some(timestamp);
        self
    }

    /// Builds the body and the signature headers.
    pub fn sign(self) -> SignedWebhook {
        let created_at = self
            .created_at
            .clone()
            .unwrap_or_else(|| format_rfc3339(Duration::from_secs(unix_now())));
        let body = json!({
            "id": self.id,
            "type": self.event_type,
            "createdAt": created_at,
            "businessId": self.business_id,
            "environmentId": self.environment["id"],
            "environment": self.environment,
            "data": self.data,
        })
        .to_string();
        self.signed(body)
    }

    /// Signs this body as it is, to model an envelope the platform would not
    /// send. The signature names what the body says.
    #[cfg(test)]
    pub(crate) fn sign_body(mut self, body: &str) -> SignedWebhook {
        let envelope: Value = serde_json::from_str(body).unwrap_or_default();
        let text = |key: &str| envelope[key].as_str().unwrap_or_default().to_owned();
        self.business_id = text("businessId");
        self.event_type = text("type");
        self.environment["id"] = envelope["environmentId"].clone();
        self.signed(body.to_owned())
    }

    fn signed(self, body: String) -> SignedWebhook {
        let timestamp = self.timestamp.unwrap_or_else(unix_now);
        let key_ids = [signing::key_id(&self.secret_key)];
        let canonical = SignedDelivery {
            webhook_id: &self.id,
            timestamp: timestamp as i64,
            business_id: &self.business_id,
            environment_id: self.environment["id"].as_str().unwrap_or_default(),
            event_type: &self.event_type,
            body_hash: &wire::sha256_hex(body.as_bytes()),
            key_ids: &key_ids,
        }
        .canonical(WEBHOOK_KID)
        .expect("the platform could sign this delivery");
        let signature = issue::sign(&canonical, &self.signer.webhook);
        let certificate = certificate_header(&self.signer, Purpose::Webhook, timestamp as i64);
        let mut headers = HeaderMap::new();
        for (name, value) in [
            (http::header::CONTENT_TYPE, JSON.to_owned()),
            (
                HeaderName::from_static(names::HEADER_WEBHOOK_ID),
                self.id.clone(),
            ),
            (
                HeaderName::from_static(names::HEADER_WEBHOOK_TIMESTAMP),
                timestamp.to_string(),
            ),
            (
                HeaderName::from_static(names::HEADER_WEBHOOK_SIGNATURE),
                signature,
            ),
            (
                HeaderName::from_static(names::HEADER_CERTIFICATE),
                certificate,
            ),
            (
                HeaderName::from_static(names::HEADER_KEY_IDS),
                key_ids.join(","),
            ),
            (
                HeaderName::from_static(names::HEADER_WEBHOOK_EVENT),
                self.event_type.clone(),
            ),
        ] {
            if let Ok(value) = HeaderValue::from_str(&value) {
                headers.insert(name, value);
            }
        }
        SignedWebhook {
            id: self.id,
            body,
            headers,
        }
    }
}

/// A signed webhook delivery: POST [`body`](Self::body) with
/// [`headers`](Self::headers).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SignedWebhook {
    /// The delivery id.
    pub id: String,
    /// The exact bytes to send.
    pub body: String,
    /// The content type and the signature headers.
    pub headers: HeaderMap,
}
