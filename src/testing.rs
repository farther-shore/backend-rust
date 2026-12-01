//! Helpers for testing a backend that uses this SDK.
//!
//! A [`Platform`] stands in for Farther Shore, in process and with no
//! network: it serves the configuration and keys the SDK loads, signs
//! requests the way the gateway does, and records the usage the backend
//! reports.
//!
//! ```
//! use farthershore_backend::testing::Platform;
//! use farthershore_backend::{IncomingBody, IncomingRequest};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! let platform = Platform::new();
//! let fs = platform.client();
//!
//! let body = br#"{"name":"a"}"#;
//! let headers = platform
//!     .request("POST", "/v1/widgets")
//!     .body(body)
//!     .member("org_1", "mem_1", &["widgets:write"])
//!     .sign();
//!
//! let verified = fs
//!     .verify_request(IncomingRequest {
//!         method: "POST",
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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response};
use serde_json::{json, Value};

use crate::client::ClientBuilder;
use crate::http_client::{BoxError, HttpClient};
use crate::usage::{lock, BoxFuture};
use crate::webhooks::WebhookEventType;
use crate::{wire, Client};

/// A call the SDK makes to the platform, as recorded by
/// [`Platform::calls`] and failed on purpose by [`Platform::fail_next`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlatformCall {
    /// Loading the business's configuration.
    Configuration,
    /// Loading the keys that sign requests.
    Keys,
    /// Delivering usage reported after a response started.
    Usage,
    /// Reporting this process's health.
    Health,
    /// Loading the webhook signing secrets.
    WebhookSecrets,
}

impl PlatformCall {
    fn path(self) -> &'static str {
        match self {
            Self::Configuration => "/v1/runtime/bootstrap",
            Self::Keys => "/.well-known/jwks.json",
            Self::Usage => "/v1/metering/events",
            Self::Health => "/v1/runtime/health",
            Self::WebhookSecrets => "/v1/runtime/webhook-secrets",
        }
    }

    fn of(path: &str) -> Option<Self> {
        [
            Self::Configuration,
            Self::Keys,
            Self::Usage,
            Self::Health,
            Self::WebhookSecrets,
        ]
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
const KEY_ID: &str = "backendtest-key";
const POLICY_VERSION: &str = "pv_1";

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
    seed: [u8; 32],
    webhook_secret: String,
    state: Mutex<State>,
}

struct State {
    config: Value,
    reports: Vec<Report>,
    failures: Vec<(PlatformCall, usize, u16)>,
    calls: Vec<PlatformCall>,
    latency: Duration,
    webhook_environments: Option<Vec<Value>>,
    nonces: Vec<(String, String)>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the system random source is available");
    bytes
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
    /// Starts a fake platform with a fresh signing key.
    pub fn new() -> Self {
        let webhook_secret = format!(
            "fswh_{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, random::<32>())
        );
        let config = json!({
            "business": { "id": BUSINESS_ID, "slug": "test" },
            "backend": { "id": BACKEND_ID, "slug": "backend", "name": "Backend" },
            "backendIds": [BACKEND_ID],
            "environments": [
                { "id": null, "slug": "production", "name": "production", "kind": "production", "branch": null },
            ],
            "environment": {
                "id": null, "kind": "test", "scope": "all",
                "accepts": { "production": true, "nonProduction": "all" },
            },
            "verification": {
                "required": true, "jwksUrl": format!("{API_URL}/.well-known/jwks.json"),
                "clockSkewSeconds": 5, "replayWindowSeconds": 300,
            },
            "metering": {
                "enabled": true, "endpoint": "/v1/metering/events", "credential": SECRET_KEY,
                "allowedMeters": [], "allowedRoutes": [], "perEventMax": 1_000_000_000,
            },
            "transport": { "mode": "direct", "runner": null },
            "routes": [{ "id": ROUTE_ID, "method": "POST", "path": "/", "backendId": BACKEND_ID }],
            "policyVersion": POLICY_VERSION,
            "lock": { "surfaceHash": "sha256:test", "lockVersion": 1 },
            "refreshAfterSeconds": 3600,
        });
        Self {
            inner: Arc::new(Inner {
                seed: random(),
                webhook_secret,
                state: Mutex::new(State {
                    config,
                    reports: Vec::new(),
                    failures: Vec::new(),
                    calls: Vec::new(),
                    latency: Duration::ZERO,
                    webhook_environments: None,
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
            .on_warning(|_| {})
    }

    /// Starts signing a request the way the gateway does. `target` is the
    /// path and query exactly as the request will be sent, such as
    /// `"/v1/widgets?limit=10"`.
    pub fn request(&self, method: &str, target: &str) -> SignedRequest {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        SignedRequest {
            seed: self.inner.seed,
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            content_type: String::new(),
            body: Vec::new(),
            signed_body: None,
            claims: None,
            request_id: format!("req_{}", hex(&random::<12>())),
            route_id: ROUTE_ID.to_owned(),
            business_id: BUSINESS_ID.to_owned(),
            backend_id: BACKEND_ID.to_owned(),
            policy_version: POLICY_VERSION.to_owned(),
            environment_id: None,
            key_id: KEY_ID.to_owned(),
            at: SystemTime::now(),
        }
    }

    /// The usage delivered after responses had started, oldest first.
    pub fn reports(&self) -> Vec<Report> {
        lock(&self.inner.state).reports.clone()
    }

    /// Makes the next `count` usage deliveries fail with HTTP 503.
    pub fn fail_next_reports(&self, count: usize) {
        self.fail_next(PlatformCall::Usage, count, 503);
    }

    /// Makes the next `count` calls of this kind fail with HTTP `status`.
    pub fn fail_next(&self, call: PlatformCall, count: usize, status: u16) {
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
                    "id": id, "slug": slug, "name": slug, "kind": "preview", "branch": branch,
                }));
            }
        });
    }

    /// Makes the secret key one that serves production only, so requests
    /// and webhooks for a preview are refused. By default the key's scope is
    /// `all`: production and every preview.
    pub fn serve_production_only(&self) {
        self.update_config(|config| {
            config["environment"]["scope"] = json!("production");
            config["environment"]["accepts"] = json!({ "production": true, "nonProduction": [] });
        });
    }

    /// Makes the secret key one that serves only these previews, so requests
    /// and webhooks for production or any other preview are refused.
    pub fn serve_previews_only(&self, ids: &[&str]) {
        self.update_config(|config| {
            config["environment"]["scope"] = json!("environment");
            config["environment"]["accepts"] = json!({ "production": false, "nonProduction": ids });
        });
    }

    /// Limits the webhook endpoint to these environments (`None` is
    /// production). By default it covers every environment in the
    /// configuration.
    pub fn set_webhook_environments(&self, environment_ids: &[Option<&str>]) {
        lock(&self.inner.state).webhook_environments =
            Some(environment_ids.iter().map(|id| json!(id)).collect());
    }

    /// The signing secret this platform's webhook endpoint uses.
    pub fn webhook_secret(&self) -> &str {
        &self.inner.webhook_secret
    }

    /// Starts a webhook delivery signed with this platform's webhook secret.
    pub fn webhook(&self, event_type: WebhookEventType, data: Value) -> WebhookBuilder {
        webhook(event_type, data)
            .secret(&self.inner.webhook_secret)
            .business_id(BUSINESS_ID)
    }

    fn respond(&self, request: &Request<Bytes>) -> (u16, Value) {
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
            return (failure.2, json!({ "error": { "code": "unavailable" } }));
        }
        let authorized = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .is_some_and(|value| value.as_bytes() == format!("Bearer {SECRET_KEY}").as_bytes());
        if !authorized && path != "/.well-known/jwks.json" {
            return (
                401,
                json!({ "error": { "code": "invalid_token", "message": "unknown secret key" } }),
            );
        }
        match path.as_str() {
            "/v1/runtime/bootstrap" => (200, state.config.clone()),
            "/.well-known/jwks.json" => (
                200,
                json!({ "keys": [{
                    "kty": "OKP", "crv": "Ed25519", "kid": KEY_ID,
                    "x": wire::public_key_base64url(&self.inner.seed),
                }] }),
            ),
            "/v1/runtime/health" => (200, json!({ "ok": true })),
            "/v1/runtime/webhook-secrets" => {
                // Like the platform, the endpoint covers every environment
                // the business has.
                let environments = state.webhook_environments.clone().unwrap_or_else(|| {
                    state.config["environments"]
                        .as_array()
                        .map(|labels| labels.iter().map(|label| label["id"].clone()).collect())
                        .unwrap_or_default()
                });
                (
                    200,
                    json!({
                        "secrets": [{ "secret": self.inner.webhook_secret, "scope": "all", "environmentIds": environments }],
                        "refreshAfterSeconds": 300,
                    }),
                )
            }
            "/v1/metering/events" => {
                let body = request.body();
                let signature = request
                    .headers()
                    .get(wire::HEADER_METERING_SIGNATURE)
                    .and_then(|value| value.to_str().ok());
                if signature != Some(wire::hmac_base64url(body, SECRET_KEY).as_str()) {
                    return (401, json!({ "error": { "code": "signature_mismatch" } }));
                }
                let invalid = (
                    400,
                    json!({ "error": { "code": "invalid_metering_event" } }),
                );
                let Ok(event) = serde_json::from_slice::<Value>(body) else {
                    return invalid;
                };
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
                    return match first.1 == nonce {
                        true => (202, json!({ "ok": true })),
                        false => (
                            422,
                            json!({ "error": { "code": "post_stream_usage_already_billed" } }),
                        ),
                    };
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
                (202, json!({ "ok": true }))
            }
            _ => (404, json!({ "error": { "code": "not_found" } })),
        }
    }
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
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(body.to_string()))?)
        })
    }
}

/// The usage a response carries in its headers, keyed by meter then measure,
/// as the gateway would read it. `None` when the response carries none or
/// its signature does not match.
pub fn header_usage(headers: &HeaderMap) -> Option<BTreeMap<String, BTreeMap<String, u64>>> {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let payload = text(wire::HEADER_METERING)?;
    if text(wire::HEADER_METERING_TOKEN)? != SECRET_KEY
        || text(wire::HEADER_METERING_SIGNATURE)?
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
pub struct SignedRequest {
    seed: [u8; 32],
    method: String,
    path: String,
    query: String,
    content_type: String,
    body: Vec<u8>,
    signed_body: Option<Vec<u8>>,
    claims: Option<Value>,
    request_id: String,
    route_id: String,
    business_id: String,
    backend_id: String,
    policy_version: String,
    environment_id: Option<String>,
    key_id: String,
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
        self.caller(org_id, member_id, "member", permissions)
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
        let mut signed = self.caller(org_id, service_account_id, "service", permissions);
        if let Some(claims) = &mut signed.claims {
            claims["client_id"] = key_id.into();
        }
        signed
    }

    fn caller(mut self, org_id: &str, subject: &str, kind: &str, permissions: &[&str]) -> Self {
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

    /// Names another signing key id.
    pub fn key_id(mut self, id: &str) -> Self {
        self.key_id = id.to_owned();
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
        let body_hash =
            if wire::body_hash_exempt(&self.content_type) || body.len() > wire::MAX_BODY_BYTES {
                wire::STREAMING_BODY_HASH.to_owned()
            } else if body.is_empty() {
                wire::EMPTY_BODY_SHA256.to_owned()
            } else {
                wire::sha256_hex(body)
            };
        let context = self
            .claims
            .as_ref()
            .map(wire::encode_context)
            .unwrap_or_default();
        let timestamp = self
            .at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() as i64);
        // Production is signed as an empty environment id, and the header is
        // still sent.
        let environment = self.environment_id.clone().unwrap_or_default();
        let signature = wire::sign(
            &wire::canonical_string(&wire::SigningInput {
                method: &self.method,
                path: &self.path,
                query: &self.query,
                body_hash: &body_hash,
                request_id: &self.request_id,
                timestamp,
                business_id: &self.business_id,
                backend_id: &self.backend_id,
                route_id: &self.route_id,
                policy_version: &self.policy_version,
                context_hash: &wire::sha256_hex(context.as_bytes()),
                environment_id: &environment,
            }),
            &self.seed,
        );
        let mut headers = HeaderMap::new();
        let mut set = |name: &'static str, value: &str| {
            let value =
                HeaderValue::from_str(value).expect("signed header values are visible ASCII");
            headers.insert(HeaderName::from_static(name), value);
        };
        set(wire::HEADER_SIGNATURE, &signature);
        set(wire::HEADER_KEY_ID, &self.key_id);
        set(wire::HEADER_REQUEST_ID, &self.request_id);
        set(wire::HEADER_TIMESTAMP, &timestamp.to_string());
        set(wire::HEADER_BUSINESS_ID, &self.business_id);
        set(wire::HEADER_BACKEND_ID, &self.backend_id);
        set(wire::HEADER_ROUTE_ID, &self.route_id);
        set(wire::HEADER_POLICY_VERSION, &self.policy_version);
        set(wire::HEADER_BODY_HASH, &body_hash);
        set(wire::HEADER_ENVIRONMENT_ID, &environment);
        if !context.is_empty() {
            set(wire::HEADER_CONTEXT, &context);
        }
        headers
    }
}

/// Starts a webhook delivery to sign the way the platform does, so you can
/// test a receiver without the platform.
///
/// ```
/// use bytes::Bytes;
/// use farthershore_backend::testing::webhook;
/// use farthershore_backend::webhooks::{WebhookEventType, Webhooks};
/// use serde_json::json;
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // A fake secret for the test; use your endpoint's real one in production.
/// let secret = "fswh_dGVzdA==";
/// let receiver = Webhooks::new()
///     .secret(secret)
///     .on(WebhookEventType::SubscriptionCreated, |_event, _delivery| async { Ok(()) });
///
/// let delivery = webhook(WebhookEventType::SubscriptionCreated, json!({ "subscriptionId": "sub_1" }))
///     .secret(secret)
///     .sign();
/// let response = receiver.handle(&delivery.headers, Bytes::from(delivery.body)).await;
/// assert_eq!(response.status, 200);
/// # });
/// ```
pub fn webhook(event_type: WebhookEventType, data: Value) -> WebhookBuilder {
    WebhookBuilder {
        secrets: Vec::new(),
        event_type: event_type.as_str().to_owned(),
        data,
        id: format!("test_{}", hex(&random::<12>())),
        business_id: BUSINESS_ID.to_owned(),
        environment: json!({
            "id": null, "slug": "production", "name": "production", "kind": "production", "branch": null,
        }),
        created_at: None,
        timestamp: None,
    }
}

/// A webhook delivery being signed. Create one with [`webhook`] or
/// [`Platform::webhook`].
#[derive(Clone, Debug)]
pub struct WebhookBuilder {
    secrets: Vec<String>,
    event_type: String,
    data: Value,
    id: String,
    business_id: String,
    environment: Value,
    created_at: Option<String>,
    timestamp: Option<u64>,
}

impl WebhookBuilder {
    /// Signs with this secret. Add several to model the two signatures sent
    /// during a secret rotation.
    pub fn secret(mut self, secret: &str) -> Self {
        self.secrets.push(secret.to_owned());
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
            "id": id, "slug": slug, "name": slug, "kind": "preview", "branch": branch,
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let body = json!({
            "id": self.id,
            "type": self.event_type,
            "createdAt": self.created_at.unwrap_or_else(|| format_rfc3339(now.as_secs())),
            "businessId": self.business_id,
            "environmentId": self.environment["id"],
            "environment": self.environment,
            "data": self.data,
        })
        .to_string();
        let timestamp = self.timestamp.unwrap_or(now.as_secs());
        let secrets: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        let signature =
            crate::webhooks::signature_header(&secrets, &self.id, timestamp, body.as_bytes());
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("content-type", "application/json".to_owned()),
            ("webhook-id", self.id.clone()),
            ("webhook-timestamp", timestamp.to_string()),
            ("webhook-signature", signature),
            ("x-fs-webhook-event", self.event_type.clone()),
        ] {
            if let Ok(value) = HeaderValue::from_str(&value) {
                headers.insert(HeaderName::from_static(name), value);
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

fn format_rfc3339(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let seconds = unix_seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn formats_rfc3339() {
        assert_eq!(super::format_rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            super::format_rfc3339(1_796_042_096),
            "2026-11-30T12:34:56.000Z"
        );
        assert_eq!(
            super::format_rfc3339(1_709_164_800),
            "2024-02-29T00:00:00.000Z"
        );
    }
}
