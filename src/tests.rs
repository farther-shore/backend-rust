//! Tests of the core against the in-process test platform.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{json, Value};

use crate::http_client::{BoxError, Clock};
use crate::testing::{self, header_usage, Platform, PlatformCall, BUSINESS_ID, ROUTE_ID};
use crate::usage::{lock, BoxFuture};
use crate::webhooks::{
    verify_webhook, WebhookClaim, WebhookEventType, WebhookRejectionReason, WebhookSettlement,
    WebhookStore, WebhookVerifyError, Webhooks,
};
use crate::*;

const BOOTSTRAP: PlatformCall = PlatformCall::Configuration;
const JWKS: PlatformCall = PlatformCall::Keys;
const EVENTS: PlatformCall = PlatformCall::Usage;
const SECRETS: PlatformCall = PlatformCall::WebhookSecrets;
const HEALTH: PlatformCall = PlatformCall::Health;

async fn check(
    fs: &Client,
    headers: &HeaderMap,
    method: Method,
    target: &str,
    body: &[u8],
) -> Result<Context, Error> {
    check_with(fs, headers, method, target, IncomingBody::Bytes(body), None).await
}

async fn check_with(
    fs: &Client,
    headers: &HeaderMap,
    method: Method,
    target: &str,
    body: IncomingBody<'_>,
    response: Option<ResponseLane>,
) -> Result<Context, Error> {
    let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    fs.verify_request(IncomingRequest {
        method,
        path,
        raw_query,
        headers,
        body,
        response,
    })
    .await
}

fn refusal(result: Result<Context, Error>) -> (ErrorCode, u16) {
    let error = result.expect_err("the request must be refused");
    (error.code(), error.status().as_u16())
}

fn calls(platform: &Platform, call: PlatformCall) -> usize {
    platform
        .calls()
        .iter()
        .filter(|made| **made == call)
        .count()
}

fn member(platform: &Platform, method: Method, target: &str) -> testing::SignedRequest {
    platform
        .request(method, target)
        .member("org_1", "mem_1", &["widgets:read"])
}

struct TestClock(Arc<Mutex<SystemTime>>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(SystemTime::now())))
    }

    fn clock(&self) -> Clock {
        let now = Arc::clone(&self.0);
        Arc::new(move || *lock(&now))
    }

    fn now(&self) -> SystemTime {
        *lock(&self.0)
    }

    fn advance(&self, seconds: u64) {
        *lock(&self.0) += Duration::from_secs(seconds);
    }

    fn client(&self, platform: &Platform) -> Client {
        let mut builder = platform.client_builder();
        builder.clock = Some(self.clock());
        builder.build().unwrap()
    }
}

#[tokio::test]
async fn a_signed_request_verifies_and_exposes_the_caller() {
    let platform = Platform::new();
    let fs = platform.client();
    let body = br#"{"q":1}"#;
    let headers = platform
        .request(
            Method::from_bytes(b"post").unwrap(),
            "/v1/widgets?x=1&y=%20two",
        )
        .body(body)
        .member("org_1", "mem_1", &["widgets:read"])
        .sign();
    let verified = check(
        &fs,
        &headers,
        Method::from_bytes(b"post").unwrap(),
        "/v1/widgets?x=1&y=%20two",
        body,
    )
    .await
    .unwrap();

    assert_eq!(verified.business_id(), BUSINESS_ID);
    assert_eq!(verified.route_id(), ROUTE_ID);
    assert_eq!(verified.policy_version(), "pv_1");
    assert_eq!(verified.body_hash(), wire::sha256_hex(body));
    assert!(verified.environment().is_production());
    assert!(verified.signed_at() <= SystemTime::now());
    let principal = verified.principal().unwrap();
    assert_eq!(principal.org_id, "org_1");
    assert_eq!(verified.require_member().unwrap(), "mem_1");
    assert_eq!(
        verified.credential_kind(),
        Some(CredentialKind::PortalSession)
    );
    assert!(verified.has_permission("widgets:read"));
    assert!(!verified.has_permission("widgets:write"));
    assert_eq!(
        verified
            .signed_context()
            .unwrap()
            .subscription_id
            .as_deref(),
        Some("sub_test")
    );
    let denied = verified.require_permission("widgets:write").unwrap_err();
    assert_eq!(
        (denied.code(), denied.status().as_u16()),
        (ErrorCode::PermissionDenied, 403)
    );
    assert_eq!(denied.required_permission(), Some("widgets:write"));
    assert_eq!(denied.body(), r#"{"error":"permission_denied"}"#);
    let service = verified.require_service().unwrap_err();
    assert_eq!(
        (service.code(), service.status().as_u16()),
        (ErrorCode::ServiceSubjectRequired, 403)
    );
    assert!(Caller::try_from(verified).is_ok());
}

#[tokio::test]
async fn verification_makes_no_network_call_once_warm() {
    let platform = Platform::new();
    let fs = platform.client();
    for _ in 0..3 {
        let headers = member(&platform, Method::GET, "/v1/widgets").sign();
        check(&fs, &headers, Method::GET, "/v1/widgets", b"")
            .await
            .unwrap();
    }
    assert_eq!(platform.calls(), [BOOTSTRAP, JWKS]);
}

#[tokio::test]
async fn a_request_with_no_caller_verifies_but_holds_nothing() {
    let platform = Platform::new();
    let fs = platform.client();
    let headers = platform.request(Method::GET, "/v1/widgets").sign();
    let verified = check(&fs, &headers, Method::GET, "/v1/widgets", b"")
        .await
        .unwrap();
    assert!(verified.principal().is_none());
    assert!(verified.permissions().is_none());
    assert!(!verified.has_permission("widgets:read"));
    assert_eq!(verified.credential_kind(), None);
    let required = verified.require_principal().unwrap_err();
    assert_eq!(
        (required.code(), required.status().as_u16()),
        (ErrorCode::PrincipalRequired, 401)
    );
    let member = verified.require_member().unwrap_err();
    assert_eq!(
        (member.code(), member.status().as_u16()),
        (ErrorCode::MemberSubjectRequired, 403)
    );
    assert_eq!(
        Caller::try_from(verified).unwrap_err().code(),
        ErrorCode::PrincipalRequired
    );
}

#[tokio::test]
async fn permissions_fail_closed_and_honour_business_defaults() {
    let platform = Platform::new();
    let fs = platform.client();
    let claims = |extra: Value| {
        let mut claims = json!({
            "cv": 2, "sub": "mem_1", "org": "org_1", "businessId": BUSINESS_ID,
            "environmentId": null, "subjectKind": "member",
        });
        for (key, value) in extra.as_object().unwrap() {
            claims[key] = value.clone();
        }
        claims
    };
    let verify = |claims: Value| {
        let headers = platform.request(Method::GET, "/").claims(claims).sign();
        let fs = fs.clone();
        async move { check(&fs, &headers, Method::GET, "/", b"").await.unwrap() }
    };

    let by_default = verify(claims(json!({
        "permissions": [], "unassignedProductPermissions": ["widgets:read"],
    })))
    .await;
    assert!(by_default.has_permission("widgets:read"));
    assert!(!by_default.has_permission("widgets:write"));

    let without_set = verify(claims(
        json!({ "unassignedProductPermissions": ["widgets:read"] }),
    ))
    .await;
    assert!(without_set.principal().is_some());
    assert!(!without_set.has_permission("widgets:read"));

    let service = verify(claims(json!({
        "subjectKind": "service", "sub": "sa_1", "client_id": "key_1", "permissions": ["*"],
    })))
    .await;
    assert_eq!(service.require_service().unwrap(), "sa_1");
    assert_eq!(service.credential_kind(), Some(CredentialKind::ApiKey));
    assert!(service.has_permission("anything:at_all"));
}

#[tokio::test]
async fn a_request_that_cannot_verify_never_reaches_the_platform() {
    let platform = Platform::new();
    let fs = platform.client();

    let mut junk = HeaderMap::new();
    junk.insert("x-fs-signature", "x".parse().unwrap());
    assert_eq!(
        fs.preflight(&junk).unwrap_err().code(),
        ErrorCode::MalformedSignature
    );
    let result = check(&fs, &junk, Method::POST, "/v1/widgets", b"{}").await;
    assert_eq!(refusal(result).0, ErrorCode::MalformedSignature);

    let old = SystemTime::now() - Duration::from_secs(3600);
    let expired = member(&platform, Method::GET, "/v1/widgets").at(old).sign();
    assert_eq!(
        fs.preflight(&expired).unwrap_err().code(),
        ErrorCode::ExpiredSignature
    );
    let result = check(&fs, &expired, Method::GET, "/v1/widgets", b"").await;
    assert_eq!(refusal(result).0, ErrorCode::ExpiredSignature);

    assert!(
        platform.calls().is_empty(),
        "a request that cannot verify reached the platform"
    );
    let signed = member(&platform, Method::GET, "/v1/widgets").sign();
    assert!(fs.preflight(&signed).is_ok());
    assert!(platform.calls().is_empty(), "the preflight made a call");
}

#[tokio::test]
async fn an_unsigned_request_is_refused_without_a_key_lookup() {
    let platform = Platform::new();
    let fs = platform.client();
    let result = check(&fs, &HeaderMap::new(), Method::GET, "/v1/widgets", b"").await;
    assert_eq!(refusal(result), (ErrorCode::MissingSignature, 401));
    assert!(
        platform.calls().is_empty(),
        "an unsigned request reached the platform"
    );
    assert!(!fs.is_ready());
}

#[tokio::test]
async fn a_missing_or_malformed_platform_header_is_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    for name in [
        "x-fs-key-id",
        "x-fs-request-id",
        "x-fs-timestamp",
        "x-fs-business-id",
        "x-fs-backend-id",
        "x-fs-environment-id",
        "x-fs-policy-version",
        "x-fs-body-hash",
    ] {
        let mut headers = member(&platform, Method::GET, "/").sign();
        headers.remove(name);
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(
            refusal(result),
            (ErrorCode::MalformedSignature, 401),
            "{name}"
        );
    }
    for (name, value) in [
        ("x-fs-timestamp", "soon"),
        ("x-fs-signature", "not base64!"),
    ] {
        let mut headers = member(&platform, Method::GET, "/").sign();
        headers.insert(name, HeaderValue::from_static(value));
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(
            refusal(result),
            (ErrorCode::MalformedSignature, 401),
            "{name}"
        );
    }
    let mut headers = member(&platform, Method::GET, "/").sign();
    headers.insert("x-fs-signature", HeaderValue::from_static(""));
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::MissingSignature, 401));
}

#[tokio::test]
async fn a_request_outside_the_replay_window_is_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    let now = SystemTime::now();
    let cases = [
        (now - Duration::from_secs(290), None),
        (now + Duration::from_secs(290), None),
        (now - Duration::from_secs(303), Some(ErrorCode::ClockSkew)),
        (now + Duration::from_secs(303), Some(ErrorCode::ClockSkew)),
        (
            now - Duration::from_secs(400),
            Some(ErrorCode::ExpiredSignature),
        ),
        (
            now + Duration::from_secs(400),
            Some(ErrorCode::ExpiredSignature),
        ),
    ];
    for (at, expected) in cases {
        let headers = member(&platform, Method::GET, "/").at(at).sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(result.err().map(|error| error.code()), expected, "{at:?}");
    }
}

#[tokio::test]
async fn the_replay_window_and_skew_allowance_are_exact() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let cases: [(i64, Option<ErrorCode>); 8] = [
        (300, None),
        (-300, None),
        (301, Some(ErrorCode::ClockSkew)),
        (-301, Some(ErrorCode::ClockSkew)),
        (305, Some(ErrorCode::ClockSkew)),
        (-305, Some(ErrorCode::ClockSkew)),
        (306, Some(ErrorCode::ExpiredSignature)),
        (-306, Some(ErrorCode::ExpiredSignature)),
    ];
    for (seconds_ago, expected) in cases {
        let offset = Duration::from_secs(seconds_ago.unsigned_abs());
        let at = if seconds_ago >= 0 {
            clock.now() - offset
        } else {
            clock.now() + offset
        };
        let headers = member(&platform, Method::GET, "/").at(at).sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(
            result.err().map(|error| error.code()),
            expected,
            "{seconds_ago}s ago"
        );
    }
}

#[tokio::test]
async fn the_signature_binds_the_exact_request() {
    let platform = Platform::new();
    let fs = platform.client();
    let body = br#"{"q":1}"#;
    let sign = || {
        member(&platform, Method::POST, "/v1/a%20b?x=1&y=2")
            .body(body)
            .sign()
    };

    let result = check(
        &fs,
        &sign(),
        Method::POST,
        "/v1/a%20b?x=1&y=2",
        br#"{"q":2}"#,
    )
    .await;
    assert_eq!(refusal(result), (ErrorCode::BodyHashMismatch, 401));

    let tampered = [
        (Method::PUT, "/v1/a%20b?x=1&y=2"),
        (Method::POST, "/v1/a b?x=1&y=2"),
        (Method::POST, "/v1/a%20b?y=2&x=1"),
        (Method::POST, "/v1/a%20b"),
        (Method::POST, "/v1/other?x=1&y=2"),
    ];
    for (method, target) in tampered {
        let result = check(&fs, &sign(), method.clone(), target, body).await;
        assert_eq!(
            refusal(result),
            (ErrorCode::BadSignature, 401),
            "{method} {target}"
        );
    }

    for name in [
        "x-fs-request-id",
        "x-fs-route-id",
        "x-fs-policy-version",
        "x-fs-environment-id",
        "x-fs-context",
    ] {
        let mut headers = sign();
        headers.insert(name, HeaderValue::from_static("changed"));
        let result = check(&fs, &headers, Method::POST, "/v1/a%20b?x=1&y=2", body).await;
        assert_eq!(refusal(result), (ErrorCode::BadSignature, 401), "{name}");
    }

    let mut headers = sign();
    headers.insert("x-fs-signature", HeaderValue::from_static("AAAA"));
    let result = check(&fs, &headers, Method::POST, "/v1/a%20b?x=1&y=2", body).await;
    assert_eq!(refusal(result), (ErrorCode::BadSignature, 401));

    let other_platform = Platform::new();
    let forged = member(&other_platform, Method::POST, "/v1/a%20b?x=1&y=2")
        .body(body)
        .sign();
    let result = check(&fs, &forged, Method::POST, "/v1/a%20b?x=1&y=2", body).await;
    assert_eq!(refusal(result), (ErrorCode::BadSignature, 401));

    check(&fs, &sign(), Method::POST, "/v1/a%20b?x=1&y=2", body)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_body_over_the_ceiling_is_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    let at_limit = vec![b'a'; MAX_BODY_BYTES];
    let headers = member(&platform, Method::POST, "/").body(&at_limit).sign();
    check(&fs, &headers, Method::POST, "/", &at_limit)
        .await
        .unwrap();

    let over = vec![b'a'; MAX_BODY_BYTES + 1];
    let headers = member(&platform, Method::POST, "/").body(&over).sign();
    let result = check(&fs, &headers, Method::POST, "/", &over).await;
    assert_eq!(refusal(result), (ErrorCode::BodyTooLarge, 413));
}

#[tokio::test]
async fn an_exempt_body_is_verified_by_its_marker() {
    let platform = Platform::new();
    let fs = platform.client();
    let headers = member(&platform, Method::POST, "/upload")
        .content_type("multipart/form-data; boundary=x")
        .body(b"ignored")
        .sign();
    let verified = check_with(
        &fs,
        &headers,
        Method::POST,
        "/upload",
        IncomingBody::Exempt,
        None,
    )
    .await
    .unwrap();
    assert_eq!(verified.body_hash(), "STREAM");

    let hashed = member(&platform, Method::POST, "/upload")
        .body(b"12345")
        .sign();
    let result = check_with(
        &fs,
        &hashed,
        Method::POST,
        "/upload",
        IncomingBody::Exempt,
        None,
    )
    .await;
    assert_eq!(refusal(result), (ErrorCode::BodyHashMismatch, 401));
}

#[tokio::test]
async fn a_request_for_another_business_or_backend_is_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    let other_business = member(&platform, Method::GET, "/")
        .business("biz_other")
        .sign();
    let result = check(&fs, &other_business, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::RouteMismatch, 401));
    // The business is checked before the signature, against what is cached.
    assert_eq!(calls(&platform, JWKS), 0);
    // An unknown backend id may be one Core added since startup, so it is
    // checked only after the signature verified, with one refresh.
    let other_backend = member(&platform, Method::GET, "/")
        .backend("be_other")
        .sign();
    let result = check(&fs, &other_backend, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::RouteMismatch, 401));
}

// A key's backend ids can grow while the process runs (a new preview
// deployment bound to the same origin). The gateway signs requests for the
// new id at once, so an unknown id triggers one rate-limited refresh, and
// only after the signature has verified.
#[tokio::test]
async fn a_backend_added_after_startup_is_accepted_after_one_refresh() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    assert_eq!(calls(&platform, BOOTSTRAP), 1);
    platform.update_config(|config| {
        config["backendIds"]
            .as_array_mut()
            .unwrap()
            .push(json!("be_preview"));
    });
    let headers = member(&platform, Method::GET, "/")
        .backend("be_preview")
        .sign();
    let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    assert_eq!(verified.backend_id(), "be_preview");
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

#[tokio::test]
async fn an_unknown_backend_with_a_bad_signature_never_refreshes() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.update_config(|config| {
        config["backendIds"]
            .as_array_mut()
            .unwrap()
            .push(json!("be_preview"));
    });
    let mut headers = member(&platform, Method::GET, "/")
        .backend("be_preview")
        .sign();
    headers.insert("x-fs-request-id", "req_tampered".parse().unwrap());
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::BadSignature, 401));
    assert_eq!(calls(&platform, BOOTSTRAP), 1);
}

#[tokio::test]
async fn unknown_backend_refreshes_are_rate_limited() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    for _ in 0..20 {
        let headers = member(&platform, Method::GET, "/")
            .backend("be_flood")
            .sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(refusal(result), (ErrorCode::RouteMismatch, 401));
    }
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

// A later gate reads the refresh this request already made, even when its own
// rate-limit slot is spent: the backend gate's refresh found the new route too.
#[tokio::test]
async fn a_later_gate_reuses_the_requests_refresh_when_its_slot_is_spent() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    let early = member(&platform, Method::GET, "/")
        .route("route_new")
        .sign();
    let result = check(&fs, &early, Method::GET, "/", b"").await;
    assert_eq!(refusal(result).0, ErrorCode::RouteUnknown);
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
    platform.update_config(|config| {
        config["backendIds"]
            .as_array_mut()
            .unwrap()
            .push(json!("be_preview"));
        config["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": "route_new" }));
    });
    let headers = member(&platform, Method::GET, "/")
        .backend("be_preview")
        .route("route_new")
        .sign();
    let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    assert_eq!(verified.route_id(), "route_new");
    assert_eq!(calls(&platform, BOOTSTRAP), 3);
}

#[tokio::test]
async fn an_unknown_backend_and_route_share_one_refresh() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.update_config(|config| {
        config["backendIds"]
            .as_array_mut()
            .unwrap()
            .push(json!("be_preview"));
    });
    let headers = member(&platform, Method::GET, "/")
        .backend("be_preview")
        .route("route_new")
        .sign();
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result).0, ErrorCode::RouteUnknown);
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

#[tokio::test]
async fn an_unknown_key_is_refused_and_not_looked_up_again() {
    let platform = Platform::new();
    let fs = platform.client();
    for _ in 0..3 {
        let headers = member(&platform, Method::GET, "/")
            .key_id("rotated-away")
            .sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(refusal(result), (ErrorCode::UnknownKeyId, 401));
    }
    assert_eq!(calls(&platform, JWKS), 1);
}

#[tokio::test]
async fn invalid_caller_claims_are_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    let good = json!({
        "cv": 2, "sub": "mem_1", "org": "org_1", "businessId": BUSINESS_ID,
        "environmentId": null, "subjectKind": "member",
    });
    let with = |key: &str, value: Value| {
        let mut claims = good.clone();
        claims[key] = value;
        claims
    };
    let cases = [
        (with("cv", json!(1)), ErrorCode::ContextUnverified),
        (
            with("businessId", json!("biz_other")),
            ErrorCode::ContextUnverified,
        ),
        (with("org", json!("")), ErrorCode::ContextUnverified),
        (
            with("subjectKind", json!("robot")),
            ErrorCode::ContextUnverified,
        ),
        (
            with("permissions", json!("all")),
            ErrorCode::ContextUnverified,
        ),
        (
            with("environmentId", json!("env_1")),
            ErrorCode::EnvironmentMismatch,
        ),
    ];
    for (claims, expected) in cases {
        let headers = platform
            .request(Method::GET, "/")
            .claims(claims.clone())
            .sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(refusal(result), (expected, 401), "{claims}");
    }
    let mut no_environment = good.clone();
    no_environment
        .as_object_mut()
        .unwrap()
        .remove("environmentId");
    let headers = platform
        .request(Method::GET, "/")
        .claims(no_environment)
        .sign();
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::EnvironmentMismatch, 401));
}

#[tokio::test]
async fn an_environment_the_key_does_not_serve_is_refused() {
    let platform = Platform::new();
    platform.update_config(|config| {
        config["environment"]["accepts"] = json!({ "production": false, "nonProduction": ["env_ok"] });
        config["environments"].as_array_mut().unwrap().push(json!({
            "id": "env_ok", "slug": "preview", "name": "Preview", "kind": "preview", "branch": "main",
        }));
    });
    let fs = platform.client();

    let production = member(&platform, Method::GET, "/").sign();
    let result = check(&fs, &production, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::EnvironmentMismatch, 401));

    let other = platform
        .request(Method::GET, "/")
        .environment("env_other")
        .member("org_1", "mem_1", &[])
        .sign();
    let result = check(&fs, &other, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::EnvironmentMismatch, 401));

    let served = platform
        .request(Method::GET, "/")
        .environment("env_ok")
        .member("org_1", "mem_1", &[])
        .sign();
    let verified = check(&fs, &served, Method::GET, "/", b"").await.unwrap();
    assert_eq!(verified.environment().slug, "preview");
    assert!(!verified.environment().is_production());
}

#[tokio::test]
async fn a_key_with_no_accepts_serves_nothing_unless_its_scope_is_all() {
    let platform = Platform::new();
    platform.update_config(|config| {
        config["environment"] = json!({ "id": null, "kind": "test", "scope": "production" });
    });
    let fs = platform.client();
    let headers = member(&platform, Method::GET, "/").sign();
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::EnvironmentMismatch, 401));
}

#[tokio::test]
async fn a_new_environment_is_found_with_one_refresh() {
    let platform = Platform::new();
    let fs = platform.client();
    let preview = || {
        platform
            .request(Method::GET, "/")
            .environment("env_new")
            .member("org_1", "mem_1", &[])
            .sign()
    };
    let result = check(&fs, &preview(), Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::EnvironmentUnknown, 401));
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
    let result = check(&fs, &preview(), Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::EnvironmentUnknown, 401));
    assert_eq!(calls(&platform, BOOTSTRAP), 2);

    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.update_config(|config| {
        config["environments"].as_array_mut().unwrap().push(json!({
            "id": "env_new", "slug": "pr-1", "name": "PR 1", "kind": "preview", "branch": "pr-1",
        }));
    });
    let headers = platform
        .request(Method::GET, "/")
        .environment("env_new")
        .member("org_1", "mem_1", &[])
        .sign();
    let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    assert_eq!(verified.environment().slug, "pr-1");
}

#[tokio::test]
async fn an_unknown_route_is_refused_after_one_rate_limited_refresh() {
    let platform = Platform::new();
    let fs = platform.client();
    for _ in 0..3 {
        let headers = member(&platform, Method::GET, "/")
            .route("route_new")
            .sign();
        let error = check(&fs, &headers, Method::GET, "/", b"")
            .await
            .unwrap_err();
        assert_eq!(
            (error.code(), error.status().as_u16()),
            (ErrorCode::RouteUnknown, 403)
        );
        assert_eq!(
            error.body(),
            r#"{"error":"route_unknown","routeId":"route_new"}"#
        );
    }
    assert_eq!(calls(&platform, BOOTSTRAP), 2);

    let unsigned_route = check(&fs, &HeaderMap::new(), Method::GET, "/", b"").await;
    assert_eq!(refusal(unsigned_route).0, ErrorCode::MissingSignature);
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

#[tokio::test]
async fn a_newly_released_route_is_served_after_a_refresh() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.update_config(|config| {
        config["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": "route_new" }));
        config["policyVersion"] = json!("pv_2");
    });
    let headers = member(&platform, Method::GET, "/")
        .route("route_new")
        .policy_version("pv_2")
        .sign();
    let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    assert_eq!(verified.route_id(), "route_new");
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

#[tokio::test]
async fn a_request_id_is_accepted_once() {
    let platform = Platform::new();
    let fs = platform.client();
    let headers = member(&platform, Method::GET, "/")
        .request_id("req_once")
        .sign();
    check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::ReplayedNonce, 401));
}

#[tokio::test]
async fn a_refused_request_does_not_consume_its_request_id() {
    let platform = Platform::new();
    let fs = platform.client();
    let headers = member(&platform, Method::GET, "/v1/a")
        .request_id("req_retry")
        .sign();
    let result = check(&fs, &headers, Method::GET, "/v1/tampered", b"").await;
    assert_eq!(refusal(result).0, ErrorCode::BadSignature);
    check(&fs, &headers, Method::GET, "/v1/a", b"")
        .await
        .unwrap();
}

struct CountingStore {
    seen: AtomicUsize,
    fail: bool,
}

impl NonceStore for CountingStore {
    fn check_and_remember<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<bool, BoxError>> {
        Box::pin(async move {
            if self.fail {
                return Err("store offline".into());
            }
            Ok(self.seen.fetch_add(1, Ordering::SeqCst) > 0)
        })
    }
}

#[tokio::test]
async fn a_custom_nonce_store_decides_and_its_failure_refuses() {
    let platform = Platform::new();
    let store = Arc::new(CountingStore {
        seen: AtomicUsize::new(0),
        fail: false,
    });
    struct Shared(Arc<CountingStore>);
    impl NonceStore for Shared {
        fn check_and_remember<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, BoxError>> {
            self.0.check_and_remember(id)
        }
    }
    let fs = platform
        .client_builder()
        .nonce_store(Shared(Arc::clone(&store)))
        .build()
        .unwrap();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    let second = check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await;
    assert_eq!(refusal(second), (ErrorCode::ReplayedNonce, 401));
    let unsigned = check(&fs, &HeaderMap::new(), Method::GET, "/", b"").await;
    assert_eq!(refusal(unsigned).0, ErrorCode::MissingSignature);
    assert_eq!(store.seen.load(Ordering::SeqCst), 2);

    let offline = platform
        .client_builder()
        .nonce_store(CountingStore {
            seen: AtomicUsize::new(0),
            fail: true,
        })
        .build()
        .unwrap();
    let result = check(
        &offline,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await;
    assert_eq!(refusal(result), (ErrorCode::ReplayedNonce, 401));
}

#[tokio::test]
async fn startup_refuses_a_missing_or_malformed_secret_key() {
    let platform = Platform::new();
    let malformed = platform.client_builder().secret_key("sk_live_nope").build();
    assert_eq!(malformed.unwrap_err().code(), ErrorCode::InvalidToken);
    let empty = platform.client_builder().secret_key("").build();
    let expected = match std::env::var(SECRET_KEY_ENV) {
        Ok(_) => return,
        Err(_) => ErrorCode::MissingToken,
    };
    assert_eq!(empty.unwrap_err().code(), expected);
}

#[tokio::test]
async fn a_rejected_secret_key_and_an_unavailable_platform_are_reported() {
    let platform = Platform::new();
    let rejected = platform
        .client_builder()
        .secret_key("fsrt_test_unknown")
        .build()
        .unwrap();
    let error = rejected.ready().await.unwrap_err();
    assert_eq!(
        (error.code(), error.status().as_u16()),
        (ErrorCode::InvalidToken, 401)
    );

    let platform = Platform::new();
    platform.fail_next(BOOTSTRAP, 1, StatusCode::INTERNAL_SERVER_ERROR);
    let fs = platform.client();
    let headers = member(&platform, Method::GET, "/").sign();
    let error = check(&fs, &headers, Method::GET, "/", b"")
        .await
        .unwrap_err();
    assert_eq!(
        (error.code(), error.status().as_u16()),
        (ErrorCode::JwksUnavailable, 401)
    );
    check(&fs, &headers, Method::GET, "/", b"").await.unwrap();

    let platform = Platform::new();
    platform.fail_next(JWKS, 1, StatusCode::INTERNAL_SERVER_ERROR);
    let fs = platform.client();
    let headers = member(&platform, Method::GET, "/").sign();
    let error = check(&fs, &headers, Method::GET, "/", b"")
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::JwksUnavailable);
}

#[tokio::test]
async fn an_invalid_configuration_is_refused() {
    for change in [
        (|config: &mut Value| config["backendIds"] = json!([])) as fn(&mut Value),
        |config| config["backendIds"] = json!(["be_other"]),
        |config| config["lock"] = Value::Null,
        |config| config["environments"] = Value::Null,
        |config| config["environments"][0]["id"] = json!("env_1"),
        |config| config["environment"]["accepts"]["nonProduction"] = json!("some"),
    ] {
        let platform = Platform::new();
        platform.update_config(change);
        let error = platform.client().ready().await.unwrap_err();
        assert_eq!(
            error.code(),
            ErrorCode::JwksUnavailable,
            "{}",
            error.message()
        );
    }
}

#[tokio::test]
async fn cached_keys_outlive_a_failed_refresh_until_the_hard_limit() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let verify = || {
        let headers = member(&platform, Method::GET, "/").at(clock.now()).sign();
        let fs = fs.clone();
        async move { check(&fs, &headers, Method::GET, "/", b"").await }
    };
    verify().await.unwrap();
    assert_eq!(calls(&platform, JWKS), 1);

    clock.advance(4 * 60);
    verify().await.unwrap();
    assert_eq!(calls(&platform, JWKS), 1);

    clock.advance(2 * 60);
    verify().await.unwrap();
    assert_eq!(calls(&platform, JWKS), 2);

    platform.fail_next(JWKS, 100, StatusCode::SERVICE_UNAVAILABLE);
    clock.advance(6 * 60);
    verify().await.unwrap();
    clock.advance(10 * 60);
    assert_eq!(
        verify().await.unwrap_err().code(),
        ErrorCode::JwksUnavailable
    );
}

#[tokio::test]
async fn a_cached_configuration_outlives_a_failed_refresh_for_five_minutes() {
    let platform = Platform::new();
    platform.update_config(|config| config["refreshAfterSeconds"] = json!(60));
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let verify = || {
        let headers = member(&platform, Method::GET, "/").at(clock.now()).sign();
        let fs = fs.clone();
        async move { check(&fs, &headers, Method::GET, "/", b"").await }
    };
    verify().await.unwrap();
    clock.advance(30);
    verify().await.unwrap();
    assert_eq!(calls(&platform, BOOTSTRAP), 1);

    platform.fail_next(BOOTSTRAP, 100, StatusCode::SERVICE_UNAVAILABLE);
    clock.advance(60);
    verify().await.unwrap();
    assert_eq!(calls(&platform, BOOTSTRAP), 2);

    clock.advance(300);
    let error = verify().await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::JwksUnavailable);
}

async fn verified_with_lane(platform: &Platform, fs: &Client) -> (Context, ResponseLane) {
    let lane = ResponseLane::new();
    let headers = member(platform, Method::POST, "/v1/runs").sign();
    let verified = check_with(
        fs,
        &headers,
        Method::POST,
        "/v1/runs",
        IncomingBody::Bytes(b""),
        Some(lane.clone()),
    )
    .await
    .unwrap();
    (verified, lane)
}

fn to_map(headers: Vec<(http::HeaderName, HeaderValue)>) -> HeaderMap {
    headers.into_iter().collect()
}

#[tokio::test]
async fn usage_reported_before_the_response_rides_its_headers() {
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    let result = verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    assert_eq!(result.transport, Transport::ResponseHeaders);

    let headers = to_map(lane.close());
    let usage = header_usage(&headers).unwrap();
    assert_eq!(usage["calls"]["calls"], 1);
    let payload: Value = serde_json::from_str(headers["x-fs-metering"].to_str().unwrap()).unwrap();
    assert_eq!(payload["method"], "POST");
    assert_eq!(payload["path"], "/v1/runs");
    assert_eq!(calls(&platform, EVENTS), 0);
    assert!(platform.reports().is_empty());
}

#[tokio::test]
async fn usage_reported_after_the_response_is_delivered_once() {
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    assert!(lane.close().is_empty());

    let result = verified
        .report([
            Usage::meter("tokens").value("output_tokens", 6),
            Usage::default().units_consumed("credits", "1.5"),
        ])
        .await
        .unwrap();
    assert_eq!(result.transport, Transport::PostStream);
    let reports = platform.reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].request_id, verified.request_id());
    assert_eq!(reports[0].subscription_id, "sub_test");
    assert_eq!(reports[0].usage["tokens"]["output_tokens"], 6);
    assert_eq!(reports[0].units_consumed["credits"], "1.5");

    let again = verified
        .report(Usage::meter("tokens").value("output_tokens", 1))
        .await;
    assert!(matches!(again, Err(ReportError::NotRecorded { .. })));
    assert_eq!(calls(&platform, EVENTS), 1);
}

#[tokio::test]
async fn delivery_is_retried_then_given_up() {
    let platform = Platform::new();
    let fs = platform.client();
    let headers = member(&platform, Method::GET, "/").sign();
    let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    platform.fail_next_reports(2);
    verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    assert_eq!(calls(&platform, EVENTS), 3);
    assert_eq!(platform.reports().len(), 1);

    let platform = Platform::new();
    let fs = platform.client();
    let verified = check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.fail_next_reports(10);
    let error = verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        ReportError::NotRecorded { status: Some(StatusCode::SERVICE_UNAVAILABLE), platform_code: Some(code), .. } if code == "unavailable"
    ));
    assert_eq!(calls(&platform, EVENTS), 4);
    assert!(platform.reports().is_empty());
}

#[tokio::test]
async fn a_refused_delivery_is_not_retried() {
    let platform = Platform::new();
    let fs = platform.client();
    let verified = check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.fail_next(EVENTS, 10, StatusCode::BAD_REQUEST);
    let error = verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ReportError::NotRecorded {
            status: Some(StatusCode::BAD_REQUEST),
            ..
        }
    ));
    assert_eq!(calls(&platform, EVENTS), 1);
}

#[tokio::test]
async fn delivery_is_refused_locally_when_it_cannot_be_attributed_or_allowed() {
    let platform = Platform::new();
    let fs = platform.client();
    let no_caller = check(
        &fs,
        &platform.request(Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    let error = no_caller
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no subscription"));

    let restricted = Platform::new();
    restricted.update_config(|config| {
        config["metering"]["allowedMeters"] = json!(["calls"]);
        config["metering"]["perEventMax"] = json!(10);
    });
    let fs = restricted.client();
    let verify = || async {
        check(
            &fs,
            &member(&restricted, Method::GET, "/").sign(),
            Method::GET,
            "/",
            b"",
        )
        .await
        .unwrap()
    };
    let other = verify()
        .await
        .report(Usage::meter("tokens").value("n", 1))
        .await;
    assert!(other
        .unwrap_err()
        .to_string()
        .contains("not one this secret key may report"));
    let large = verify()
        .await
        .report(Usage::meter("calls").value("calls", 11))
        .await;
    assert!(large
        .unwrap_err()
        .to_string()
        .contains("per-report maximum"));
    verify()
        .await
        .report(Usage::meter("calls").value("calls", 10))
        .await
        .unwrap();

    let disabled = Platform::new();
    disabled.update_config(|config| config["metering"]["enabled"] = json!(false));
    let fs = disabled.client();
    let verified = check(
        &fs,
        &member(&disabled, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    let error = verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("metering is not enabled"));
    assert_eq!(calls(&restricted, EVENTS), 1);
    assert_eq!(calls(&disabled, EVENTS), 0);
}

#[tokio::test]
async fn a_dropped_report_is_still_delivered() {
    let platform = Platform::new();
    let fs = platform.client();
    let verified = check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.fail_next_reports(1);
    let report = verified.report(Usage::meter("calls").value("calls", 1));
    assert!(tokio::time::timeout(Duration::from_millis(20), report)
        .await
        .is_err());
    assert!(platform.reports().is_empty());
    fs.shutdown().await;
    assert_eq!(platform.reports().len(), 1);
}

#[tokio::test]
async fn finish_reports_an_unended_meter_and_shutdown_waits_for_it() {
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    let meter = verified.meter_stream();
    meter
        .add(Usage::meter("tokens").value("output_tokens", 5))
        .unwrap();
    assert!(verified
        .meter_stream()
        .add(Usage::meter("tokens").value("output_tokens", 2))
        .is_ok());
    let _ = lane.close();

    verified.finish();
    verified.finish();
    fs.shutdown().await;
    let reports = platform.reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].usage["tokens"]["output_tokens"], 7);
    assert!(meter.is_ended());
    assert_eq!(platform.calls().last().copied(), Some(HEALTH));
}

#[tokio::test]
async fn an_unended_meter_rides_the_headers_when_the_response_is_complete() {
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    verified
        .meter_stream()
        .add(Usage::meter("tokens").value("output_tokens", 3))
        .unwrap();
    verified.finish_before_response().await;
    let usage = header_usage(&to_map(lane.close())).unwrap();
    assert_eq!(usage["tokens"]["output_tokens"], 3);
    verified.finish();
    fs.shutdown().await;
    assert!(platform.reports().is_empty());
}

#[tokio::test]
async fn a_route_without_post_stream_billing_warns_once_the_meter_is_taken() {
    let platform = Platform::new();
    platform
        .update_config(|config| config["metering"]["postStreamRouteIds"] = json!(["route_other"]));
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&warnings);
    let fs = platform
        .client_builder()
        .on_warning(move |message| lock(&sink).push(message.to_owned()))
        .build()
        .unwrap();
    let verified = check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    assert!(lock(&warnings).is_empty());
    assert!(verified.meter_stream().warning().is_some());
    verified.meter_stream();
    assert_eq!(lock(&warnings).len(), 1);
    assert!(lock(&warnings)[0].contains(ROUTE_ID));

    platform.update_config(|config| config["metering"]["postStreamRouteIds"] = json!([ROUTE_ID]));
    let declared = platform.client();
    let verified = check(
        &declared,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    assert!(verified.meter_stream().warning().is_none());
}

#[tokio::test]
async fn usage_stamped_on_headers_that_were_never_sent_is_delivered_instead() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let fs = platform.client();

    // The handler reported, then failed before a response head existed.
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    let reported = verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    assert_eq!(reported.transport, Transport::ResponseHeaders);
    drop(guard);
    assert!(
        lane.close().is_empty(),
        "nothing may be stamped once the response is abandoned"
    );

    // The caller went away while usage sat on the stream meter.
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    verified
        .meter_stream()
        .add(Usage::meter("tokens").value("output_tokens", 4))
        .unwrap();
    drop(guard);

    fs.shutdown().await;
    let reports = platform.reports();
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert_eq!(reports[0].usage["calls"]["calls"], 1);
    let second = reports
        .iter()
        .find(|report| report.usage.contains_key("tokens"))
        .unwrap();
    assert_eq!(second.usage["tokens"]["output_tokens"], 4);
    assert_eq!(second.usage["calls"]["calls"], 1);
}

#[tokio::test]
async fn a_request_with_nothing_left_to_report_starts_no_background_work() {
    use crate::integration::ResponseGuard;
    use std::sync::atomic::Ordering::SeqCst;
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    assert!(!guard.headers().is_empty());
    drop(guard);
    assert_eq!(
        fs.shared.pending.load(SeqCst),
        0,
        "a task was spawned for a finished request"
    );

    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    drop(ResponseGuard::new(&verified));
    assert_eq!(fs.shared.pending.load(SeqCst), 0);

    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    let untouched = verified.meter_stream();
    drop(untouched);
    drop(guard);
    assert_eq!(
        fs.shared.pending.load(SeqCst),
        0,
        "an empty meter started a task"
    );
}

#[tokio::test]
async fn usage_that_cannot_ride_the_response_head_is_logged_not_dropped_silently() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&warnings);
    let fs = platform
        .client_builder()
        .on_warning(move |message| lock(&sink).push(message.to_owned()))
        .build()
        .unwrap();
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    verified
        .report(Usage::meter("calls").value("calls", 1).dim("model", "a"))
        .await
        .unwrap();
    verified
        .meter_stream()
        .add(Usage::meter("tokens").value("n", 1).dim("model", "b"))
        .unwrap();
    guard.settle_complete().await;
    assert_eq!(lock(&warnings).len(), 1, "{:?}", lock(&warnings));
    assert_eq!(
        lock(&warnings)[0],
        "stream usage was not recorded: not_recorded"
    );
}

#[tokio::test]
async fn headers_taken_straight_from_the_lane_count_as_sent() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    assert!(header_usage(&to_map(lane.close())).is_some());
    drop(guard);
    fs.shutdown().await;
    assert!(
        platform.reports().is_empty(),
        "usage sent on the headers was delivered again"
    );
}

#[tokio::test]
async fn a_meter_ending_as_the_response_is_abandoned_shares_the_one_delivery() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    let meter = verified.meter_stream();
    meter
        .add(Usage::meter("tokens").value("output_tokens", 4))
        .unwrap();
    // The handler is dropped while it waits for the meter to end.
    tokio::select! {
        biased;
        _ = meter.end() => panic!("the meter cannot have finished before the handler was dropped"),
        () = std::future::ready(()) => {}
    }
    drop(guard);

    fs.shutdown().await;
    let reports = platform.reports();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].usage["calls"]["calls"], 1);
    assert_eq!(reports[0].usage["tokens"]["output_tokens"], 4);
}

#[tokio::test]
async fn abandoned_usage_survives_a_later_report_that_cannot_be_merged() {
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    verified
        .report(Usage::default().units_consumed("credits", "999999999"))
        .await
        .unwrap();
    verified.abandon_headers();

    let overflow = verified
        .report(Usage::default().units_consumed("credits", "1"))
        .await;
    assert!(
        matches!(overflow, Err(ReportError::Invalid { .. })),
        "{overflow:?}"
    );
    verified.finish();
    fs.shutdown().await;
    let reports = platform.reports();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].units_consumed["credits"], "999999999");
}

#[tokio::test]
async fn hanging_up_does_not_cancel_a_key_fetch_or_reset_its_limit() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let warm = member(&platform, Method::GET, "/").at(clock.now()).sign();
    check(&fs, &warm, Method::GET, "/", b"").await.unwrap();
    clock.advance(11);
    platform.set_latency(Duration::from_millis(40));
    for _ in 0..5 {
        let headers = member(&platform, Method::GET, "/")
            .at(clock.now())
            .key_id("unknown")
            .sign();
        let hung_up = tokio::time::timeout(
            Duration::from_millis(5),
            check(&fs, &headers, Method::GET, "/", b""),
        )
        .await;
        assert!(hung_up.is_err());
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        calls(&platform, JWKS),
        2,
        "each abandoned request fetched the keys again"
    );
}

#[tokio::test]
async fn a_failed_first_key_fetch_is_reported_as_unavailable_and_retried_soon() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    platform.fail_next(JWKS, 1, StatusCode::SERVICE_UNAVAILABLE);
    for _ in 0..3 {
        let headers = member(&platform, Method::GET, "/").at(clock.now()).sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(refusal(result).0, ErrorCode::JwksUnavailable);
    }
    assert_eq!(calls(&platform, JWKS), 1);
    clock.advance(1);
    let headers = member(&platform, Method::GET, "/").at(clock.now()).sign();
    check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
}

#[tokio::test]
async fn sent_headers_are_not_delivered_again() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    verified
        .report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    let usage = header_usage(&to_map(guard.headers())).unwrap();
    assert_eq!(usage["calls"]["calls"], 1);
    drop(guard);
    fs.shutdown().await;
    assert!(platform.reports().is_empty());
}

#[tokio::test]
async fn a_meter_someone_still_holds_is_not_ended_with_the_response_head() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let fs = platform.client();
    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    let held_by_the_stream = verified.meter_stream();
    held_by_the_stream
        .add(Usage::meter("tokens").value("output_tokens", 1))
        .unwrap();

    guard.settle_complete().await;
    assert!(!held_by_the_stream.is_ended());
    assert!(guard.headers().is_empty());
    held_by_the_stream
        .add(Usage::meter("tokens").value("output_tokens", 2))
        .unwrap();
    drop(held_by_the_stream);
    drop(guard);
    fs.shutdown().await;
    assert_eq!(platform.reports()[0].usage["tokens"]["output_tokens"], 3);
}

#[tokio::test]
async fn a_request_signed_ahead_of_our_clock_cannot_be_replayed_while_it_is_valid() {
    let platform = Platform::new();
    platform.update_config(|config| config["verification"]["replayWindowSeconds"] = json!(900));
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let ahead = clock.now() + Duration::from_secs(250);
    let headers = member(&platform, Method::GET, "/").at(ahead).sign();
    check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    for seconds in [310, 200] {
        clock.advance(seconds);
        let replay = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(
            refusal(replay).0,
            ErrorCode::ReplayedNonce,
            "after {seconds}s more"
        );
    }
    clock.advance(60);
    let expired = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(
        refusal(expired).0,
        ErrorCode::ExpiredSignature,
        "the platform cannot widen the window"
    );
}

#[tokio::test]
async fn unknown_key_ids_and_failed_refreshes_cannot_drive_calls_to_the_platform() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    for kid in ["a", "b", "a", "c", "b"] {
        let headers = member(&platform, Method::GET, "/")
            .at(clock.now())
            .key_id(kid)
            .sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(refusal(result).0, ErrorCode::UnknownKeyId);
    }
    assert_eq!(calls(&platform, JWKS), 1);

    let verify = || {
        let headers = member(&platform, Method::GET, "/").at(clock.now()).sign();
        let fs = fs.clone();
        async move { check(&fs, &headers, Method::GET, "/", b"").await }
    };
    verify().await.unwrap();
    clock.advance(6 * 60);
    platform.fail_next(JWKS, 100, StatusCode::SERVICE_UNAVAILABLE);
    for _ in 0..5 {
        verify().await.unwrap();
    }
    assert_eq!(
        calls(&platform, JWKS),
        2,
        "one failed refresh, then the interval applies"
    );
    clock.advance(11);
    verify().await.unwrap();
    assert_eq!(calls(&platform, JWKS), 3);
}

#[tokio::test]
async fn a_caller_that_goes_away_does_not_abandon_the_shared_refresh() {
    let platform = Platform::new();
    let fs = platform.client();
    check(
        &fs,
        &member(&platform, Method::GET, "/").sign(),
        Method::GET,
        "/",
        b"",
    )
    .await
    .unwrap();
    platform.update_config(|config| {
        config["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": "route_new" }));
    });
    platform.set_latency(Duration::from_millis(40));
    let new_route = || {
        member(&platform, Method::GET, "/")
            .route("route_new")
            .sign()
    };

    let first = new_route();
    let gone = tokio::time::timeout(
        Duration::from_millis(5),
        check(&fs, &first, Method::GET, "/", b""),
    )
    .await;
    assert!(gone.is_err(), "the first caller gave up mid-refresh");
    tokio::time::sleep(Duration::from_millis(120)).await;
    platform.set_latency(Duration::ZERO);

    check(&fs, &new_route(), Method::GET, "/", b"")
        .await
        .unwrap();
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_deliveries_share_one_failed_secret_fetch() {
    let platform = Platform::new();
    platform.fail_next(SECRETS, 1000, StatusCode::SERVICE_UNAVAILABLE);
    platform.set_latency(Duration::from_millis(30));
    let fs = platform.client();
    let deliveries: Vec<_> = (0..20)
        .map(|_| {
            let (fs, delivery) = (
                fs.clone(),
                platform
                    .webhook(WebhookEventType::PaymentFailed, json!({}))
                    .sign(),
            );
            tokio::spawn(async move { deliver(&fs, &delivery).await.0 })
        })
        .collect();
    for delivery in deliveries {
        assert_eq!(delivery.await.unwrap(), 503);
    }
    assert!(
        calls(&platform, SECRETS) <= 2,
        "{} fetches",
        calls(&platform, SECRETS)
    );
}

#[tokio::test]
async fn a_webhook_handler_finishes_when_the_sender_stops_waiting() {
    let platform = Platform::new();
    let finished = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&finished);
    let webhooks = Webhooks::new().on(WebhookEventType::PaymentFailed, move |_, _| {
        let counter = Arc::clone(&counter);
        async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    });
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();
    let delivery = platform
        .webhook(WebhookEventType::PaymentFailed, json!({}))
        .sign();
    let waiting = fs.handle_webhook(
        &Method::POST,
        &delivery.headers,
        Bytes::from(delivery.body.clone()),
    );
    assert!(tokio::time::timeout(Duration::from_millis(5), waiting)
        .await
        .is_err());
    fs.shutdown().await;
    assert_eq!(finished.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_test_platform_records_one_well_formed_report_per_request() {
    use crate::http_client::HttpClient as _;
    let platform = Platform::new();
    let post = |event: Value| {
        let body = event.to_string();
        let request = http::Request::post("http://platform.test/v1/metering/events")
            .header("authorization", format!("Bearer {}", testing::SECRET_KEY))
            .header(
                "x-fs-metering-sig",
                wire::hmac_base64url(body.as_bytes(), testing::SECRET_KEY),
            )
            .body(Bytes::from(body))
            .unwrap();
        let platform = platform.clone();
        async move { platform.send(request).await.unwrap().status().as_u16() }
    };
    let event =
        json!({ "requestId": "req_1", "subscriptionId": "sub_1", "nonce": "n", "meters": {} });
    assert_eq!(post(event.clone()).await, 202);
    assert_eq!(
        post(event).await,
        202,
        "the same report sent again is accepted once"
    );
    let other =
        json!({ "requestId": "req_1", "subscriptionId": "sub_1", "nonce": "m", "meters": {} });
    assert_eq!(
        post(other).await,
        422,
        "a different second report is refused"
    );
    assert_eq!(
        post(json!({ "requestId": "req_2", "subscriptionId": "sub_1" })).await,
        400
    );
    assert_eq!(platform.reports().len(), 1);
}

fn counting(webhooks: Webhooks, event: WebhookEventType, counter: &Arc<AtomicUsize>) -> Webhooks {
    let counter = Arc::clone(counter);
    webhooks.on(event, move |_, _| {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
    })
}

async fn deliver(fs: &Client, delivery: &testing::SignedWebhook) -> (u16, Value) {
    let response = fs
        .handle_webhook(
            &Method::POST,
            &delivery.headers,
            Bytes::from(delivery.body.clone()),
        )
        .await;
    (
        response.status.as_u16(),
        serde_json::from_str(&response.body).unwrap(),
    )
}

#[tokio::test]
async fn a_platform_webhook_runs_its_handler() {
    let platform = Platform::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let webhooks = Webhooks::new().on(
        WebhookEventType::SubscriptionCreated,
        move |event, delivery| {
            lock(&sink).push((event, delivery));
            async { Ok(()) }
        },
    );
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();
    let delivery = platform
        .webhook(
            WebhookEventType::SubscriptionCreated,
            json!({ "subscriptionId": "sub_1", "compiledPlanId": null }),
        )
        .sign();
    let (status, body) = deliver(&fs, &delivery).await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({ "ok": true, "kind": "handled", "id": delivery.id })
    );

    let (event, received) = lock(&seen)[0].clone();
    assert_eq!(
        event.event_type,
        Some(WebhookEventType::SubscriptionCreated)
    );
    assert_eq!(event.type_name, "subscription.created");
    assert_eq!(event.business_id, BUSINESS_ID);
    assert_eq!(event.data["subscriptionId"], "sub_1");
    assert!(event.environment.as_ref().unwrap().is_production());
    assert_eq!(received.webhook_id, delivery.id);
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Created {
        subscription_id: String,
    }
    assert_eq!(event.data_as::<Created>().unwrap().subscription_id, "sub_1");

    let second = platform
        .webhook(WebhookEventType::PaymentFailed, json!({}))
        .sign();
    assert_eq!(deliver(&fs, &second).await.1["kind"], "ignored");
    assert_eq!(calls(&platform, SECRETS), 1);
}

#[tokio::test]
async fn readiness_health_and_replay_reach_are_reported() {
    let platform = Platform::new();
    let fs = platform.client();
    assert!(!fs.is_ready());
    assert!(!fs.health().configuration && !fs.health().verification);
    assert_eq!(fs.replay_protection(), ReplayMode::SingleInstance);
    assert!(!fs.replay_protection().cross_replica());

    fs.ready().await.unwrap();
    assert!(fs.is_ready());
    let health = fs.health();
    assert!(health.configuration && health.verification && health.metering);
    assert_eq!(platform.calls(), [BOOTSTRAP, HEALTH]);

    let shared = platform
        .client_builder()
        .nonce_store(MemoryNonceStore::new())
        .build()
        .unwrap();
    assert!(shared.replay_protection().cross_replica());

    let failing = Platform::new();
    failing.fail_next(BOOTSTRAP, 1, StatusCode::SERVICE_UNAVAILABLE);
    let fs = failing.client();
    assert!(fs.ready().await.is_err());
    assert!(!fs.is_ready());
}

#[test]
fn typed_webhook_payloads_tolerate_missing_and_extra_fields() {
    use crate::webhooks::{data, WebhookEvent};
    let event = |value: Value| WebhookEvent {
        id: "evt".into(),
        event_type: None,
        type_name: "x".into(),
        created_at: String::new(),
        business_id: String::new(),
        environment: None,
        data: value.as_object().unwrap().clone(),
    };
    let payment: data::PaymentFailed =
        event(json!({ "invoiceId": "in_1", "amount": null, "new": 1 }))
            .data_as()
            .unwrap();
    assert_eq!(payment.invoice_id.as_deref(), Some("in_1"));
    assert!(payment.amount.is_none() && payment.subscription_id.is_none());
    let member: data::CustomerMember = event(json!({
        "customerId": "c", "memberId": "m", "roles": ["admin"], "revision": 3, "addedAt": "t",
    }))
    .data_as()
    .unwrap();
    assert_eq!((member.roles.len(), member.permissions.len()), (1, 0));
    assert!(event(json!({})).data_as::<data::Balance>().is_err());
}

#[tokio::test]
async fn only_post_is_accepted_on_the_webhook_path() {
    let platform = Platform::new();
    let fs = platform.client();
    let response = fs
        .handle_webhook(&Method::GET, &HeaderMap::new(), Bytes::new())
        .await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.allow, Some(Method::POST));
    assert_eq!(response.body, r#"{"error":"method_not_allowed"}"#);
    assert!(platform.calls().is_empty());
}

#[tokio::test]
async fn a_webhook_that_does_not_verify_is_refused() {
    let platform = Platform::new();
    let handled = Arc::new(AtomicUsize::new(0));
    let webhooks = counting(
        Webhooks::new(),
        WebhookEventType::SubscriptionCreated,
        &handled,
    );
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();
    let good = || {
        platform
            .webhook(WebhookEventType::SubscriptionCreated, json!({}))
            .sign()
    };
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut missing = good();
    missing.headers.remove("webhook-signature");
    assert_eq!(
        deliver(&fs, &missing).await,
        (400, json!({ "error": "missing_headers" }))
    );

    let mut not_a_time = good();
    not_a_time
        .headers
        .insert("webhook-timestamp", HeaderValue::from_static("soon"));
    assert_eq!(
        deliver(&fs, &not_a_time).await,
        (401, json!({ "error": "invalid_timestamp" }))
    );

    for timestamp in [now - 400, now + 400] {
        let stale = platform
            .webhook(WebhookEventType::SubscriptionCreated, json!({}))
            .timestamp(timestamp)
            .sign();
        assert_eq!(
            deliver(&fs, &stale).await,
            (401, json!({ "error": "timestamp_out_of_tolerance" }))
        );
    }

    let forged = testing::webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .secret("fswh_Zm9yZ2VkLWZvcmdlZC1mb3JnZWQtZm9yZ2VkLTMyYg==")
        .sign();
    assert_eq!(
        deliver(&fs, &forged).await,
        (401, json!({ "error": "no_matching_signature" }))
    );

    let mut tampered = good();
    tampered.body = tampered
        .body
        .replace("subscription.created", "subscription.canceled");
    assert_eq!(
        deliver(&fs, &tampered).await,
        (401, json!({ "error": "no_matching_signature" }))
    );

    let mut swapped = good();
    swapped
        .headers
        .insert("webhook-id", HeaderValue::from_static("another"));
    assert_eq!(
        deliver(&fs, &swapped).await,
        (401, json!({ "error": "no_matching_signature" }))
    );

    assert_eq!(handled.load(Ordering::SeqCst), 0);
    assert_eq!(
        calls(&platform, SECRETS),
        2,
        "a signature miss refreshes once per window"
    );
}

#[tokio::test]
async fn a_verified_webhook_with_a_bad_envelope_is_refused() {
    let platform = Platform::new();
    let handled = Arc::new(AtomicUsize::new(0));
    let webhooks = counting(Webhooks::new(), WebhookEventType::PaymentFailed, &handled);
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();
    let secret = platform.webhook_secret().to_owned();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let raw = |id: &str, body: &str| {
        let mut delivery = platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .id(id)
            .sign();
        let signature = webhooks::signature_header(&[&secret], id, now, body.as_bytes());
        delivery.headers.insert(
            "webhook-signature",
            HeaderValue::from_str(&signature).unwrap(),
        );
        delivery
            .headers
            .insert("webhook-timestamp", HeaderValue::from(now));
        delivery.body = body.to_owned();
        delivery
    };

    assert_eq!(
        deliver(&fs, &raw("d1", "{nope")).await,
        (400, json!({ "error": "invalid_json" }))
    );
    assert_eq!(
        deliver(&fs, &raw("d2", "[]")).await,
        (400, json!({ "error": "invalid_envelope" }))
    );

    let envelope = |id: &str, change: fn(&mut Value)| {
        let mut body: Value = serde_json::from_str(
            &platform
                .webhook(WebhookEventType::PaymentFailed, json!({}))
                .id(id)
                .sign()
                .body,
        )
        .unwrap();
        change(&mut body);
        raw(id, &body.to_string())
    };
    type Case = (fn(&mut Value), u16, &'static str);
    let cases: [Case; 8] = [
        (|body| body["id"] = json!("other"), 400, "invalid_envelope"),
        (
            |body| body["createdAt"] = json!("yesterday"),
            400,
            "invalid_envelope",
        ),
        (|body| body["data"] = json!([]), 400, "invalid_envelope"),
        (
            |body| body["data"] = json!({ "amount": "12" }),
            400,
            "invalid_envelope",
        ),
        (
            |body| body["environment"]["extra"] = json!(1),
            400,
            "invalid_envelope",
        ),
        (
            |body| body["environmentId"] = json!("env_1"),
            400,
            "invalid_envelope",
        ),
        (
            |body| body["businessId"] = json!("biz_other"),
            401,
            "business_mismatch",
        ),
        (
            |body| {
                body["environmentId"] = json!("env_gone");
                body["environment"] = json!({
                    "id": "env_gone", "slug": "production", "name": "x", "kind": "preview", "branch": "b",
                });
            },
            401,
            "environment_mismatch",
        ),
    ];
    for (index, (change, status, error)) in cases.into_iter().enumerate() {
        let delivery = envelope(&format!("case_{index}"), change);
        assert_eq!(
            deliver(&fs, &delivery).await,
            (status, json!({ "error": error })),
            "case {index}"
        );
    }
    assert_eq!(handled.load(Ordering::SeqCst), 0);

    let nullable = envelope("ok", |body| {
        body["data"] = json!({ "amount": null, "extra": true })
    });
    assert_eq!(deliver(&fs, &nullable).await.0, 200);
    assert_eq!(handled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_webhook_for_an_environment_the_secret_does_not_cover_is_refused() {
    let platform = Platform::new();
    platform.update_config(|config| {
        config["environments"].as_array_mut().unwrap().push(json!({
            "id": "env_1", "slug": "pr-1", "name": "pr-1", "kind": "preview", "branch": "pr-1",
        }));
    });
    platform.set_webhook_environments(&[None]);
    let handled = Arc::new(AtomicUsize::new(0));
    let webhooks = counting(
        Webhooks::new(),
        WebhookEventType::SubscriptionCreated,
        &handled,
    );
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();
    let preview = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .preview("env_1", "pr-1", "pr-1")
        .sign();
    assert_eq!(
        deliver(&fs, &preview).await,
        (401, json!({ "error": "environment_mismatch" }))
    );
    assert_eq!(handled.load(Ordering::SeqCst), 0);

    let production = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .sign();
    assert_eq!(deliver(&fs, &production).await.0, 200);
    assert_eq!(handled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unknown_events_are_acknowledged_and_failing_handlers_are_retried() {
    let platform = Platform::new();
    let unknown = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&unknown);
    let webhooks = Webhooks::new()
        .on(WebhookEventType::PaymentFailed, |_, _| async {
            Err("database offline".into())
        })
        .on_unknown(move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            async { Err("ignored".into()) }
        });
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();

    let newer = platform
        .webhook(WebhookEventType::PaymentFailed, json!({ "anything": 1 }))
        .unknown_type("invoice.finalized")
        .sign();
    let (status, body) = deliver(&fs, &newer).await;
    assert_eq!((status, body["kind"].as_str()), (200, Some("unknown_type")));
    assert_eq!(unknown.load(Ordering::SeqCst), 1);

    let failing = platform
        .webhook(WebhookEventType::PaymentFailed, json!({}))
        .sign();
    assert_eq!(
        deliver(&fs, &failing).await,
        (500, json!({ "error": "handler_error", "id": failing.id }))
    );

    let test_event = platform
        .webhook(
            WebhookEventType::WebhookTest,
            json!({ "businessId": BUSINESS_ID, "sentAt": "2026-11-30T00:00:00Z" }),
        )
        .sign();
    assert_eq!(deliver(&fs, &test_event).await.1["kind"], "ignored");
}

#[tokio::test]
async fn webhook_bodies_are_capped_and_secret_failures_are_reported() {
    let platform = Platform::new();
    let fs = platform
        .client_builder()
        .webhooks(Webhooks::new().max_body_bytes(64))
        .build()
        .unwrap();
    let delivery = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .sign();
    assert_eq!(
        deliver(&fs, &delivery).await,
        (413, json!({ "error": "payload_too_large" }))
    );
    assert!(platform.calls().is_empty());

    let platform = Platform::new();
    platform.fail_next(SECRETS, 1, StatusCode::FORBIDDEN);
    let fs = platform.client();
    let delivery = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .sign();
    assert_eq!(
        deliver(&fs, &delivery).await,
        (503, json!({ "error": "webhook_secrets_unavailable" }))
    );
    assert_eq!(deliver(&fs, &delivery).await.0, 200);
}

fn with_two_previews() -> Platform {
    let platform = Platform::new();
    platform.add_preview("env_a", "pr-1", Some("feature/a"));
    platform.add_preview("env_b", "pr-2", Some("feature/b"));
    platform
}

async fn request_for(
    platform: &Platform,
    fs: &Client,
    environment: Option<&str>,
) -> Result<Context, Error> {
    let mut request = platform.request(Method::GET, "/");
    if let Some(id) = environment {
        request = request.environment(id);
    }
    let headers = request.member("org_1", "mem_1", &[]).sign();
    check(fs, &headers, Method::GET, "/", b"").await
}

async fn webhook_for(
    platform: &Platform,
    fs: &Client,
    preview: Option<(&str, &str, &str)>,
) -> (u16, Value) {
    let mut delivery = platform.webhook(WebhookEventType::SubscriptionCreated, json!({}));
    if let Some((id, slug, branch)) = preview {
        delivery = delivery.preview(id, slug, branch);
    }
    deliver(fs, &delivery.sign()).await
}

#[tokio::test]
async fn a_key_serves_only_the_environments_in_its_scope() {
    let mismatch = (401, json!({ "error": "environment_mismatch" }));
    let preview_a = Some(("env_a", "pr-1", "feature/a"));
    let preview_b = Some(("env_b", "pr-2", "feature/b"));
    let client = |platform: &Platform, handled: &Arc<AtomicUsize>| {
        let webhooks = counting(
            Webhooks::new(),
            WebhookEventType::SubscriptionCreated,
            handled,
        );
        platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap()
    };

    let all = with_two_previews();
    let handled = Arc::new(AtomicUsize::new(0));
    let fs = client(&all, &handled);
    for (id, slug, branch) in [
        (None, "production", None),
        (Some("env_a"), "pr-1", Some("feature/a")),
        (Some("env_b"), "pr-2", Some("feature/b")),
    ] {
        let verified = request_for(&all, &fs, id).await.unwrap();
        let label = verified.environment();
        assert_eq!(
            (
                label.id.as_deref(),
                label.slug.as_str(),
                label.branch.as_deref()
            ),
            (id, slug, branch)
        );
        assert_eq!(label.is_production(), id.is_none());
    }
    for preview in [None, preview_a, preview_b] {
        assert_eq!(webhook_for(&all, &fs, preview).await.0, 200);
    }
    assert_eq!(handled.load(Ordering::SeqCst), 3);

    let production = with_two_previews();
    production.serve_production_only();
    let handled = Arc::new(AtomicUsize::new(0));
    let fs = client(&production, &handled);
    assert!(request_for(&production, &fs, None).await.is_ok());
    let refused = request_for(&production, &fs, Some("env_a")).await;
    assert_eq!(refusal(refused), (ErrorCode::EnvironmentMismatch, 401));
    assert_eq!(webhook_for(&production, &fs, None).await.0, 200);
    assert_eq!(webhook_for(&production, &fs, preview_a).await, mismatch);
    assert_eq!(handled.load(Ordering::SeqCst), 1);

    let one = with_two_previews();
    one.serve_previews_only(&["env_a"]);
    let handled = Arc::new(AtomicUsize::new(0));
    let fs = client(&one, &handled);
    assert!(request_for(&one, &fs, Some("env_a")).await.is_ok());
    for other in [None, Some("env_b")] {
        let refused = request_for(&one, &fs, other).await;
        assert_eq!(refusal(refused), (ErrorCode::EnvironmentMismatch, 401));
    }
    assert_eq!(webhook_for(&one, &fs, preview_a).await.0, 200);
    assert_eq!(webhook_for(&one, &fs, None).await, mismatch);
    assert_eq!(webhook_for(&one, &fs, preview_b).await, mismatch);
    assert_eq!(handled.load(Ordering::SeqCst), 1);

    let unknown = request_for(&all, &client(&all, &handled), Some("env_gone")).await;
    assert_eq!(refusal(unknown), (ErrorCode::EnvironmentUnknown, 401));
}

/// Which of production, preview A and preview B a client limited to
/// `environments` accepts, for requests and for webhooks.
async fn served(
    platform: &Platform,
    environments: Option<&[EnvironmentSelector]>,
) -> [(bool, bool); 3] {
    let handled = Arc::new(AtomicUsize::new(0));
    let webhooks = counting(
        Webhooks::new(),
        WebhookEventType::SubscriptionCreated,
        &handled,
    );
    let mut builder = platform.client_builder().webhooks(webhooks);
    if let Some(names) = environments {
        builder = builder.environments(names.to_vec());
    }
    let fs = builder.build().unwrap();
    let mut accepted = [(false, false); 3];
    let cases = [
        (None, None),
        (Some("env_a"), Some(("env_a", "pr-1", "feature/a"))),
        (Some("env_b"), Some(("env_b", "pr-2", "feature/b"))),
    ];
    for (index, (id, preview)) in cases.into_iter().enumerate() {
        let request = request_for(platform, &fs, id).await;
        if let Err(error) = &request {
            assert_eq!(
                (error.code(), error.status().as_u16()),
                (ErrorCode::EnvironmentMismatch, 401)
            );
        }
        let before = handled.load(Ordering::SeqCst);
        let webhook = webhook_for(platform, &fs, preview).await;
        if webhook.0 != 200 {
            assert_eq!(webhook, (401, json!({ "error": "environment_mismatch" })));
        }
        // Nothing from a refused delivery reaches the handler.
        assert_eq!(
            handled.load(Ordering::SeqCst) - before,
            usize::from(webhook.0 == 200)
        );
        accepted[index] = (request.is_ok(), webhook.0 == 200);
    }
    accepted
}

#[tokio::test]
async fn a_client_can_be_limited_in_code_to_some_environments() {
    use EnvironmentSelector::{AllPreviews, Preview, Production};
    const YES: (bool, bool) = (true, true);
    const NO: (bool, bool) = (false, false);
    let preview = |name: &str| Preview(name.to_owned());
    let platform = with_two_previews();
    let cases = [
        (vec![Production], [YES, NO, NO]),
        (vec![preview("pr-1")], [NO, YES, NO]),
        (vec![preview("env_b")], [NO, NO, YES]),
        // A preview name is data, never a keyword.
        (vec![preview("production")], [NO, NO, NO]),
        (vec![AllPreviews], [NO, YES, YES]),
        (vec![Production, preview("pr-2")], [YES, NO, YES]),
        // A name no environment has is not an error; it never matches.
        (vec![preview("pr-gone"), preview("env_a")], [NO, YES, NO]),
    ];
    assert_eq!(served(&platform, None).await, [YES, YES, YES]);
    for (selectors, expected) in cases {
        assert_eq!(
            served(&platform, Some(&selectors)).await,
            expected,
            "{selectors:?}"
        );
    }

    // It only narrows: a production-only key stays production-only.
    let production = with_two_previews();
    production.serve_production_only();
    let widest = [Production, AllPreviews, preview("pr-1")];
    assert_eq!(served(&production, Some(&widest)).await, [YES, NO, NO]);
    assert_eq!(
        served(&production, Some(&[AllPreviews])).await,
        [NO, NO, NO]
    );

    for invalid in [Vec::new(), vec![Production, preview("")]] {
        let error = platform
            .client_builder()
            .environments(invalid)
            .build()
            .unwrap_err();
        assert!(
            error.to_string().contains("environments must hold"),
            "{error}"
        );
    }
    // Readiness and health are unaffected.
    let limited = platform
        .client_builder()
        .environments([preview("pr-1")])
        .build()
        .unwrap();
    limited.ready().await.unwrap();
    assert!(limited.is_ready());
}

#[tokio::test]
async fn a_webhook_label_that_contradicts_the_known_environments_is_refused() {
    let platform = with_two_previews();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let labels = Arc::clone(&seen);
    let webhooks = Webhooks::new().on(WebhookEventType::SubscriptionCreated, move |event, _| {
        lock(&labels).push(event.environment);
        async { Ok(()) }
    });
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();
    let mismatch = (401, json!({ "error": "environment_mismatch" }));

    // A known preview claiming another preview's slug, then its branch; an
    // unknown id claiming a known slug; a preview claiming production's slug.
    for contradiction in [
        ("env_a", "pr-2", "feature/a"),
        ("env_a", "pr-1", "feature/b"),
        ("env_new", "pr-1", "feature/new"),
        ("env_a", "production", "feature/a"),
    ] {
        assert_eq!(
            webhook_for(&platform, &fs, Some(contradiction)).await,
            mismatch,
            "{contradiction:?}"
        );
    }
    assert!(lock(&seen).is_empty());

    assert_eq!(
        webhook_for(&platform, &fs, Some(("env_a", "pr-1", "feature/a")))
            .await
            .0,
        200
    );
    assert_eq!(webhook_for(&platform, &fs, None).await.0, 200);
    let seen = lock(&seen);
    let preview = seen[0].as_ref().unwrap();
    assert_eq!(
        (preview.id.as_deref(), preview.branch.as_deref()),
        (Some("env_a"), Some("feature/a"))
    );
    assert!(seen[1].as_ref().unwrap().is_production());
}

#[tokio::test]
async fn refused_and_duplicate_deliveries_are_observed() {
    let platform = with_two_previews();
    platform.serve_production_only();
    let rejections = Arc::new(Mutex::new(Vec::new()));
    let duplicates = Arc::new(Mutex::new(Vec::new()));
    let (rejected, repeated) = (Arc::clone(&rejections), Arc::clone(&duplicates));
    let store = Arc::new(LeaseStore::default());
    let webhooks = Webhooks::new()
        .store(SharedLease(Arc::clone(&store)))
        .on_rejected(move |rejection| {
            lock(&rejected).push((rejection.status.as_u16(), rejection.reason));
        })
        .on_duplicate(move |id, event_type| {
            lock(&repeated).push((id.to_owned(), event_type));
        });
    let fs = platform
        .client_builder()
        .webhooks(webhooks)
        .build()
        .unwrap();

    let mut tampered = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .sign();
    tampered.body.push(' ');
    assert_eq!(deliver(&fs, &tampered).await.0, 401);
    let preview = Some(("env_a", "pr-1", "feature/a"));
    assert_eq!(webhook_for(&platform, &fs, preview).await.0, 401);
    assert_eq!(
        *lock(&rejections),
        [
            (
                401,
                WebhookRejectionReason::Verify(WebhookVerifyError::NoMatchingSignature)
            ),
            (
                401,
                WebhookRejectionReason::Refused(ErrorCode::EnvironmentMismatch)
            )
        ]
    );
    assert!(lock(&duplicates).is_empty());

    *lock(&store.next) = Some(WebhookClaim::Processed);
    let repeat = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .id("wh_seen")
        .sign();
    assert_eq!(deliver(&fs, &repeat).await.0, 200);
    assert_eq!(
        *lock(&duplicates),
        [(
            "wh_seen".to_owned(),
            Some(WebhookEventType::SubscriptionCreated)
        )]
    );
    // A handler failure and a store outage are not rejections.
    *lock(&store.next) = None;
    assert_eq!(deliver(&fs, &repeat).await.0, 503);
    assert_eq!(lock(&rejections).len(), 2);
}

#[derive(Default)]
struct LeaseStore {
    next: Mutex<Option<WebhookClaim>>,
    settled: Mutex<Vec<(String, String, WebhookSettlement)>>,
}

struct SharedLease(Arc<LeaseStore>);

impl WebhookStore for SharedLease {
    fn claim<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<WebhookClaim, BoxError>> {
        let claim = lock(&self.0.next).clone();
        Box::pin(async move { claim.ok_or_else(|| "store offline".into()) })
    }

    fn settle<'a>(
        &'a self,
        id: &'a str,
        token: &'a str,
        outcome: WebhookSettlement,
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        lock(&self.0.settled).push((id.to_owned(), token.to_owned(), outcome));
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn a_webhook_store_stops_a_delivery_running_twice() {
    let secret = "fswh_c3RvcmUtc3RvcmUtc3RvcmUtc3RvcmUtc3RvcmUtMzI=";
    let store = Arc::new(LeaseStore::default());
    let handled = Arc::new(AtomicUsize::new(0));
    let ok = Arc::clone(&handled);
    let receiver = Webhooks::new()
        .secret(secret)
        .store(SharedLease(Arc::clone(&store)))
        .on(WebhookEventType::SubscriptionCreated, move |_, _| {
            ok.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })
        .on(WebhookEventType::PaymentFailed, |_, _| async {
            Err("nope".into())
        });
    let send = |event: WebhookEventType| {
        let delivery = testing::webhook(event, json!({}))
            .secret(secret)
            .id("evt_1")
            .sign();
        let receiver = receiver.clone();
        async move {
            let response = receiver
                .handle(&delivery.headers, Bytes::from(delivery.body))
                .await;
            let body: Value = serde_json::from_str(&response.body).unwrap();
            (response.status.as_u16(), body)
        }
    };
    let fresh = || WebhookClaim::Fresh {
        token: "lease_1".into(),
    };

    assert_eq!(
        send(WebhookEventType::SubscriptionCreated).await.1["error"],
        "store_unavailable"
    );
    *lock(&store.next) = Some(WebhookClaim::Processed);
    assert_eq!(
        send(WebhookEventType::SubscriptionCreated).await.1["kind"],
        "duplicate"
    );
    *lock(&store.next) = Some(WebhookClaim::InFlight);
    assert_eq!(
        send(WebhookEventType::SubscriptionCreated).await,
        (503, json!({ "error": "in_flight", "id": "evt_1" }))
    );
    assert_eq!(handled.load(Ordering::SeqCst), 0);
    assert!(lock(&store.settled).is_empty());

    *lock(&store.next) = Some(fresh());
    assert_eq!(
        send(WebhookEventType::SubscriptionCreated).await.1["kind"],
        "handled"
    );
    assert_eq!(send(WebhookEventType::PaymentFailed).await.0, 500);
    assert_eq!(
        send(WebhookEventType::CustomerCreated).await.1["kind"],
        "ignored"
    );
    *lock(&store.next) = Some(WebhookClaim::Saturated);
    assert_eq!(
        send(WebhookEventType::SubscriptionCreated).await.1["kind"],
        "handled"
    );

    let settled = lock(&store.settled);
    let outcomes: Vec<WebhookSettlement> = settled.iter().map(|entry| entry.2).collect();
    assert_eq!(
        outcomes,
        [
            WebhookSettlement::Processed,
            WebhookSettlement::Release,
            WebhookSettlement::Processed
        ]
    );
    assert!(settled
        .iter()
        .all(|entry| entry.0 == "evt_1" && entry.1 == "lease_1"));
    assert_eq!(handled.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_standalone_receiver_accepts_either_secret_during_a_rotation() {
    let current = "fswh_Y3VycmVudC1jdXJyZW50LWN1cnJlbnQtY3VycmVudC0zMg==";
    let previous = "fswh_cHJldmlvdXMtcHJldmlvdXMtcHJldmlvdXMtcHJldi0zMmI=";
    let delivery = testing::webhook(
        WebhookEventType::CustomerCreated,
        json!({ "customerId": "c", "createdAt": "now" }),
    )
    .secret(current)
    .secret(previous)
    .sign();
    for accepted in [current, previous] {
        let verified =
            verify_webhook(&delivery.headers, delivery.body.as_bytes(), &[accepted]).unwrap();
        assert_eq!(verified.id, delivery.id);
    }
    let as_standard = current.replacen("fswh_", "whsec_", 1);
    assert!(verify_webhook(&delivery.headers, delivery.body.as_bytes(), &[as_standard]).is_ok());
    assert_eq!(
        verify_webhook(
            &delivery.headers,
            delivery.body.as_bytes(),
            &["fswh_b3RoZXI=", ""]
        ),
        Err(WebhookVerifyError::NoMatchingSignature)
    );
    assert_eq!(
        verify_webhook(&delivery.headers, delivery.body.as_bytes(), &[] as &[&str]),
        Err(WebhookVerifyError::NoMatchingSignature)
    );
    assert_eq!(
        verify_webhook(&HeaderMap::new(), b"{}", &[current]),
        Err(WebhookVerifyError::MissingHeaders)
    );

    let unconfigured = Webhooks::new();
    let response = unconfigured
        .handle(&delivery.headers, Bytes::from(delivery.body.clone()))
        .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);

    let platform = Platform::new();
    let explicit = platform
        .client_builder()
        .webhooks(Webhooks::new().secret(previous))
        .build()
        .unwrap();
    assert_eq!(deliver(&explicit, &delivery).await.1["kind"], "ignored");
    assert_eq!(
        platform.calls(),
        [BOOTSTRAP],
        "secrets set in code are not fetched"
    );
    let foreign = testing::webhook(
        WebhookEventType::CustomerCreated,
        json!({ "customerId": "c", "createdAt": "now" }),
    )
    .secret(previous)
    .business_id("biz_other")
    .sign();
    assert_eq!(
        deliver(&explicit, &foreign).await,
        (401, json!({ "error": "business_mismatch" }))
    );
    let unsigned = testing::webhook(WebhookEventType::CustomerCreated, json!({}))
        .secret("fswh_b3RoZXI=")
        .sign();
    assert_eq!(deliver(&explicit, &unsigned).await.0, 401);
    assert_eq!(platform.calls(), [BOOTSTRAP]);
    assert!(platform
        .client_builder()
        .webhooks(Webhooks::new().secret("fswh_"))
        .build()
        .is_err());
}

#[test]
fn the_standard_webhooks_signature_matches_a_known_vector() {
    // HMAC-SHA256("msg_1.1700000000.{}") under the key bytes 0x01 0x02 0x03.
    let header = webhooks::signature_header(&["fswh_AQID"], "msg_1", 1_700_000_000, b"{}");
    assert_eq!(
        header,
        format!(
            "v1,{}",
            wire::hmac_standard_base64(&[1, 2, 3], b"msg_1.1700000000.{}")
        )
    );
    assert!(header.starts_with("v1,") && header.len() == 3 + 44);
}

#[test]
fn the_crate_version_matches_the_release_file() {
    let release: Value = serde_json::from_str(include_str!("../release.json")).unwrap();
    assert_eq!(release["version"], VERSION);
    assert_eq!(release["name"], "backend-rust");
}

mod vectors {
    use super::*;
    use crate::wire::{canonical_string, verify, Jwk, SigningInput};

    const SIGNING: &str = include_str!("../tests/data/signing-vectors.json");
    const PERMISSIONS: &str = include_str!("../tests/data/permission-vectors.json");

    fn text<'a>(value: &'a Value, key: &str) -> &'a str {
        value[key].as_str().unwrap_or_default()
    }

    #[test]
    fn every_signing_vector_is_reproduced_byte_for_byte() {
        let file: Value = serde_json::from_str(SIGNING).unwrap();
        let public: Jwk = serde_json::from_value(file["key"]["publicJwk"].clone()).unwrap();
        let seed: [u8; 32] = wire::decode_base64url(text(&file["key"]["privateJwk"], "d"))
            .unwrap()
            .try_into()
            .unwrap();
        let vectors = file["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 5, "the vector file is truncated");
        for vector in vectors {
            let name = text(vector, "name");
            let input = &vector["input"];
            let body_hash = match (
                vector["streamingExempt"].as_bool(),
                vector["bodyUtf8"].as_str(),
            ) {
                (Some(true), _) => wire::STREAMING_BODY_HASH.to_owned(),
                (_, Some(body)) if !body.is_empty() => wire::sha256_hex(body.as_bytes()),
                _ => wire::EMPTY_BODY_SHA256.to_owned(),
            };
            assert_eq!(body_hash, text(input, "bodyHash"), "{name}: body hash");
            let context = vector["contextTokenUtf8"].as_str().unwrap_or_default();
            assert_eq!(
                wire::sha256_hex(context.as_bytes()),
                text(input, "contextHash"),
                "{name}"
            );

            let canonical = canonical_string(&SigningInput {
                method: text(input, "method"),
                path: text(input, "path"),
                query: text(input, "query"),
                body_hash: &body_hash,
                request_id: text(input, "requestId"),
                timestamp: input["timestamp"].as_i64().unwrap(),
                business_id: text(input, "businessId"),
                backend_id: text(input, "backendId"),
                route_id: text(input, "routeId"),
                policy_version: text(input, "policyVersion"),
                context_hash: text(input, "contextHash"),
                environment_id: text(input, "environmentId"),
            });
            assert_eq!(canonical, text(vector, "expectedCanonicalString"), "{name}");
            let expected = text(vector, "expectedSignatureB64Url");
            assert!(
                matches!(verify(&canonical, expected, &public), Ok(true)),
                "{name}"
            );
            assert_eq!(wire::sign(&canonical, &seed), expected, "{name}: signature");
            let altered = format!("{canonical} ");
            assert!(
                matches!(verify(&altered, expected, &public), Ok(false)),
                "{name}"
            );
        }
    }

    #[test]
    fn verify_refuses_malformed_input() {
        let file: Value = serde_json::from_str(SIGNING).unwrap();
        let vector = &file["vectors"][0];
        let canonical = text(vector, "expectedCanonicalString");
        let signature = text(vector, "expectedSignatureB64Url");
        let key: Jwk = serde_json::from_value(file["key"]["publicJwk"].clone()).unwrap();

        assert!(verify(canonical, "not base64!", &key).is_err());
        assert!(matches!(verify(canonical, "AAAA", &key), Ok(false)));
        let bad = Jwk::new;
        for key in [
            bad("RSA", "Ed25519", &key.x),
            bad("OKP", "P-256", &key.x),
            bad("OKP", "Ed25519", "AAAA"),
        ] {
            assert!(verify(canonical, signature, &key).is_err());
        }
    }

    #[test]
    fn exempt_content_types_are_recognised() {
        for (content_type, expected) in [
            ("text/event-stream", true),
            ("Application/Octet-Stream", true),
            ("multipart/form-data; boundary=abc", true),
            (" multipart/form-data ;boundary=abc", true),
            ("application/json", false),
            ("application/x-www-form-urlencoded", false),
            ("text/event-stream-ish", false),
            ("", false),
            ("application/json; x=multipart/form-data", false),
        ] {
            assert_eq!(body_hash_exempt(content_type), expected, "{content_type:?}");
        }
    }

    #[test]
    fn context_headers_round_trip_and_malformed_ones_are_refused() {
        let header = wire::encode_context(&json!({ "cv": 2, "sub": "mem_1" }));
        assert_eq!(wire::decode_context(&header).unwrap()["sub"], "mem_1");
        let too_long = format!("fsctx.{}.v1", "A".repeat(16 * 1024));
        for bad in [
            "",
            "eyJhbGciOiJIUzI1NiJ9.eyJjdiI6Mn0.c2ln",
            &header["fsctx.".len()..],
            &header[..header.len() - ".v1".len()],
            "fsctx.e30=.v1",
            "fsctx.bm9wZQ.v1",
            "fsctx.bnVsbA.v1",
            "fsctx.W10.v1",
            "fsctx..v1",
            &too_long,
        ] {
            assert!(wire::decode_context(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn every_permission_vector_passes() {
        let file: Value = serde_json::from_str(PERMISSIONS).unwrap();
        let satisfies = file["permissionSatisfies"].as_array().unwrap();
        let routes = file["routePermission"].as_array().unwrap();
        assert!(
            satisfies.len() >= 1000 && routes.len() >= 100,
            "the vector file is truncated"
        );
        for case in satisfies {
            let granted: Vec<&str> = case["granted"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(
                permission_satisfies(text(case, "required"), &granted),
                case["expected"].as_bool().unwrap(),
                "{case}"
            );
        }
        for case in routes {
            // An empty method is not a method `http::Method` can hold.
            let Ok(method) = Method::from_bytes(text(case, "method").as_bytes()) else {
                continue;
            };
            assert_eq!(
                route_permission(text(case, "subject"), &method),
                text(case, "expected"),
                "{case}"
            );
        }
    }
}

// Poll exactly once without giving the executor a turn.
pub(crate) fn poll_report_once<F: std::future::Future>(future: std::pin::Pin<&mut F>) {
    let waker = std::task::Waker::noop();
    assert!(future
        .poll(&mut std::task::Context::from_waker(waker))
        .is_pending());
}

#[tokio::test]
async fn dropped_late_context_report_still_delivers_after_finish() {
    let platform = Platform::new();
    let fs = platform.client();
    let (ctx, lane) = verified_with_lane(&platform, &fs).await;
    assert!(lane.close().is_empty());
    ctx.finish();
    let mut report = Box::pin(ctx.report(Usage::meter("calls").value("calls", 7)));
    poll_report_once(report.as_mut());
    drop(report);
    fs.shutdown().await;
    let reports = platform.reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].usage["calls"]["calls"], 7);
    assert_eq!(
        platform
            .calls()
            .iter()
            .filter(|call| **call == EVENTS)
            .count(),
        1
    );
}

struct GatedUsage {
    platform: Platform,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    fail: bool,
}

impl HttpClient for GatedUsage {
    fn send(
        &self,
        request: http::Request<Bytes>,
    ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
        Box::pin(async move {
            if request.uri().path() == "/v1/metering/events" {
                self.started.notify_one();
                self.release.notified().await;
                if self.fail {
                    return Ok(http::Response::builder()
                        .status(400)
                        .body(Bytes::new())
                        .unwrap());
                }
            }
            self.platform.send(request).await
        })
    }
}

async fn joined_late_reports(cancel_first: bool, fail: bool) {
    let platform = Platform::new();
    let transport = Arc::new(GatedUsage {
        platform: platform.clone(),
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        fail,
    });
    let fs = platform
        .client_builder()
        .http_client(transport.clone())
        .build()
        .unwrap();
    let (ctx, lane) = verified_with_lane(&platform, &fs).await;
    assert!(lane.close().is_empty());
    ctx.finish();
    let mut first = Box::pin(ctx.report(Usage::meter("tokens").value("tokens", 1)));
    let mut joined = Box::pin(ctx.report(Usage::meter("calls").value("calls", 2)));
    poll_report_once(first.as_mut());
    poll_report_once(joined.as_mut());
    transport.started.notified().await;
    if cancel_first {
        drop(first);
        transport.release.notify_one();
        assert!(joined.await.is_ok());
    } else {
        transport.release.notify_one();
        let first = first.await;
        let joined = joined.await;
        assert!(first.is_err());
        assert_eq!(first, joined);
    }
    fs.shutdown().await;
    if !fail {
        let reports = platform.reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].usage["calls"]["calls"], 2);
        assert_eq!(reports[0].usage["tokens"]["tokens"], 1);
        assert_eq!(
            platform
                .calls()
                .iter()
                .filter(|call| **call == EVENTS)
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn cancelled_first_late_context_report_preserves_joined_success() {
    joined_late_reports(true, false).await;
}

#[tokio::test]
async fn late_context_reports_share_delivery_error() {
    joined_late_reports(false, true).await;
}

thread_local! {
    static DELIVERY_WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct DeliveryLogger;
impl log::Log for DeliveryLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() == log::Level::Warn && metadata.target() == "farthershore"
    }
    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            DELIVERY_WARNINGS
                .with(|warnings| warnings.borrow_mut().push(record.args().to_string()));
        }
    }
    fn flush(&self) {}
}

#[tokio::test]
async fn abandoned_post_stream_batch_warns_once_on_terminal_failure() {
    for failures in [0, 1, 10] {
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&warnings);
        let platform = Platform::new();
        let mut builder = platform
            .client_builder()
            .on_warning(move |message| lock(&sink).push(message.to_owned()));
        builder.retry_delays = Some(vec![Duration::ZERO; 3]);
        let fs = builder.build().unwrap();
        let (ctx, lane) = verified_with_lane(&platform, &fs).await;
        assert!(lane.close().is_empty());
        ctx.finish();
        // A permanent rejection and an exhausted retry sequence both finish
        // after every report future has been dropped.
        if failures == 1 {
            platform.fail_next(EVENTS, 1, StatusCode::BAD_REQUEST);
        } else {
            platform.fail_next_reports(failures);
        }
        let mut first = Box::pin(ctx.report(Usage::meter("calls").value("calls", 1)));
        let mut joined = Box::pin(ctx.report(Usage::meter("tokens").value("tokens", 2)));
        poll_report_once(first.as_mut());
        poll_report_once(joined.as_mut());
        drop(first);
        drop(joined);
        fs.shutdown().await;
        let warnings = lock(&warnings).clone();
        let expected = match failures {
            0 => vec![],
            1 => vec!["post_stream usage delivery failed: unavailable".to_owned()],
            _ => vec!["post_stream usage delivery failed: unavailable".to_owned()],
        };
        assert_eq!(warnings, expected);
        assert_eq!(calls(&platform, EVENTS), if failures == 10 { 4 } else { 1 });
    }
}

fn init_delivery_logger() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        log::set_logger(&DeliveryLogger).unwrap();
        log::set_max_level(log::LevelFilter::Warn);
    });
}

async fn automatic_stream_finish_case(failures: usize) {
    use crate::integration::ResponseGuard;
    init_delivery_logger();
    for failures in [failures] {
        DELIVERY_WARNINGS.with(|warnings| warnings.borrow_mut().clear());
        let platform = Platform::new();
        let mut builder = platform
            .client_builder()
            .on_warning(|message| log::warn!(target: "farthershore", "{message}"));
        builder.retry_delays = Some(vec![Duration::ZERO; 3]);
        let fs = builder.build().unwrap();
        let (ctx, _) = verified_with_lane(&platform, &fs).await;
        let guard = ResponseGuard::new(&ctx);
        ctx.meter_stream()
            .add(Usage::meter("calls").value("calls", 1))
            .unwrap();
        assert!(guard.headers().is_empty());
        if failures == 1 {
            platform.fail_next(EVENTS, 1, StatusCode::BAD_REQUEST);
        } else {
            platform.fail_next_reports(failures);
        }
        drop(guard);
        fs.shutdown().await;
        let warnings = DELIVERY_WARNINGS.with(|warnings| warnings.borrow().clone());
        assert_eq!(
            warnings,
            if failures == 0 {
                vec![]
            } else {
                vec!["post_stream usage delivery failed: unavailable".to_owned()]
            }
        );
    }
}

#[tokio::test]
async fn automatic_stream_finish_validation_warns_once_code_only() {
    use crate::integration::ResponseGuard;
    init_delivery_logger();
    DELIVERY_WARNINGS.with(|warnings| warnings.borrow_mut().clear());
    let platform = Platform::new();
    let fs = platform
        .client_builder()
        .on_warning(|message| log::warn!(target: "farthershore", "{message}"))
        .build()
        .unwrap();
    let (ctx, _) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&ctx);
    for index in 0..51 {
        ctx.meter_stream()
            .add(Usage::meter(format!("m{index}")).value("calls", 1))
            .unwrap();
    }
    assert!(guard.headers().is_empty());
    drop(guard);
    fs.shutdown().await;
    assert_eq!(
        DELIVERY_WARNINGS.with(|warnings| warnings.borrow().clone()),
        vec!["stream usage was not recorded: invalid_meter_value"]
    );
    assert_eq!(calls(&platform, EVENTS), 0);
}

#[tokio::test]
async fn automatic_stream_finish_rejection_warns_once_code_only() {
    automatic_stream_finish_case(1).await;
}
#[tokio::test]
async fn automatic_stream_finish_retry_exhaustion_warns_once_code_only() {
    automatic_stream_finish_case(10).await;
}
#[tokio::test]
async fn automatic_stream_finish_success_does_not_warn() {
    automatic_stream_finish_case(0).await;
}

#[tokio::test]
async fn panicking_warning_preserves_response_guard_abandoned_usage() {
    use crate::integration::ResponseGuard;
    let platform = Platform::new();
    let warnings = Arc::new(AtomicUsize::new(0));
    let sink = Arc::clone(&warnings);
    let fs = platform
        .client_builder()
        .on_warning(move |_| {
            sink.fetch_add(1, Ordering::SeqCst);
            panic!("builder warning");
        })
        .build()
        .unwrap();
    let (ctx, _) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&ctx);
    ctx.track("pending", None).unwrap();
    ctx.report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    // Ensure analytics are pending when the stamped usage is abandoned.
    drop(guard);
    fs.shutdown().await;
    assert_eq!(warnings.load(Ordering::SeqCst), 1);
    assert_eq!(platform.reports().len(), 1);
    assert_eq!(platform.reports()[0].usage["calls"]["calls"], 1);
}

#[tokio::test]
async fn panicking_warning_preserves_stream_finish_submission() {
    let platform = Platform::new();
    let warnings = Arc::new(AtomicUsize::new(0));
    let sink = Arc::clone(&warnings);
    let fs = platform
        .client_builder()
        .on_warning(move |_| {
            sink.fetch_add(1, Ordering::SeqCst);
            panic!("builder warning");
        })
        .build()
        .unwrap();
    let (ctx, lane) = verified_with_lane(&platform, &fs).await;
    ctx.track("pending", None).unwrap();
    ctx.meter_stream()
        .add(Usage::meter("calls").value("calls", 1))
        .unwrap();
    assert!(lane.close_unsent());
    ctx.finish();
    ctx.finish();
    fs.shutdown().await;
    assert_eq!(warnings.load(Ordering::SeqCst), 1);
    assert_eq!(platform.reports().len(), 1);
    assert_eq!(platform.reports()[0].usage["calls"]["calls"], 1);
}
