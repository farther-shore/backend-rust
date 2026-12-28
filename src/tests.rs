//! Tests of the core against the in-process test platform.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
const EVENTS: PlatformCall = PlatformCall::Usage;
const HEALTH: PlatformCall = PlatformCall::Health;
const DRIFT: PlatformCall = PlatformCall::Drift;
/// Another well-formed secret key than the one the test platform issued.
const OTHER_SECRET_KEY: &str = "fsrt_test_another";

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
        // A whole second, as signed times are, so a test can stand exactly on
        // an edge of the signature window.
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(since_epoch.as_secs());
        Self(Arc::new(Mutex::new(now)))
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
    assert_eq!(platform.calls(), [BOOTSTRAP]);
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
    junk.insert(names::HEADER_SIGNATURE, "x".parse().unwrap());
    assert_eq!(
        fs.preflight(&junk).unwrap_err().code(),
        ErrorCode::MalformedSignature
    );
    let result = check(&fs, &junk, Method::POST, "/v1/widgets", b"{}").await;
    assert_eq!(refusal(result).0, ErrorCode::MalformedSignature);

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
        "x-fs-certificate",
        "x-fs-key-ids",
        "x-fs-environment-epoch",
        "x-fs-report-url",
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
    let id = "a".repeat(64);
    let seventeen: Vec<String> = (0..17).map(|n| format!("{n:064x}")).collect();
    for (name, value) in [
        ("x-fs-timestamp", "soon"),
        ("x-fs-timestamp", "01800000000"),
        ("x-fs-timestamp", "+1800000000"),
        ("x-fs-timestamp", "1.8e9"),
        ("x-fs-timestamp", "99999999999999999999999"),
        ("x-fs-environment-epoch", "0"),
        ("x-fs-environment-epoch", "01"),
        ("x-fs-environment-epoch", "-1"),
        ("x-fs-environment-epoch", "1.0"),
        ("x-fs-key-ids", "x"),
        ("x-fs-key-ids", &id.to_uppercase()),
        ("x-fs-key-ids", &format!("{id},")),
        ("x-fs-key-ids", &format!("{id},{id}")),
        ("x-fs-key-ids", &format!("{id}, {}", "b".repeat(64))),
        ("x-fs-key-ids", &format!("{},{id}", "b".repeat(64))),
        ("x-fs-key-ids", &seventeen.join(",")),
    ] {
        let mut headers = member(&platform, Method::GET, "/").sign();
        headers.insert(name, HeaderValue::from_str(value).unwrap());
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(
            refusal(result),
            (ErrorCode::MalformedSignature, 401),
            "{name}: {value}"
        );
    }
    let mut headers = member(&platform, Method::GET, "/").sign();
    headers.insert("x-fs-signature-v2", HeaderValue::from_static(""));
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::MissingSignature, 401));
    assert!(platform.calls().is_empty());
}

#[tokio::test]
async fn a_request_outside_the_signature_window_is_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    let now = SystemTime::now();
    let expired = Some(ErrorCode::ExpiredSignature);
    let cases = [
        (now - Duration::from_secs(50), None),
        (now + Duration::from_secs(3), None),
        (now - Duration::from_secs(90), expired),
        (now + Duration::from_secs(30), expired),
    ];
    for (at, expected) in cases {
        let headers = member(&platform, Method::GET, "/").at(at).sign();
        let result = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(result.err().map(|error| error.code()), expected, "{at:?}");
    }
}

#[tokio::test]
async fn the_signature_window_and_skew_allowance_are_exact() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let expired = Some(ErrorCode::ExpiredSignature);
    let cases = [
        (0_i64, None),
        (65, None),
        (-5, None),
        (66, expired),
        (-6, expired),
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
        let refused = result.err();
        assert_eq!(
            refused.as_ref().map(Error::code),
            expected,
            "{seconds_ago}s ago"
        );
        assert_eq!(refused.and_then(|error| error.reason()), None);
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

    let id = "a".repeat(64);
    for (name, value) in [
        ("x-fs-request-id", "changed"),
        ("x-fs-timestamp", "1800000000"),
        ("x-fs-backend-id", "changed"),
        ("x-fs-route-id", "changed"),
        ("x-fs-policy-version", "changed"),
        ("x-fs-environment-id", "changed"),
        ("x-fs-environment-epoch", "2"),
        ("x-fs-body-hash", id.as_str()),
        ("x-fs-key-ids", id.as_str()),
        ("x-fs-report-url", "https://elsewhere.test/reports"),
        ("x-fs-report-url", "http://api.test/_fs/usage/reports"),
        ("x-fs-report-url", "https://user@api.test/_fs/usage/reports"),
        ("x-fs-context", "changed"),
    ] {
        let mut headers = sign();
        headers.insert(name, HeaderValue::from_str(value).unwrap());
        let result = check(&fs, &headers, Method::POST, "/v1/a%20b?x=1&y=2", body).await;
        assert_eq!(refusal(result), (ErrorCode::BadSignature, 401), "{name}");
    }

    for signature in ["AAAA", "not base64!", "="] {
        let mut headers = sign();
        headers.insert("x-fs-signature-v2", HeaderValue::from_static(signature));
        let result = check(&fs, &headers, Method::POST, "/v1/a%20b?x=1&y=2", body).await;
        assert_eq!(
            refusal(result),
            (ErrorCode::BadSignature, 401),
            "{signature}"
        );
    }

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
    // The configuration fixed which backend this is, so nothing is asked again.
    for _ in 0..3 {
        let other_backend = member(&platform, Method::GET, "/")
            .backend("be_other")
            .sign();
        let result = check(&fs, &other_backend, Method::GET, "/", b"").await;
        assert_eq!(refusal(result), (ErrorCode::RouteMismatch, 401));
    }
    assert_eq!(platform.calls(), [BOOTSTRAP]);
}

#[tokio::test]
async fn an_unknown_environment_with_a_bad_signature_never_refreshes() {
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
    platform.add_preview("env_new", "pr-1", None);
    let mut headers = member(&platform, Method::GET, "/")
        .environment("env_new")
        .sign();
    headers.insert("x-fs-request-id", "req_tampered".parse().unwrap());
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result), (ErrorCode::BadSignature, 401));
    assert_eq!(calls(&platform, BOOTSTRAP), 1);
}

// A later gate reads the refresh this request already made, even when its own
// rate-limit slot is spent: the environment gate's refresh found the new route too.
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
    platform.add_preview("env_new", "pr-1", None);
    platform.update_config(|config| {
        config["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": "route_new" }));
    });
    let headers = platform
        .request(Method::GET, "/")
        .environment("env_new")
        .member("org_1", "mem_1", &[])
        .route("route_new")
        .sign();
    let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    assert_eq!(verified.route_id(), "route_new");
    assert_eq!(calls(&platform, BOOTSTRAP), 3);
}

#[tokio::test]
async fn an_unknown_environment_and_route_share_one_refresh() {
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
    platform.add_preview("env_new", "pr-1", None);
    let headers = platform
        .request(Method::GET, "/")
        .environment("env_new")
        .member("org_1", "mem_1", &[])
        .route("route_new")
        .sign();
    let result = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(result).0, ErrorCode::RouteUnknown);
    assert_eq!(calls(&platform, BOOTSTRAP), 2);
}

#[tokio::test]
async fn a_request_for_another_secret_key_is_refused_with_no_further_call() {
    let platform = Platform::new();
    let fs = platform.client();
    for _ in 0..3 {
        let headers = member(&platform, Method::GET, "/")
            .secret_key(OTHER_SECRET_KEY)
            .sign();
        let error = check(&fs, &headers, Method::GET, "/", b"")
            .await
            .unwrap_err();
        assert_eq!(
            (error.code(), error.reason()),
            (
                ErrorCode::UnknownKeyId,
                Some(SignatureRefusalReason::KeyNotAuthorized)
            )
        );
    }
    assert_eq!(platform.calls(), [BOOTSTRAP]);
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
}

#[tokio::test]
async fn an_invalid_configuration_is_refused() {
    for change in [
        (|config: &mut Value| config["backend"]["id"] = json!("")) as fn(&mut Value),
        |config| config["business"]["id"] = json!(""),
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
async fn a_cached_configuration_outlives_its_due_refresh_by_five_minutes() {
    let platform = Platform::new();
    platform.update_config(|config| config["refreshAfterSeconds"] = json!(3600));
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
    clock.advance(3600 + 299 - 30);
    verify().await.unwrap();
    assert_eq!(calls(&platform, BOOTSTRAP), 2);

    clock.advance(2);
    let error = verify().await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::JwksUnavailable);
}

#[tokio::test]
async fn a_caller_that_leaves_does_not_stop_the_shared_load() {
    let platform = Platform::new();
    platform.set_latency(Duration::from_millis(300));
    let fs = platform.client();
    for _ in 0..3 {
        let headers = member(&platform, Method::GET, "/").sign();
        let request = check(&fs, &headers, Method::GET, "/", b"");
        let _ = tokio::time::timeout(Duration::from_millis(120), request).await;
    }
    fs.ready().await.unwrap();
    assert_eq!(calls(&platform, BOOTSTRAP), 1);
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
async fn flush_waits_for_deliveries_and_leaves_the_client_open() {
    let platform = Platform::new();
    let fs = platform.client();
    for want in 1..=2 {
        let (verified, lane) = verified_with_lane(&platform, &fs).await;
        let meter = verified.meter_stream();
        meter
            .add(Usage::meter("tokens").value("output_tokens", 5))
            .unwrap();
        let _ = lane.close();
        verified.finish();
        // The delivery has started and not finished: no time is too little.
        assert!(fs.flush(Duration::from_secs(5)).await);
        assert_eq!(platform.reports().len(), want);
    }
    // Work that outlasts the timeout: flush says so and leaves it running.
    let unfinished = crate::shared::Pending::new(&fs.shared);
    assert!(!fs.flush(Duration::from_millis(20)).await);
    drop(unfinished);
    // Flushing is not stopping: nothing told the platform this process left.
    assert!(!platform.calls().contains(&HEALTH));
    assert!(fs.flush(Duration::from_secs(5)).await);
}

/// What a body is refused for says something about the app behind the SDK:
/// that it read the body first, or how large a body it takes. Only a sender
/// whose signature holds is told.
#[tokio::test]
async fn a_body_is_refused_for_itself_only_after_the_signature_holds() {
    let platform = Platform::new();
    let fs = platform.client();
    let body = br#"{"n":1}"#;
    let declare = |mut headers: HeaderMap| {
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("7"));
        headers
    };

    let forged = declare(
        member(&platform, Method::POST, "/v1/runs")
            .body(body)
            .sent_as("another-request")
            .sign(),
    );
    // Seven bytes declared and none left: something read the body first.
    let result = check(&fs, &forged, Method::POST, "/v1/runs", b"").await;
    assert_eq!(refusal(result), (ErrorCode::BadSignature, 401));
    let oversized = vec![b'x'; MAX_BODY_BYTES + 1];
    let result = check(&fs, &forged, Method::POST, "/v1/runs", &oversized).await;
    assert_eq!(refusal(result), (ErrorCode::BadSignature, 401));

    let signed = declare(
        member(&platform, Method::POST, "/v1/runs")
            .body(body)
            .sign(),
    );
    let result = check(&fs, &signed, Method::POST, "/v1/runs", b"").await;
    assert_eq!(refusal(result), (ErrorCode::RawBodyUnavailable, 400));
    check(&fs, &signed, Method::POST, "/v1/runs", body)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_signature_is_proven_from_the_headers_alone() {
    let platform = Platform::new();
    let fs = platform.client();
    let request = |headers, body| IncomingRequest {
        method: Method::POST,
        path: "/v1/runs",
        raw_query: "",
        headers,
        body,
        response: None,
    };
    let body = br#"{"n":1}"#;

    let wrong = member(&platform, Method::POST, "/v1/runs")
        .body(body)
        .sent_as("another-request")
        .sign();
    let refused = fs
        .check_signature(request(&wrong, IncomingBody::Exempt))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::BadSignature);

    let signed = member(&platform, Method::POST, "/v1/runs")
        .body(body)
        .sign();
    let proof = fs
        .check_signature(request(&signed, IncomingBody::Exempt))
        .await
        .unwrap();
    let tampered = fs
        .verify_checked(proof, request(&signed, IncomingBody::Bytes(b"{}")))
        .await
        .unwrap_err();
    assert_eq!(tampered.code(), ErrorCode::BodyHashMismatch);

    // A proof for one request proves nothing about another.
    let proof = fs
        .check_signature(request(&signed, IncomingBody::Exempt))
        .await
        .unwrap();
    let other = fs
        .verify_checked(proof, request(&wrong, IncomingBody::Bytes(body)))
        .await
        .unwrap_err();
    assert_eq!(other.code(), ErrorCode::BadSignature);

    let proof = fs
        .check_signature(request(&signed, IncomingBody::Exempt))
        .await
        .unwrap();
    assert!(fs
        .verify_checked(proof, request(&signed, IncomingBody::Bytes(body)))
        .await
        .is_ok());
}

// Signed as having no body. A body was added on the way, and a layer mounted
// in front read it, leaving nothing to verify.
#[tokio::test]
async fn a_body_read_before_verification_is_refused() {
    let platform = Platform::new();
    let fs = platform.client();
    let mut headers = member(&platform, Method::POST, "/v1/runs").sign();
    headers.insert(http::header::CONTENT_LENGTH, "14".parse().unwrap());
    let refused = check(&fs, &headers, Method::POST, "/v1/runs", b"")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::RawBodyUnavailable);
}

// A request id is remembered only as long as the signature's window. A body
// that arrives after the window closed is refused, or a captured request could
// be replayed by sending its headers in time and its body late.
#[tokio::test]
async fn a_body_that_arrives_after_the_window_is_refused() {
    let platform = Platform::new();
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let body = br#"{"n":1}"#;
    let signed = member(&platform, Method::POST, "/v1/runs")
        .body(body)
        .at(clock.now())
        .sign();
    let request = |body| IncomingRequest {
        method: Method::POST,
        path: "/v1/runs",
        raw_query: "",
        headers: &signed,
        body,
        response: None,
    };

    let proof = fs
        .check_signature(request(IncomingBody::Exempt))
        .await
        .unwrap();
    clock.advance(66);
    let stale = fs
        .verify_checked(proof, request(IncomingBody::Bytes(body)))
        .await
        .unwrap_err();
    assert_eq!(stale.code(), ErrorCode::ExpiredSignature);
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
    let idle = || lock(&fs.shared.in_flight).is_idle();
    assert!(idle(), "a task was spawned for a finished request");

    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    drop(ResponseGuard::new(&verified));
    assert!(idle());

    let (verified, _lane) = verified_with_lane(&platform, &fs).await;
    let guard = ResponseGuard::new(&verified);
    let untouched = verified.meter_stream();
    drop(untouched);
    drop(guard);
    assert!(idle(), "an empty meter started a task");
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

/// What one request sends on its headers and logs, when `usage` is reported
/// at once or added to its stream meter.
async fn stamped_and_warned(usage: Vec<Usage>, streamed: bool) -> (Value, Vec<String>) {
    let platform = Platform::new();
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&warnings);
    let fs = platform
        .client_builder()
        .on_warning(move |message| lock(&sink).push(message.to_owned()))
        .build()
        .unwrap();
    let (verified, lane) = verified_with_lane(&platform, &fs).await;
    let result = if streamed {
        let meter = verified.meter_stream();
        for entry in usage {
            meter.add(entry).unwrap();
        }
        meter.end().await
    } else {
        verified.report(usage).await
    };
    assert_eq!(result.unwrap().transport, Transport::ResponseHeaders);
    let headers = to_map(lane.close());
    let payload = serde_json::from_str(headers["x-fs-metering"].to_str().unwrap()).unwrap();
    let warnings = lock(&warnings).clone();
    (payload, warnings)
}

#[tokio::test]
async fn properties_beside_units_alone_are_one_warning() {
    let units = || Usage::default().units_consumed("credits", "7.5");
    for streamed in [false, true] {
        let (plain, silent) = stamped_and_warned(vec![units()], streamed).await;
        assert_eq!(plain["unitsConsumed"], json!({ "credits": "7.5" }));
        assert!(silent.is_empty(), "{silent:?}");
        let described = units().property("region", "eu");
        let (reported, warnings) = stamped_and_warned(vec![described], streamed).await;
        assert_eq!(reported, plain, "the report is unchanged");
        assert_eq!(
            warnings,
            ["a usage report left out its properties: they describe a measurement, so they need a meter and values. The usage was reported."]
        );
    }
}

#[tokio::test]
async fn a_stream_puts_the_properties_of_units_on_its_measurement() {
    let added = vec![
        Usage::default()
            .units_consumed("credits", "7.5")
            .property("region", "eu"),
        Usage::meter("tokens").value("n", 1),
    ];
    let (reported, warnings) = stamped_and_warned(added, true).await;
    assert_eq!(
        reported["measurements"][0]["properties"],
        json!({ "region": "eu" })
    );
    assert_eq!(reported["unitsConsumed"], json!({ "credits": "7.5" }));
    assert!(warnings.is_empty(), "{warnings:?}");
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
    let clock = TestClock::new();
    let fs = clock.client(&platform);
    let ahead = clock.now() + Duration::from_secs(4);
    let headers = member(&platform, Method::GET, "/").at(ahead).sign();
    check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
    for seconds in [30, 39] {
        clock.advance(seconds);
        let replay = check(&fs, &headers, Method::GET, "/", b"").await;
        assert_eq!(
            refusal(replay).0,
            ErrorCode::ReplayedNonce,
            "after {seconds}s more"
        );
    }
    clock.advance(1);
    let expired = check(&fs, &headers, Method::GET, "/", b"").await;
    assert_eq!(refusal(expired).0, ErrorCode::ExpiredSignature);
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
        let request = http::Request::post("https://api.test/_fs/usage/reports")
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
    assert_eq!(platform.calls(), [BOOTSTRAP]);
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
async fn a_webhook_with_missing_or_malformed_headers_is_refused() {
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
    for name in [
        "x-fs-webhook-id",
        "x-fs-webhook-timestamp",
        "x-fs-webhook-signature",
        "x-fs-certificate",
        "x-fs-key-ids",
    ] {
        let mut missing = good();
        missing.headers.remove(name);
        assert_eq!(
            deliver(&fs, &missing).await,
            (400, json!({ "error": "missing_headers" })),
            "{name}"
        );
    }
    let mut unreadable_keys = good();
    unreadable_keys
        .headers
        .insert("x-fs-key-ids", HeaderValue::from_static("x"));
    assert_eq!(
        deliver(&fs, &unreadable_keys).await,
        (400, json!({ "error": "missing_headers" }))
    );

    for timestamp in ["soon", "-1", "+1", "1e9", "1234567890123"] {
        let mut not_a_time = good();
        not_a_time.headers.insert(
            "x-fs-webhook-timestamp",
            HeaderValue::from_static(timestamp),
        );
        assert_eq!(
            deliver(&fs, &not_a_time).await,
            (401, json!({ "error": "invalid_timestamp" })),
            "{timestamp}"
        );
    }

    assert_eq!(handled.load(Ordering::SeqCst), 0);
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

    for timestamp in [now - 90, now + 30] {
        let stale = platform
            .webhook(WebhookEventType::SubscriptionCreated, json!({}))
            .timestamp(timestamp)
            .sign();
        assert_eq!(
            deliver(&fs, &stale).await,
            (401, json!({ "error": "timestamp_out_of_tolerance" }))
        );
    }

    let another_platform = Platform::new();
    let request_headers = platform.request(Method::POST, "/").sign();
    let mut request_certificate = good();
    request_certificate.headers.insert(
        "x-fs-certificate",
        request_headers["x-fs-certificate"].clone(),
    );
    let mut unreadable_certificate = good();
    unreadable_certificate
        .headers
        .insert("x-fs-certificate", HeaderValue::from_static("x.y"));
    let mut unreadable_signature = good();
    unreadable_signature.headers.insert(
        "x-fs-webhook-signature",
        HeaderValue::from_static("not base64!"),
    );
    for (why, delivery) in [
        (
            "another root",
            another_platform
                .webhook(WebhookEventType::SubscriptionCreated, json!({}))
                .sign(),
        ),
        (
            "another secret key",
            platform
                .webhook(WebhookEventType::SubscriptionCreated, json!({}))
                .secret_key(OTHER_SECRET_KEY)
                .sign(),
        ),
        ("a certificate for requests", request_certificate),
        ("an unreadable certificate", unreadable_certificate),
        ("an unreadable signature", unreadable_signature),
    ] {
        assert_eq!(
            deliver(&fs, &delivery).await,
            (401, json!({ "error": "no_matching_signature" })),
            "{why}"
        );
    }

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
        .insert("x-fs-webhook-id", HeaderValue::from_static("another"));
    assert_eq!(
        deliver(&fs, &swapped).await,
        (401, json!({ "error": "no_matching_signature" }))
    );

    assert_eq!(handled.load(Ordering::SeqCst), 0);
    assert!(
        platform.calls().is_empty(),
        "a delivery that does not verify reached the platform"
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
    let raw = |id: &str, body: &str| {
        platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .id(id)
            .sign_body(body)
    };

    // The signature names what the body says it is for, so a body that says
    // nothing was never signed.
    for body in ["{nope", "[]", "{}", r#"{"type":"payment.failed"}"#] {
        assert_eq!(
            deliver(&fs, &raw("d1", body)).await,
            (401, json!({ "error": "no_matching_signature" })),
            "{body}"
        );
    }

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
async fn webhook_bodies_are_capped_and_an_unavailable_platform_are_reported() {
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
    platform.fail_next(BOOTSTRAP, 1, StatusCode::SERVICE_UNAVAILABLE);
    let fs = platform.client();
    let delivery = platform
        .webhook(WebhookEventType::SubscriptionCreated, json!({}))
        .sign();
    assert_eq!(
        deliver(&fs, &delivery).await,
        (401, json!({ "error": "jwks_unavailable" }))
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
/// `environment` accepts, for requests and for webhooks.
async fn served(
    platform: &Platform,
    environment: Option<&EnvironmentSelector>,
) -> [(bool, bool); 3] {
    let handled = Arc::new(AtomicUsize::new(0));
    let webhooks = counting(
        Webhooks::new(),
        WebhookEventType::SubscriptionCreated,
        &handled,
    );
    let mut builder = platform.client_builder().webhooks(webhooks);
    if let Some(environment) = environment {
        builder = builder.environment(environment.clone());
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
async fn a_client_can_be_limited_in_code_to_one_environment() {
    const YES: (bool, bool) = (true, true);
    const NO: (bool, bool) = (false, false);
    let production = EnvironmentSelector::production();
    let preview = EnvironmentSelector::preview;
    let platform = with_two_previews();
    let cases = [
        (production.clone(), [YES, NO, NO]),
        (preview("pr-1"), [NO, YES, NO]),
        (preview("env_b"), [NO, NO, YES]),
        // A name no environment has is not an error; it never matches.
        (preview("pr-gone"), [NO, NO, NO]),
    ];
    assert_eq!(served(&platform, None).await, [YES, YES, YES]);
    for (selector, expected) in cases {
        assert_eq!(
            served(&platform, Some(&selector)).await,
            expected,
            "{selector:?}"
        );
    }

    // It only narrows: a production-only key stays production-only.
    let limited_key = with_two_previews();
    limited_key.serve_production_only();
    assert_eq!(served(&limited_key, Some(&production)).await, [YES, NO, NO]);
    assert_eq!(
        served(&limited_key, Some(&preview("pr-1"))).await,
        [NO, NO, NO]
    );

    // Readiness and health are unaffected.
    let limited = platform
        .client_builder()
        .environment(preview("pr-1"))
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

/// A store with a bug: `claim` panics unless `claims`, and `settle` always does.
struct PanickingStore {
    claims: bool,
}

impl WebhookStore for PanickingStore {
    fn claim<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<WebhookClaim, BoxError>> {
        assert!(self.claims, "store bug");
        Box::pin(async {
            Ok(WebhookClaim::Fresh {
                token: "lease".into(),
            })
        })
    }

    fn settle<'a>(
        &'a self,
        _id: &'a str,
        _token: &'a str,
        _outcome: WebhookSettlement,
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async { panic!("store bug") })
    }
}

#[tokio::test]
async fn a_webhook_store_that_panics_does_not_escape() {
    let platform = Platform::new();
    for (claims, status) in [(false, 503), (true, 200)] {
        let receiver = Webhooks::new()
            .secret_key(testing::SECRET_KEY)
            .trusted_roots(platform.trusted_roots())
            .store(PanickingStore { claims })
            .on(WebhookEventType::SubscriptionCreated, |_, _| async {
                Ok(())
            });
        let delivery = platform
            .webhook(WebhookEventType::SubscriptionCreated, json!({}))
            .sign();
        let response = receiver
            .handle(&delivery.headers, Bytes::from(delivery.body))
            .await;
        assert_eq!(response.status.as_u16(), status);
    }
}

#[tokio::test]
async fn a_webhook_store_stops_a_delivery_running_twice() {
    let platform = Platform::new();
    let store = Arc::new(LeaseStore::default());
    let handled = Arc::new(AtomicUsize::new(0));
    let ok = Arc::clone(&handled);
    let receiver = Webhooks::new()
        .secret_key(testing::SECRET_KEY)
        .trusted_roots(platform.trusted_roots())
        .store(SharedLease(Arc::clone(&store)))
        .on(WebhookEventType::SubscriptionCreated, move |_, _| {
            ok.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })
        .on(WebhookEventType::PaymentFailed, |_, _| async {
            Err("nope".into())
        });
    let send = |event: WebhookEventType| {
        let delivery = platform.webhook(event, json!({})).id("evt_1").sign();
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
async fn a_receiver_with_no_client_checks_deliveries_for_its_own_secret_key() {
    let platform = Platform::new();
    let roots = platform.trusted_roots();
    let delivery = platform
        .webhook(
            WebhookEventType::CustomerCreated,
            json!({ "customerId": "c", "createdAt": "now" }),
        )
        .sign();
    let body = delivery.body.as_bytes();

    let verified = verify_webhook(&delivery.headers, body, testing::SECRET_KEY, &roots).unwrap();
    assert_eq!(verified.id, delivery.id);
    let no_match = Err(WebhookVerifyError::NoMatchingSignature);
    assert_eq!(
        verify_webhook(&delivery.headers, body, OTHER_SECRET_KEY, &roots),
        no_match
    );
    assert_eq!(
        verify_webhook(
            &delivery.headers,
            body,
            testing::SECRET_KEY,
            PINNED_PLATFORM_ROOTS
        ),
        no_match
    );
    assert_eq!(
        verify_webhook(&delivery.headers, body, testing::SECRET_KEY, &[]),
        no_match
    );
    assert_eq!(
        verify_webhook(&HeaderMap::new(), b"{}", testing::SECRET_KEY, &roots),
        Err(WebhookVerifyError::MissingHeaders)
    );

    let answer = |receiver: Webhooks| {
        let handled = receiver.handle(&delivery.headers, Bytes::from(delivery.body.clone()));
        async move {
            let response = handled.await;
            let body: Value = serde_json::from_str(&response.body).unwrap();
            (response.status.as_u16(), body)
        }
    };
    let receiver = || Webhooks::new().trusted_roots(roots.clone());
    let (status, body) = answer(receiver().secret_key(testing::SECRET_KEY)).await;
    assert_eq!((status, body["kind"].as_str()), (200, Some("ignored")));
    assert_eq!(
        answer(receiver().secret_key(OTHER_SECRET_KEY)).await,
        (401, json!({ "error": "no_matching_signature" }))
    );
    for unconfigured in [receiver(), receiver().secret_key("not a key")] {
        assert_eq!(
            answer(unconfigured).await,
            (503, json!({ "error": "webhook_secret_missing" }))
        );
    }
}

#[test]
fn the_crate_version_matches_the_release_file() {
    let release: Value = serde_json::from_str(include_str!("../release.json")).unwrap();
    assert_eq!(release["version"], VERSION);
    assert_eq!(release["name"], "backend-rust");
}

mod vectors {
    use super::*;

    const PERMISSIONS: &str = include_str!("../tests/data/permission-vectors.json");

    fn text<'a>(value: &'a Value, key: &str) -> &'a str {
        value[key].as_str().unwrap_or_default()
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
            if request.uri().path() == "/_fs/usage/reports" {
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
    // The property is left out, which is the warning that panics.
    ctx.track("pending", EventProperties::new().set("Left_out", 1));
    ctx.report(Usage::meter("calls").value("calls", 1))
        .await
        .unwrap();
    // The headers with the usage are abandoned.
    drop(guard);
    fs.shutdown().await;
    assert_eq!(warnings.load(Ordering::SeqCst), 1);
    assert_eq!(platform.reports().len(), 1);
    assert_eq!(platform.reports()[0].usage["calls"]["calls"], 1);
    // The event went on a call of its own.
    let tracked = platform.tracked();
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].name, "pending");
    assert!(tracked[0].properties.is_empty());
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
    // The property is left out, which is the warning that panics.
    ctx.track("pending", EventProperties::new().set("Left_out", 1));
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
    // The event went on a call of its own, once.
    assert_eq!(platform.tracked().len(), 1);
    assert_eq!(platform.tracked()[0].name, "pending");
}

/// Passes every call on to the test platform, and keeps what was sent.
struct Recorder {
    platform: Platform,
    sent: Mutex<Vec<(String, Value)>>,
}

impl Recorder {
    fn new(platform: &Platform) -> Arc<Self> {
        Arc::new(Self {
            platform: platform.clone(),
            sent: Mutex::new(Vec::new()),
        })
    }

    /// The bodies sent to an address, oldest first.
    fn bodies(&self, url: &str) -> Vec<Value> {
        lock(&self.sent)
            .iter()
            .filter(|(sent_to, _)| sent_to == url)
            .map(|(_, body)| body.clone())
            .collect()
    }
}

impl HttpClient for Recorder {
    fn send(
        &self,
        request: http::Request<Bytes>,
    ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
        let body = serde_json::from_slice(request.body()).unwrap_or_default();
        lock(&self.sent).push((request.uri().to_string(), body));
        self.platform.send(request)
    }
}

const BOOTSTRAP_URL: &str = "http://platform.test/v1/runtime/bootstrap";
const HEALTH_URL: &str = "http://platform.test/v1/runtime/health";
const DRIFT_URL: &str = "http://platform.test/v1/runtime/drift";

/// Requests refused for their signature, and the deployment they are for.
mod signatures {
    use super::*;
    use crate::request::Extracted;
    use crate::signing::issue::Certificate;
    use crate::signing::{unix_seconds, Purpose};

    fn certified(platform: &Platform, change: impl FnOnce(&mut Certificate<'_>)) -> HeaderValue {
        let mut certificate = platform
            .signer()
            .certificate(Purpose::Request, unix_seconds(SystemTime::now()));
        change(&mut certificate);
        HeaderValue::from_str(&certificate.header().unwrap()).unwrap()
    }

    type Refusal = (
        &'static str,
        HeaderMap,
        ErrorCode,
        Option<SignatureRefusalReason>,
    );

    const TARGET: &str = "/v1/widgets";
    const BODY: &[u8] = b"{}";

    fn good(platform: &Platform) -> testing::SignedRequest {
        member(platform, Method::POST, TARGET).body(BODY)
    }

    fn with(platform: &Platform, name: &'static str, value: HeaderValue) -> HeaderMap {
        let mut headers = good(platform).sign();
        headers.insert(name, value);
        headers
    }

    /// Checks each refusal as a caller of the public client sees it: the
    /// code, the status, the reason and the answer's body.
    async fn assert_refused(platform: &Platform, cases: Vec<Refusal>) {
        let fs = platform.client();
        for (why, headers, code, reason) in cases {
            let error = check(&fs, &headers, Method::POST, TARGET, BODY)
                .await
                .unwrap_err();
            assert_eq!(
                (error.code(), error.status().as_u16(), error.reason()),
                (code, 401, reason),
                "{why}"
            );
            let expected = match reason {
                Some(reason) => json!({ "error": code.as_str(), "reason": reason.as_str() }),
                None => json!({ "error": code.as_str() }),
            };
            let body: Value = serde_json::from_str(&error.body()).unwrap();
            assert_eq!(body, expected, "{why}");
        }
        assert_eq!(platform.calls(), [BOOTSTRAP]);
        let served = good(platform).sign();
        check(&fs, &served, Method::POST, TARGET, BODY)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn every_certificate_refusal_answers_with_its_code_and_reason() {
        use SignatureRefusalReason::{CertificateExpired, CertificateInvalid, UnknownPlatformRoot};
        let platform = Platform::new();
        let certificate = |value| with(&platform, "x-fs-certificate", value);
        let changed = |change: fn(&mut Certificate<'_>)| certificate(certified(&platform, change));
        let genuine = good(&platform).sign()["x-fs-certificate"].clone();
        let (text, _) = genuine.to_str().unwrap().split_once('.').unwrap();
        let resigned = format!("{text}.{}", "A".repeat(86));
        let bad = ErrorCode::BadSignature;
        let expired = ErrorCode::ExpiredSignature;
        let cases = vec![
            (
                "an unreadable certificate",
                certificate(HeaderValue::from_static("x")),
                bad,
                Some(CertificateInvalid),
            ),
            (
                "a certificate no root signed",
                certificate(HeaderValue::from_str(&resigned).unwrap()),
                bad,
                Some(CertificateInvalid),
            ),
            (
                "a certificate from another root of the same name",
                good(&Platform::new()).sign(),
                bad,
                Some(CertificateInvalid),
            ),
            (
                "a certificate for webhooks",
                changed(|c| c.purpose = Purpose::Webhook),
                bad,
                Some(CertificateInvalid),
            ),
            (
                "a root this client does not know",
                changed(|c| c.root_kid = "another-root"),
                bad,
                Some(UnknownPlatformRoot),
            ),
            (
                "a certificate that ended",
                changed(|c| {
                    c.not_before -= 7200;
                    c.not_after -= 7200;
                }),
                expired,
                Some(CertificateExpired),
            ),
            (
                "a certificate that has not started",
                changed(|c| c.not_before += 120),
                expired,
                Some(CertificateExpired),
            ),
            (
                "a certificate valid for too long",
                changed(|c| c.not_after = c.not_before + 7 * 24 * 60 * 60 + 1),
                expired,
                Some(CertificateExpired),
            ),
            (
                "a signature by a key the certificate does not name",
                changed(|c| c.seed = &[7; 32]),
                bad,
                None,
            ),
            (
                "a certificate naming its key otherwise",
                changed(|c| c.kid = "another-key"),
                bad,
                None,
            ),
        ];
        assert_refused(&platform, cases).await;
    }

    #[tokio::test]
    async fn every_signature_refusal_answers_with_its_code_and_reason() {
        let platform = Platform::new();
        let old = SystemTime::now() - Duration::from_secs(90);
        let cases = vec![
            (
                "unsigned",
                HeaderMap::new(),
                ErrorCode::MissingSignature,
                None,
            ),
            (
                "no key ids",
                {
                    let mut headers = good(&platform).sign();
                    headers.remove("x-fs-key-ids");
                    headers
                },
                ErrorCode::MalformedSignature,
                None,
            ),
            (
                "an unreadable signature",
                with(
                    &platform,
                    "x-fs-signature-v2",
                    HeaderValue::from_static("x"),
                ),
                ErrorCode::BadSignature,
                None,
            ),
            (
                "an old signature",
                good(&platform).at(old).sign(),
                ErrorCode::ExpiredSignature,
                None,
            ),
            (
                "another body",
                good(&platform).signed_body(b"[]").sign(),
                ErrorCode::BodyHashMismatch,
                None,
            ),
            (
                "another secret key",
                good(&platform).secret_key(OTHER_SECRET_KEY).sign(),
                ErrorCode::UnknownKeyId,
                Some(SignatureRefusalReason::KeyNotAuthorized),
            ),
        ];
        assert_refused(&platform, cases).await;
    }

    #[tokio::test]
    async fn header_values_that_are_not_text_are_refused() {
        let platform = with_two_previews();
        let fs = platform.client();
        let signed = || {
            platform
                .request(Method::GET, "/")
                .environment("env_a")
                .member("org_1", "mem_1", &[])
                .sign()
        };
        let names: Vec<_> = signed().keys().cloned().collect();
        assert!(names.len() >= 14);
        for name in names {
            let mut headers = signed();
            headers.insert(&name, HeaderValue::from_bytes(b"\xff\xfe").unwrap());
            let result = check(&fs, &headers, Method::GET, "/", b"").await;
            assert_eq!(refusal(result).1, 401, "{name}");
        }
    }

    /// Answers the configuration load for one shared vector.
    struct Configured(Value);

    impl HttpClient for Configured {
        fn send(
            &self,
            _request: http::Request<Bytes>,
        ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
            let body = Bytes::from(self.0.to_string());
            Box::pin(async move { Ok(http::Response::new(body)) })
        }
    }

    fn text(value: &Value) -> String {
        value.as_str().unwrap().to_owned()
    }

    fn configuration(vector: &Value) -> Value {
        let configured = &vector["configured"];
        let signed = &vector["signed"];
        let environment = &configured["environmentId"];
        let business = match configured["businessId"].is_null() {
            true => &signed["businessId"],
            false => &configured["businessId"],
        };
        json!({
            "business": { "id": business },
            "backend": { "id": configured["backendId"] },
            "environments": [{
                "id": environment, "slug": "one", "name": "One", "kind": "preview", "branch": "one",
            }],
            "environment": {
                "id": environment,
                "epoch": signed["environmentEpoch"],
                "scope": "all",
                "accepts": { "production": false, "nonProduction": [environment] },
            },
            "routes": [{ "id": signed["routeId"] }],
            "policyVersion": signed["policyVersion"],
            "lock": { "surfaceHash": "sha256:x", "lockVersion": 1 },
        })
    }

    /// The whole check, for every shared vector. The vectors give body hashes
    /// and no bodies, so this enters just below the public client.
    #[tokio::test]
    async fn every_shared_request_vector_gets_its_verdict() {
        let file: Value =
            serde_json::from_str(include_str!("../tests/data/request-signing-v2.json")).unwrap();
        let roots: Vec<_> = file["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|root| PlatformRoot::new(text(&root["kid"]), text(&root["publicKey"])))
            .collect();
        let vectors = file["requests"].as_array().unwrap();
        assert_eq!(vectors.len(), 21);
        for vector in vectors {
            let name = text(&vector["name"]);
            let signed = &vector["signed"];
            let secret = file["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|secret| secret["keyId"] == vector["ownKeyId"])
                .unwrap();
            let mut builder = Client::builder()
                .secret_key(text(&secret["secret"]))
                .http_client(Configured(configuration(vector)))
                .trusted_roots(roots.clone())
                .on_warning(|_| {});
            let now = SystemTime::UNIX_EPOCH + Duration::from_secs(vector["now"].as_u64().unwrap());
            builder.clock = Some(Arc::new(move || now));
            let fs = builder.build().unwrap();
            let config = fs.shared.config.current().await.unwrap();
            let key_ids: Vec<String> = serde_json::from_value(signed["keyIds"].clone()).unwrap();
            let mut sorted = key_ids;
            sorted.sort_unstable();
            let request = Extracted {
                method: text(&signed["method"]),
                path: text(&signed["path"]),
                raw_query: text(&signed["query"]),
                signature: text(&vector["signature"]),
                certificate: text(&vector["certificate"]),
                key_ids: sorted.join(","),
                environment_epoch: signed["environmentEpoch"].to_string(),
                report_url: text(&signed["reportUrl"]),
                request_id: text(&signed["requestId"]),
                timestamp: signed["timestamp"].to_string(),
                business_id: text(&signed["businessId"]),
                backend_id: text(&signed["backendId"]),
                environment: Some(text(&signed["environmentId"])),
                route_id: text(&signed["routeId"]),
                policy_version: Some(text(&signed["policyVersion"])),
                signed_body_hash: text(&signed["bodyHash"]),
                context: String::new(),
                body_hash: Ok(text(&vector["recomputedBodyHash"])),
                response: None,
                proven: false,
            };
            let expected = match text(&vector["expected"]).as_str() {
                "ok" => None,
                "certificate_invalid" => Some((
                    ErrorCode::BadSignature,
                    Some(SignatureRefusalReason::CertificateInvalid),
                )),
                "unknown_platform_root" => Some((
                    ErrorCode::BadSignature,
                    Some(SignatureRefusalReason::UnknownPlatformRoot),
                )),
                "certificate_expired" => Some((
                    ErrorCode::ExpiredSignature,
                    Some(SignatureRefusalReason::CertificateExpired),
                )),
                "key_not_authorized" => Some((
                    ErrorCode::UnknownKeyId,
                    Some(SignatureRefusalReason::KeyNotAuthorized),
                )),
                "bad_signature" => Some((ErrorCode::BadSignature, None)),
                "expired_signature" => Some((ErrorCode::ExpiredSignature, None)),
                "body_hash_mismatch" => Some((ErrorCode::BodyHashMismatch, None)),
                "business_mismatch" | "backend_mismatch" => Some((ErrorCode::RouteMismatch, None)),
                "environment_mismatch" => Some((ErrorCode::EnvironmentMismatch, None)),
                other => panic!("{name}: unknown verdict {other}"),
            };
            let result = verify::verify(&fs.shared, &config, request).await;
            let refused = result.err().map(|error| (error.code(), error.reason()));
            assert_eq!(refused, expected, "{name}");
        }
    }

    fn targeted(platform: &Platform, environment: EnvironmentSelector) -> ClientBuilder {
        platform
            .client_builder()
            .backend("api")
            .environment(environment)
    }

    #[tokio::test]
    async fn a_client_bound_to_one_deployment_refuses_every_other() {
        let platform = with_two_previews();
        let recorder = Recorder::new(&platform);
        let fs = targeted(&platform, EnvironmentSelector::production())
            .http_client(Arc::clone(&recorder))
            .build()
            .unwrap();
        fs.ready().await.unwrap();
        assert_eq!(
            recorder.bodies(BOOTSTRAP_URL)[0]["target"],
            json!({ "backend": "api", "environment": "production" })
        );

        request_for(&platform, &fs, None).await.unwrap();
        let verify = |request: testing::SignedRequest| {
            let headers = request.sign();
            let fs = fs.clone();
            async move { check(&fs, &headers, Method::GET, "/", b"").await }
        };
        let signed = || member(&platform, Method::GET, "/");
        assert_eq!(
            refusal(verify(signed().backend("be_other")).await).0,
            ErrorCode::RouteMismatch
        );
        assert_eq!(
            refusal(verify(signed().environment_epoch(2)).await).0,
            ErrorCode::EnvironmentMismatch
        );
        for preview in ["env_a", "env_gone"] {
            let refused = request_for(&platform, &fs, Some(preview)).await;
            assert_eq!(refusal(refused).0, ErrorCode::EnvironmentMismatch);
        }
        let preview = Some(("env_a", "pr-1", "feature/a"));
        assert_eq!(
            webhook_for(&platform, &fs, preview).await,
            (401, json!({ "error": "environment_mismatch" }))
        );
        assert_eq!(webhook_for(&platform, &fs, None).await.0, 200);
        assert_eq!(calls(&platform, BOOTSTRAP), 1, "a refusal asked again");

        let recorder = Recorder::new(&platform);
        let fs = targeted(&platform, EnvironmentSelector::preview("pr-1"))
            .http_client(Arc::clone(&recorder))
            .build()
            .unwrap();
        let verified = request_for(&platform, &fs, Some("env_a")).await.unwrap();
        assert_eq!(verified.environment().slug, "pr-1");
        assert_eq!(verified.environment_epoch(), 1);
        assert_eq!(
            recorder.bodies(BOOTSTRAP_URL)[0]["target"],
            json!({ "backend": "api", "environment": "pr-1" })
        );
        let refused = request_for(&platform, &fs, None).await;
        assert_eq!(refusal(refused).0, ErrorCode::EnvironmentMismatch);

        let gone = targeted(&platform, EnvironmentSelector::preview("pr-gone"))
            .build()
            .unwrap();
        assert_eq!(
            gone.ready().await.unwrap_err().code(),
            ErrorCode::EnvironmentUnknown
        );
    }

    #[tokio::test]
    async fn a_preview_is_selected_by_its_name_slug_or_id() {
        // A real slug is random, so it is never the name a builder knows.
        let platform = Platform::new();
        platform.add_preview("env_1", "7f3k9x-pr-42-acme", Some("feature/search"));
        platform.add_preview("env_2", "2b8d1c-pr-43-acme", None);
        platform.update_config(|config| config["environments"][1]["name"] = json!("pr-42"));
        for name in ["pr-42", "7f3k9x-pr-42-acme", "env_1"] {
            let selector = EnvironmentSelector::preview(name);
            for builder in [
                targeted(&platform, selector.clone()),
                platform.client_builder().environment(selector),
            ] {
                let fs = builder.build().unwrap();
                fs.ready().await.unwrap();
                request_for(&platform, &fs, Some("env_1")).await.unwrap();
                for other in [None, Some("env_2")] {
                    let refused = request_for(&platform, &fs, other).await;
                    assert_eq!(refusal(refused).0, ErrorCode::EnvironmentMismatch, "{name}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_name_that_fits_two_previews_selects_neither() {
        // One preview's name is the other's slug.
        let platform = with_two_previews();
        platform.update_config(|config| config["environments"][1]["name"] = json!("pr-2"));
        let mismatch = (401, json!({ "error": "environment_mismatch" }));
        let select = |name| {
            platform
                .client_builder()
                .environment(EnvironmentSelector::preview(name))
                .build()
                .unwrap()
        };
        let ambiguous = select("pr-2");
        for id in ["env_a", "env_b"] {
            let refused = request_for(&platform, &ambiguous, Some(id)).await;
            assert_eq!(refusal(refused).0, ErrorCode::EnvironmentMismatch, "{id}");
        }
        let delivered = Some(("env_b", "pr-2", "feature/b"));
        assert_eq!(
            webhook_for(&platform, &ambiguous, delivered).await,
            mismatch
        );

        // A name that fits only one still selects it.
        let exact = select("env_b");
        request_for(&platform, &exact, Some("env_b")).await.unwrap();
        assert_eq!(webhook_for(&platform, &exact, delivered).await.0, 200);

        // With a backend named, the platform resolved the name.
        let targeted = targeted(&platform, EnvironmentSelector::preview("env_b"))
            .build()
            .unwrap();
        request_for(&platform, &targeted, Some("env_b"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_preview_created_later_can_make_a_name_ambiguous() {
        let platform = Platform::new();
        platform.add_preview("env_a", "pr-1", None);
        let fs = platform
            .client_builder()
            .environment(EnvironmentSelector::preview("pr-1"))
            .build()
            .unwrap();
        request_for(&platform, &fs, Some("env_a")).await.unwrap();
        platform.add_preview("env_b", "7f3k9x", None);
        platform.update_config(|config| config["environments"][2]["name"] = json!("pr-1"));
        let refused = request_for(&platform, &fs, Some("env_b")).await;
        assert_eq!(refusal(refused).0, ErrorCode::EnvironmentMismatch);
    }

    #[tokio::test]
    async fn a_client_with_no_target_asks_for_none() {
        let platform = Platform::new();
        let recorder = Recorder::new(&platform);
        let fs = platform
            .client_builder()
            .environment(EnvironmentSelector::production())
            .http_client(Arc::clone(&recorder))
            .build()
            .unwrap();
        fs.ready().await.unwrap();
        let sent = &recorder.bodies(BOOTSTRAP_URL)[0];
        assert!(sent.get("target").is_none(), "{sent}");
    }

    #[test]
    fn a_target_that_is_not_exact_is_refused_at_startup() {
        let platform = Platform::new();
        let refused = |builder: ClientBuilder| builder.build().unwrap_err().code();
        for backend in ["", " api", "api ", "*", "all", "ALL"] {
            let builder = targeted(&platform, EnvironmentSelector::production()).backend(backend);
            assert_eq!(
                refused(builder),
                ErrorCode::InvalidConfiguration,
                "{backend:?}"
            );
        }
        for preview in ["", " pr-1", "*", "all", "production", "Non-Production"] {
            for builder in [
                targeted(&platform, EnvironmentSelector::preview(preview)),
                platform
                    .client_builder()
                    .environment(EnvironmentSelector::preview(preview)),
            ] {
                assert_eq!(
                    refused(builder),
                    ErrorCode::InvalidConfiguration,
                    "{preview:?}"
                );
            }
        }
        assert_eq!(
            refused(platform.client_builder().backend("api")),
            ErrorCode::InvalidConfiguration,
            "a backend with no environment"
        );
        for roots in [
            Vec::new(),
            vec![PlatformRoot::new("root", "short")],
            vec![PlatformRoot::new("", "A".repeat(43))],
        ] {
            assert_eq!(
                refused(platform.client_builder().trusted_roots(roots)),
                ErrorCode::InvalidConfiguration
            );
        }
    }

    #[tokio::test]
    async fn a_refresh_cannot_turn_a_client_into_another_deployment() {
        let changes: [fn(&mut Value); 4] = [
            |config| config["business"]["id"] = json!("biz_other"),
            |config| config["backend"]["id"] = json!("be_other"),
            |config| config["environment"]["epoch"] = json!(2),
            |config| {
                config["environments"][0] = json!({
                    "id": "env_x", "slug": "production", "name": "x", "kind": "preview", "branch": "x",
                });
            },
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let platform = Platform::new();
            let clock = TestClock::new();
            let mut builder = targeted(&platform, EnvironmentSelector::production());
            builder.clock = Some(clock.clock());
            let fs = builder.build().unwrap();
            let signed = || member(&platform, Method::GET, "/").at(clock.now());
            let verify = |request: testing::SignedRequest| {
                let headers = request.sign();
                let fs = fs.clone();
                async move { check(&fs, &headers, Method::GET, "/", b"").await }
            };
            verify(signed()).await.unwrap();

            let mut original = Value::Null;
            platform.update_config(|config| {
                original = config.clone();
                change(config);
            });
            // An unknown route asks for the configuration again, and the
            // answer is for another deployment.
            let error = verify(signed().route("route_new")).await.unwrap_err();
            assert_eq!(
                error.code(),
                ErrorCode::EnvironmentMismatch,
                "change {index}"
            );
            assert!(
                error.message().contains("restart the process"),
                "change {index}: {error}"
            );
            assert_eq!(calls(&platform, BOOTSTRAP), 2);
            // Nothing is served, though the good configuration is not due.
            for hours in [0, 2] {
                clock.advance(hours * 60 * 60);
                assert_eq!(
                    refusal(verify(signed()).await).0,
                    ErrorCode::EnvironmentMismatch,
                    "change {index}"
                );
            }
            // The wrong answer was never stored, so the right one is accepted.
            platform.update_config(|config| *config = original);
            verify(signed()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn late_usage_goes_to_the_address_the_request_was_signed_with() {
        const ELSEWHERE: &str = "https://edge.example.test/_fs/usage/reports";
        let platform = Platform::new();
        let recorder = Recorder::new(&platform);
        let fs = platform
            .client_builder()
            .http_client(Arc::clone(&recorder))
            .build()
            .unwrap();
        let headers = member(&platform, Method::GET, "/")
            .report_url(ELSEWHERE)
            .environment_epoch(7)
            .sign();
        let verified = check(&fs, &headers, Method::GET, "/", b"").await.unwrap();
        assert_eq!(verified.report_url(), ELSEWHERE);
        assert_eq!(verified.environment_epoch(), 7);
        verified
            .report(Usage::meter("calls").value("calls", 1))
            .await
            .unwrap();
        let sent = recorder.bodies(ELSEWHERE);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["requestId"], verified.request_id());
        assert_eq!(platform.reports().len(), 1);
    }

    #[tokio::test]
    async fn dropping_a_background_report_does_not_cancel_it() {
        let platform = Platform::new();
        platform.set_latency(Duration::from_millis(30));
        let recorder = Recorder::new(&platform);
        let fs = platform
            .client_builder()
            .http_client(Arc::clone(&recorder))
            .build()
            .unwrap();
        const ADDRESS: &str = "https://edge.example.test/_fs/usage/background";
        let usage = BackgroundUsage {
            source: "job".to_owned(),
            subscriber_id: "org_1".to_owned(),
            report_url: ADDRESS.to_owned(),
            event_id: "job-1".to_owned(),
            occurred_at: SystemTime::now(),
            usage: Usage::meter("tokens").value("tokens", 1),
        };
        let hung_up =
            tokio::time::timeout(Duration::from_millis(5), fs.report_background_usage(usage)).await;
        assert!(hung_up.is_err());
        fs.shutdown().await;
        assert_eq!(recorder.bodies(ADDRESS)[0]["eventId"], "job-1");
    }

    #[tokio::test]
    async fn a_refusal_is_logged_by_code_and_message_only() {
        let platform = Platform::new();
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&warnings);
        let fs = platform
            .client_builder()
            .on_warning(move |message| lock(&sink).push(message.to_owned()))
            .build()
            .unwrap();
        let headers = member(&platform, Method::GET, "/")
            .secret_key(OTHER_SECRET_KEY)
            .sign();
        let error = check(&fs, &headers, Method::GET, "/", b"")
            .await
            .unwrap_err();
        integration::log_refusal(&fs, &error);
        let logged = lock(&warnings).join("\n");
        assert_eq!(
            logged,
            format!(
                "[farthershore] request rejected (unknown_key_id): {}",
                error.message()
            )
        );
        for value in headers.values() {
            let value = value.to_str().unwrap();
            assert!(value.len() < 8 || !logged.contains(value), "{value}");
        }
    }
}

/// The served routes, compared with the declared ones.
mod served_routes {
    use super::*;

    const WIDGETS: [(Method, &str); 2] = [
        (Method::POST, "/v1/widgets"),
        (Method::GET, "/v1/widgets/:id"),
    ];

    /// The hash of [`WIDGETS`], taken from what a client reports for them.
    async fn surface_hash() -> String {
        let platform = Platform::new();
        let recorder = Recorder::new(&platform);
        let fs = recorded(&platform, &recorder);
        fs.ready_with_routes(WIDGETS).await.unwrap();
        recorder.bodies(DRIFT_URL)[0]["reflectedSurfaceHash"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn recorded(platform: &Platform, recorder: &Arc<Recorder>) -> Client {
        platform
            .client_builder()
            .http_client(Arc::clone(recorder))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn an_app_that_serves_what_is_declared_is_in_sync() {
        let hash = surface_hash().await;
        let platform = Platform::new();
        platform.update_config(|config| config["lock"]["surfaceHash"] = json!(hash));
        let recorder = Recorder::new(&platform);
        let fs = recorded(&platform, &recorder);
        let report = fs.ready_with_routes(WIDGETS).await.unwrap();
        assert!(report.in_sync && !report.reported_drift);
        assert_eq!(report.confirmed_route_ids, Vec::<String>::new());
        assert_eq!(report.report_error, None);
        assert_eq!(platform.calls(), [BOOTSTRAP, HEALTH]);
        assert_eq!(recorder.bodies(HEALTH_URL)[0]["status"], "ready");
        assert!(fs.is_ready());
    }

    #[tokio::test]
    async fn a_difference_is_reported_and_pending_routes_are_confirmed() {
        let platform = Platform::new();
        platform.update_config(|config| {
            config["routes"] = json!([
                { "id": "r_1", "method": "post", "path": "/v1/widgets", "pending": true },
                { "id": "r_2", "method": "GET", "path": "/v1/widgets/{id}" },
                { "id": "r_3", "method": "GET", "path": "/v1/gone", "pending": true },
            ]);
            config["lock"]["lockVersion"] = json!(4);
        });
        let recorder = Recorder::new(&platform);
        let fs = recorded(&platform, &recorder);
        let report = fs.ready_with_routes(WIDGETS).await.unwrap();
        assert!(!report.in_sync && report.reported_drift);
        assert_eq!(report.confirmed_route_ids, ["r_1"]);
        assert_eq!(report.report_error, None);
        assert_eq!(platform.calls(), [BOOTSTRAP, HEALTH, DRIFT, HEALTH]);
        assert_eq!(
            recorder.bodies(HEALTH_URL)[0],
            json!({ "backendId": "be_test", "lockVersion": 4, "servedRouteIds": ["r_1"] })
        );
        assert_eq!(
            recorder.bodies(DRIFT_URL)[0],
            json!({
                "backendId": "be_test",
                "lockVersion": 4,
                "reflectedSurfaceHash": surface_hash().await,
                "routes": [
                    { "method": "POST", "path": "/v1/widgets" },
                    { "method": "GET", "path": "/v1/widgets/{id}" },
                ],
            })
        );
    }

    #[tokio::test]
    async fn a_report_the_platform_does_not_take_never_stops_startup() {
        let platform = Platform::new();
        platform.fail_next(DRIFT, 1, StatusCode::SERVICE_UNAVAILABLE);
        let fs = platform.client();
        let report = fs.ready_with_routes(WIDGETS).await.unwrap();
        assert!(!report.in_sync && !report.reported_drift);
        assert!(report.report_error.unwrap().contains("503"));
        assert!(fs.is_ready());
        assert_eq!(platform.calls(), [BOOTSTRAP, DRIFT, HEALTH]);

        let unavailable = Platform::new();
        unavailable.fail_next(BOOTSTRAP, 1, StatusCode::SERVICE_UNAVAILABLE);
        assert!(unavailable
            .client()
            .ready_with_routes(WIDGETS)
            .await
            .is_err());
    }
}

/// Builder code that panics while a webhook is received.
mod panicking_webhooks {
    use super::*;

    #[tokio::test]
    async fn a_panicking_handler_releases_its_claim_and_is_retried() {
        let platform = Platform::new();
        let store = Arc::new(LeaseStore::default());
        let boom = |_, _| async { panic!("the handler broke") };
        let webhooks = Webhooks::new()
            .store(SharedLease(Arc::clone(&store)))
            .on(WebhookEventType::PaymentFailed, boom)
            .on(WebhookEventType::PaymentSucceeded, |_, _| {
                panic!("the handler broke before its future");
                #[allow(unreachable_code)]
                std::future::ready(Ok(()))
            })
            .on_unknown(boom);
        let fs = platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap();
        *lock(&store.next) = Some(WebhookClaim::Fresh {
            token: "lease_1".into(),
        });
        for event in [
            WebhookEventType::PaymentFailed,
            WebhookEventType::PaymentSucceeded,
        ] {
            let delivery = platform.webhook(event, json!({})).id("evt_1").sign();
            assert_eq!(
                deliver(&fs, &delivery).await,
                (500, json!({ "error": "handler_error", "id": "evt_1" }))
            );
        }
        // An unknown event is always acknowledged.
        let newer = platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .unknown_type("invoice.finalized")
            .sign();
        assert_eq!(deliver(&fs, &newer).await.0, 200);
        let outcomes: Vec<_> = lock(&store.settled).iter().map(|entry| entry.2).collect();
        assert_eq!(
            outcomes,
            [
                WebhookSettlement::Release,
                WebhookSettlement::Release,
                WebhookSettlement::Processed
            ]
        );
    }

    #[tokio::test]
    async fn a_panicking_observer_does_not_change_the_answer() {
        let platform = Platform::new();
        let store = Arc::new(LeaseStore::default());
        *lock(&store.next) = Some(WebhookClaim::Processed);
        let webhooks = Webhooks::new()
            .store(SharedLease(Arc::clone(&store)))
            .on_rejected(|_| panic!("the observer broke"))
            .on_duplicate(|_, _| panic!("the observer broke"));
        let fs = platform
            .client_builder()
            .webhooks(webhooks)
            .build()
            .unwrap();
        let mut delivery = platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .sign();
        let (status, body) = deliver(&fs, &delivery).await;
        assert_eq!((status, body["kind"].as_str()), (200, Some("duplicate")));
        delivery.body.push(' ');
        assert_eq!(
            deliver(&fs, &delivery).await,
            (401, json!({ "error": "no_matching_signature" }))
        );
    }
}

/// A backend whose origin has a path: the gateway signs the path without it.
mod base_path {
    use super::*;

    fn under(platform: &Platform, base: &str) -> Client {
        platform.client_builder().base_path(base).build().unwrap()
    }

    #[tokio::test]
    async fn the_public_path_lacks_the_prefix() {
        let platform = Platform::new();
        for (base, path, want) in [
            ("/api", "/api/v1/widgets", "/v1/widgets"),
            ("/api", "/api/", "/"),
            ("/api", "/api", "/"),
            ("/api", "/v1/widgets", "/v1/widgets"),
            ("/api", "/apiary/v1", "/apiary/v1"),
            ("/api", "/api/api/v1", "/api/v1"),
            ("/api", "/v1/api/x", "/v1/api/x"),
            ("/compute/v1/api", "/compute/v1/api/v1/x", "/v1/x"),
        ] {
            assert_eq!(
                under(&platform, base).public_path(path),
                want,
                "{path} under {base}"
            );
        }
        assert_eq!(platform.client().public_path("/api/v1"), "/api/v1");
    }

    #[tokio::test]
    async fn what_is_not_a_path_is_refused_at_creation() {
        for base in [
            "",
            "/",
            "api",
            "/api/",
            "//api",
            "/a//b",
            "/api?x",
            "/api#x",
            "/api ",
            "/../api",
            "/api/.",
            "https://example.com/api",
            "/café",
            "/api\u{7f}",
            "/a\u{0}b",
        ] {
            let error = Platform::new()
                .client_builder()
                .base_path(base)
                .build()
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidConfiguration, "{base:?}");
        }
        let _ = under(&Platform::new(), "/.internal/api");
    }

    #[tokio::test]
    async fn a_request_verifies_and_reports_usage_for_the_public_path() {
        let platform = Platform::new();
        let fs = under(&platform, "/api");
        for arrived in ["/api/v1/widgets", "/v1/widgets"] {
            let headers = member(&platform, Method::POST, "/v1/widgets").sign();
            let lane = ResponseLane::new();
            let body = IncomingBody::Bytes(b"");
            let context = check_with(
                &fs,
                &headers,
                Method::POST,
                arrived,
                body,
                Some(lane.clone()),
            )
            .await
            .unwrap();
            context
                .report(Usage::meter("widgets").value("widgets", 1))
                .await
                .unwrap();
            let sent = lane.close();
            let (_, payload) = sent
                .iter()
                .find(|(name, _)| name == "x-fs-metering")
                .unwrap();
            let report: Value = serde_json::from_slice(payload.as_bytes()).unwrap();
            assert_eq!(report["path"], "/v1/widgets");
        }

        let headers = member(&platform, Method::GET, "/v1/widgets").sign();
        let unnamed = platform.client();
        let refused = check(&unnamed, &headers, Method::GET, "/api/v1/widgets", b"").await;
        assert_eq!(refusal(refused), (ErrorCode::BadSignature, 401));
    }

    #[tokio::test]
    async fn a_name_outside_ascii_is_written_as_in_the_url() {
        let platform = Platform::new();
        let refused = platform.client_builder().base_path("/café").build();
        let message = refused.unwrap_err().message().to_owned();
        assert!(message.contains("percent-encoded"), "{message}");

        let fs = under(&platform, "/caf%C3%A9");
        let headers = member(&platform, Method::GET, "/v1/widgets").sign();
        check(&fs, &headers, Method::GET, "/caf%C3%A9/v1/widgets", b"")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn routes_are_compared_without_it() {
        let platform = Platform::new();
        platform.update_config(|config| {
            config["routes"] = json!([
                { "id": "r_1", "method": "POST", "path": "/v1/widgets", "pending": true },
            ]);
        });
        let report = under(&platform, "/api")
            .ready_with_routes([(Method::POST, "/api/v1/widgets")])
            .await
            .unwrap();
        assert_eq!(report.confirmed_route_ids, ["r_1"]);
    }
}

/// A platform that stops answering properly while a client is running.
mod outage {
    use super::*;
    use tokio::time::Instant;

    const REFRESH_AFTER: u64 = 3600;
    const SHORT_WAIT: Duration = Duration::from_secs(2);
    const LONG_WAIT: Duration = Duration::from_secs(10);

    #[derive(Clone, Copy, Debug)]
    enum Answer {
        Good,
        Slow(Duration),
        SlowStatus(Duration, StatusCode),
        Hangs,
        Unreachable,
        ClientPanics,
        Body(&'static str),
        Status(StatusCode),
    }

    fn empty(status: StatusCode) -> http::Response<Bytes> {
        let mut response = http::Response::new(Bytes::new());
        *response.status_mut() = status;
        response
    }

    /// The test platform, with its answer to a configuration load replaced.
    struct Unreliable {
        platform: Platform,
        answer: Arc<Mutex<Answer>>,
        loads: Arc<AtomicUsize>,
    }

    impl HttpClient for Unreliable {
        fn send(
            &self,
            request: http::Request<Bytes>,
        ) -> BoxFuture<'_, Result<http::Response<Bytes>, BoxError>> {
            if *request.uri() != *BOOTSTRAP_URL {
                return self.platform.send(request);
            }
            self.loads.fetch_add(1, Ordering::SeqCst);
            let answer = *lock(&self.answer);
            Box::pin(async move {
                match answer {
                    Answer::Good => {}
                    Answer::Slow(wait) => tokio::time::sleep(wait).await,
                    Answer::Hangs => std::future::pending().await,
                    Answer::Unreachable => return Err("connection refused".into()),
                    Answer::ClientPanics => panic!("the HTTP client broke"),
                    Answer::Body(body) => return Ok(http::Response::new(body.into())),
                    Answer::Status(status) => return Ok(empty(status)),
                    Answer::SlowStatus(wait, status) => {
                        tokio::time::sleep(wait).await;
                        return Ok(empty(status));
                    }
                }
                self.platform.send(request).await
            })
        }
    }

    /// Tokio's time is paused in these tests, so a wait takes no real time
    /// and is measured exactly.
    struct Outage {
        platform: Platform,
        fs: Client,
        clock: TestClock,
        answer: Arc<Mutex<Answer>>,
        loads: Arc<AtomicUsize>,
    }

    impl Outage {
        /// A client whose configuration has not been loaded.
        fn cold(answer: Answer) -> Self {
            let platform = Platform::new();
            platform.update_config(|config| config["refreshAfterSeconds"] = json!(REFRESH_AFTER));
            let clock = TestClock::new();
            let answer = Arc::new(Mutex::new(answer));
            let loads = Arc::new(AtomicUsize::new(0));
            let mut builder = platform.client_builder().http_client(Unreliable {
                platform: platform.clone(),
                answer: Arc::clone(&answer),
                loads: Arc::clone(&loads),
            });
            builder.clock = Some(clock.clock());
            Self {
                platform,
                fs: builder.build().unwrap(),
                clock,
                answer,
                loads,
            }
        }

        /// A client whose configuration is loaded and not due for a refresh.
        async fn warm(answer: Answer) -> Self {
            let outage = Self::cold(Answer::Good);
            outage.request().await.unwrap();
            *lock(&outage.answer) = answer;
            outage
        }

        /// A client whose configuration is due for a refresh.
        async fn due(answer: Answer) -> Self {
            let outage = Self::warm(answer).await;
            outage.pass(REFRESH_AFTER).await;
            outage
        }

        async fn pass(&self, seconds: u64) {
            self.clock.advance(seconds);
            tokio::time::sleep(Duration::from_secs(seconds)).await;
        }

        async fn send(&self, request: testing::SignedRequest) -> Result<Context, Error> {
            let headers = request.at(self.clock.now()).sign();
            check(&self.fs, &headers, Method::GET, "/", b"").await
        }

        async fn request(&self) -> Result<Context, Error> {
            self.send(member(&self.platform, Method::GET, "/")).await
        }

        async fn unknown_route(&self, id: &str) -> Result<Context, Error> {
            self.send(member(&self.platform, Method::GET, "/").route(id))
                .await
        }

        async fn newer_policy(&self, version: &str) -> Result<Context, Error> {
            self.send(member(&self.platform, Method::GET, "/").policy_version(version))
                .await
        }

        fn loads(&self) -> usize {
            self.loads.load(Ordering::SeqCst)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hanging_platform_costs_one_request_two_seconds() {
        let outage = Outage::due(Answer::Hangs).await;
        let start = Instant::now();
        outage.request().await.unwrap();
        assert_eq!((start.elapsed(), outage.loads()), (SHORT_WAIT, 2));

        for wait in [0, 29] {
            outage.pass(wait).await;
            let start = Instant::now();
            outage.request().await.unwrap();
            assert_eq!((start.elapsed(), outage.loads()), (Duration::ZERO, 2));
        }

        outage.pass(1).await;
        let start = Instant::now();
        outage.request().await.unwrap();
        assert_eq!((start.elapsed(), outage.loads()), (SHORT_WAIT, 3));

        // Past the grace nothing is left to serve, so a load gets its full
        // deadline again.
        outage.pass(270).await;
        let start = Instant::now();
        let refused = outage.request().await;
        assert_eq!(refusal(refused).0, ErrorCode::JwksUnavailable);
        assert_eq!((start.elapsed(), outage.loads()), (LONG_WAIT, 4));

        *lock(&outage.answer) = Answer::Good;
        outage.request().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_load_gets_ten_seconds() {
        let outage = Outage::cold(Answer::Hangs);
        let start = Instant::now();
        let refused = outage.request().await;
        assert_eq!(refusal(refused).0, ErrorCode::JwksUnavailable);
        assert_eq!(start.elapsed(), LONG_WAIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_refresh_falls_back_whatever_the_failure() {
        for answer in [
            Answer::Unreachable,
            Answer::ClientPanics,
            Answer::Status(StatusCode::BAD_GATEWAY),
            Answer::Status(StatusCode::NOT_FOUND),
            Answer::Body("<html>maintenance</html>"),
            Answer::Body(r#"{"business":{"id":"biz_"#),
            Answer::Body("{}"),
            Answer::Body(""),
        ] {
            let outage = Outage::due(answer).await;
            for _ in 0..2 {
                let served = outage.request().await;
                assert!(served.is_ok(), "{answer:?}: {:?}", served.err());
                assert_eq!(outage.loads(), 2, "{answer:?}");
            }
            outage.pass(301).await;
            let refused = outage.request().await;
            assert_eq!(
                refusal(refused).0,
                ErrorCode::JwksUnavailable,
                "{answer:?} past the grace"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_key_never_falls_back() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let outage = Outage::due(Answer::Status(status)).await;
            for loads in [2, 3] {
                let refused = outage.request().await;
                assert_eq!(refusal(refused).0, ErrorCode::InvalidToken);
                assert_eq!(outage.loads(), loads, "a decision is not paused");
            }
            *lock(&outage.answer) = Answer::Unreachable;
            let refused = outage.request().await;
            assert_eq!(
                refusal(refused).0,
                ErrorCode::JwksUnavailable,
                "an outage does not undo the decision"
            );
            *lock(&outage.answer) = Answer::Good;
            outage.request().await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_rejected_by_any_load_stops_everything_until_one_succeeds() {
        let outage = Outage::warm(Answer::Status(StatusCode::UNAUTHORIZED)).await;
        let forced = outage.unknown_route("route_new").await;
        assert_eq!(refusal(forced).0, ErrorCode::InvalidToken);
        // The configuration is still fresh, and no longer served.
        assert_eq!(
            refusal(outage.request().await).0,
            ErrorCode::InvalidToken,
            "after a forced load"
        );
        let delivery = outage
            .platform
            .webhook(WebhookEventType::SubscriptionCreated, json!({}))
            .sign();
        assert_eq!(
            deliver(&outage.fs, &delivery).await,
            (401, json!({ "error": "invalid_token" }))
        );
        *lock(&outage.answer) = Answer::Unreachable;
        assert_eq!(
            refusal(outage.request().await).0,
            ErrorCode::JwksUnavailable
        );

        *lock(&outage.answer) = Answer::Good;
        outage.request().await.unwrap();
        let loads = outage.loads();
        outage.request().await.unwrap();
        assert_eq!(outage.loads(), loads, "served from the cache again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejection_that_comes_after_the_short_wait_still_counts() {
        let late = Answer::SlowStatus(Duration::from_secs(5), StatusCode::FORBIDDEN);
        let outage = Outage::due(late).await;
        outage.request().await.unwrap();
        *lock(&outage.answer) = Answer::Status(StatusCode::FORBIDDEN);
        outage.pass(5).await;
        // Inside the pause, which a decision ends.
        assert_eq!(refusal(outage.request().await).0, ErrorCode::InvalidToken);
        assert_eq!(outage.loads(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_policy_version_waits_two_seconds_and_is_served() {
        let outage = Outage::warm(Answer::Hangs).await;
        let start = Instant::now();
        outage.newer_policy("pv_2").await.unwrap();
        assert_eq!((start.elapsed(), outage.loads()), (SHORT_WAIT, 2));

        // A due refresh that has just used up the wait is not followed by
        // another one.
        let outage = Outage::due(Answer::Hangs).await;
        let start = Instant::now();
        outage.newer_policy("pv_2").await.unwrap();
        assert_eq!((start.elapsed(), outage.loads()), (SHORT_WAIT, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_answer_ends_the_pause() {
        let outage = Outage::due(Answer::Slow(Duration::from_secs(5))).await;
        outage.request().await.unwrap();
        outage.pass(5).await;
        outage.newer_policy("pv_2").await.unwrap();
        assert_eq!(outage.loads(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_policy_version_does_not_hide_a_decision() {
        let outage = Outage::warm(Answer::Status(StatusCode::UNAUTHORIZED)).await;
        let refused = outage.newer_policy("pv_2").await;
        assert_eq!(refusal(refused).0, ErrorCode::InvalidToken);

        let outage = Outage::warm(Answer::Good).await;
        outage
            .platform
            .update_config(|config| config["backend"]["id"] = json!("be_other"));
        for _ in 0..2 {
            let refused = outage.newer_policy("pv_2").await;
            assert_eq!(refusal(refused).0, ErrorCode::EnvironmentMismatch);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_route_that_joins_an_earlier_load_still_gets_ten_seconds() {
        let outage = Outage::due(Answer::Hangs).await;
        let due = outage.request();
        let forced = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let start = Instant::now();
            let refused = outage.fs.shared.config.refresh().await;
            (start.elapsed(), refused.is_ok(), outage.loads())
        };
        let (served, forced) = tokio::join!(due, forced);
        served.unwrap();
        assert_eq!(forced, (LONG_WAIT, true, 3));

        // The platform is back before the one it joined has given up.
        let outage = Outage::due(Answer::Hangs).await;
        outage.request().await.unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        *lock(&outage.answer) = Answer::Good;
        outage.platform.update_config(|config| {
            let routes = config["routes"].as_array_mut().unwrap();
            routes.push(json!({ "id": "route_new" }));
        });
        outage.unknown_route("route_new").await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_route_ignores_the_pause_and_waits_longer() {
        let outage = Outage::due(Answer::Hangs).await;
        outage.request().await.unwrap();
        outage.pass(10).await;
        assert_eq!(outage.loads(), 2);

        let start = Instant::now();
        let refused = outage.unknown_route("route_new").await;
        assert_eq!(refusal(refused).0, ErrorCode::RouteUnknown);
        assert_eq!((start.elapsed(), outage.loads()), (LONG_WAIT, 3));
        // Its own limiter still holds.
        let refused = outage.unknown_route("route_new").await;
        assert_eq!(refusal(refused).0, ErrorCode::RouteUnknown);
        assert_eq!(outage.loads(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_due_refresh_waits_two_seconds_for_a_load_another_request_forced() {
        let outage = Outage::due(Answer::Hangs).await;
        *lock(&outage.answer) = Answer::Good;
        outage.request().await.unwrap();
        *lock(&outage.answer) = Answer::Hangs;
        let forced = outage.unknown_route("route_new");
        let due = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            outage.clock.advance(REFRESH_AFTER);
            let start = Instant::now();
            outage.request().await.unwrap();
            start.elapsed()
        };
        let (refused, waited) = tokio::join!(forced, due);
        assert_eq!(refusal(refused).0, ErrorCode::RouteUnknown);
        assert_eq!((waited, outage.loads()), (SHORT_WAIT, 3));
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_requests_share_the_one_failed_refresh() {
        let outage = Outage::due(Answer::Hangs).await;
        let start = Instant::now();
        let (a, b, c) = tokio::join!(outage.request(), outage.request(), outage.request());
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert_eq!((start.elapsed(), outage.loads()), (SHORT_WAIT, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_leaves_still_starts_the_pause() {
        let outage = Outage::due(Answer::Hangs).await;
        let hung_up = tokio::time::timeout(Duration::from_millis(500), outage.request()).await;
        assert!(hung_up.is_err());
        outage.pass(2).await;
        let start = Instant::now();
        outage.request().await.unwrap();
        assert_eq!((start.elapsed(), outage.loads()), (Duration::ZERO, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_slower_than_the_short_wait_is_still_used() {
        let outage = Outage::due(Answer::Slow(Duration::from_secs(5))).await;
        let start = Instant::now();
        outage.request().await.unwrap();
        assert_eq!(start.elapsed(), SHORT_WAIT);
        outage.pass(5).await;
        // Long past the grace of the first configuration.
        *lock(&outage.answer) = Answer::Unreachable;
        outage.pass(REFRESH_AFTER - 10).await;
        outage.request().await.unwrap();
        assert_eq!(outage.loads(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_webhook_is_received_during_an_outage() {
        // The receiver checks a delivery's time on the system clock.
        let outage = Outage::due(Answer::Hangs).await;
        let delivery = outage
            .platform
            .webhook(WebhookEventType::SubscriptionCreated, json!({}))
            .sign();
        let start = Instant::now();
        assert_eq!(deliver(&outage.fs, &delivery).await.0, 200);
        assert_eq!(start.elapsed(), SHORT_WAIT);
    }
}

/// A builder's own code failing on a webhook leaves a warning behind.
mod webhook_failures {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fault {
        None,
        Error,
        Panic,
    }

    impl Fault {
        fn act(self) -> Result<(), BoxError> {
            match self {
                Self::None => Ok(()),
                Self::Error => Err("disk full".into()),
                Self::Panic => panic!("disk full"),
            }
        }
    }

    struct FaultyStore {
        claim: Fault,
        settle: Fault,
    }

    impl WebhookStore for FaultyStore {
        fn claim<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<WebhookClaim, BoxError>> {
            Box::pin(async {
                self.claim.act()?;
                Ok(WebhookClaim::Fresh {
                    token: "lease_1".into(),
                })
            })
        }

        fn settle<'a>(
            &'a self,
            _id: &'a str,
            _token: &'a str,
            _outcome: WebhookSettlement,
        ) -> BoxFuture<'a, Result<(), BoxError>> {
            Box::pin(async { self.settle.act() })
        }
    }

    fn webhooks(claim: Fault, settle: Fault, handler: Fault) -> Webhooks {
        Webhooks::new()
            .store(FaultyStore { claim, settle })
            .on(WebhookEventType::PaymentFailed, move |_, _| async move {
                handler.act()
            })
            .on_unknown(move |_, _| async move { handler.act() })
    }

    fn warned(webhooks: Webhooks, platform: &Platform) -> (Client, Arc<Mutex<Vec<String>>>) {
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&warnings);
        let fs = platform
            .client_builder()
            .webhooks(webhooks)
            .on_warning(move |message| lock(&sink).push(message.to_owned()))
            .build()
            .unwrap();
        (fs, warnings)
    }

    #[tokio::test]
    async fn each_failure_is_logged_once_with_the_delivery_and_the_error() {
        const NONE: Fault = Fault::None;
        for fault in [Fault::Error, Fault::Panic] {
            for (claim, settle, handler, status, step) in [
                (fault, NONE, NONE, 503, "store claim"),
                (NONE, fault, NONE, 200, "store settle"),
                (NONE, NONE, fault, 500, "handler"),
            ] {
                let platform = Platform::new();
                let (fs, warnings) = warned(webhooks(claim, settle, handler), &platform);
                let delivery = platform
                    .webhook(
                        WebhookEventType::PaymentFailed,
                        json!({ "reason": "body-text" }),
                    )
                    .id("evt_1")
                    .sign();
                assert_eq!(deliver(&fs, &delivery).await.0, status, "{step} {fault:?}");
                let logged = lock(&warnings).clone();
                assert_eq!(logged.len(), 1, "{step} {fault:?}: {logged:?}");
                for part in [step, "evt_1", "payment.failed", "disk full"] {
                    assert!(logged[0].contains(part), "{part}: {logged:?}");
                }
                assert!(!logged[0].contains(testing::SECRET_KEY));
                assert!(!logged[0].contains("body-text"), "{logged:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_failing_unknown_event_handler_is_logged_and_acknowledged() {
        let platform = Platform::new();
        let (fs, warnings) = warned(webhooks(Fault::None, Fault::None, Fault::Error), &platform);
        let delivery = platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .unknown_type("invoice.finalized")
            .sign();
        assert_eq!(deliver(&fs, &delivery).await.0, 200);
        let logged = lock(&warnings).join("\n");
        assert!(logged.contains("invoice.finalized") && logged.contains("disk full"));
    }

    #[tokio::test]
    async fn nothing_is_logged_when_nothing_fails() {
        let platform = Platform::new();
        let (fs, warnings) = warned(webhooks(Fault::None, Fault::None, Fault::None), &platform);
        let delivery = platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .sign();
        assert_eq!(deliver(&fs, &delivery).await.0, 200);
        assert_eq!(*lock(&warnings), Vec::<String>::new());
    }

    /// An error that cannot even be printed.
    #[derive(Debug)]
    struct Unprintable;

    impl std::fmt::Display for Unprintable {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("no text")
        }
    }

    impl std::error::Error for Unprintable {}

    #[tokio::test]
    async fn an_error_that_panics_when_printed_does_not_change_the_answer() {
        let platform = Platform::new();
        let store = Arc::new(LeaseStore::default());
        *lock(&store.next) = Some(WebhookClaim::Fresh {
            token: "lease_1".into(),
        });
        let (fs, warnings) = warned(
            Webhooks::new()
                .store(SharedLease(Arc::clone(&store)))
                .on(WebhookEventType::PaymentFailed, |_, _| async {
                    Err(Unprintable.into())
                }),
            &platform,
        );
        let delivery = platform
            .webhook(WebhookEventType::PaymentFailed, json!({}))
            .id("evt_1")
            .sign();
        assert_eq!(
            deliver(&fs, &delivery).await,
            (500, json!({ "error": "handler_error", "id": "evt_1" }))
        );
        assert_eq!(lock(&store.settled)[0].2, WebhookSettlement::Release);
        assert_eq!(lock(&warnings).len(), 1);
    }
}
