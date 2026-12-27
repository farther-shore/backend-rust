//! Holds the SDK's constants to the vocabulary every Farther Shore backend
//! SDK shares. `tests/data/vocabulary.json` is a copy of
//! `packages/backend/conformance/vocabulary.json`, kept current by
//! `scripts/sync-rust-sdk-testdata.mjs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use farthershore_backend::webhooks::{
    WebhookClaim, WebhookEventType, WebhookOutcome, WebhookVerifyError,
};
use farthershore_backend::{
    BackgroundUsageStopReason, CredentialKind, EnvironmentKind, ErrorCode, MemberVia, ReplayMode,
    SignatureRefusalReason, SubjectKind, Transport, SECRET_KEY_ENV, WEBHOOK_PATH,
};
use serde_json::Value;

fn vocabulary() -> Value {
    let text = include_str!("data/vocabulary.json");
    serde_json::from_str(text).unwrap()
}

/// A set's values from the vocabulary file, sorted.
fn values_of(vocabulary: &Value, set: &str) -> BTreeSet<String> {
    vocabulary["valueSets"][set]["values"]
        .as_object()
        .unwrap_or_else(|| panic!("the vocabulary has no set {set}"))
        .values()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect()
}

/// A set's members' wire values, sorted; a value defined twice fails.
fn names<T: Copy>(all: &[T], as_str: fn(T) -> &'static str) -> BTreeSet<String> {
    let values: BTreeSet<String> = all
        .iter()
        .map(|member| as_str(*member).to_owned())
        .collect();
    assert_eq!(values.len(), all.len(), "a value is defined twice");
    values
}

#[test]
fn every_value_set_has_exactly_the_shared_members() {
    let vocabulary = vocabulary();
    let claims = [
        WebhookClaim::Fresh {
            token: String::new(),
        },
        WebhookClaim::InFlight,
        WebhookClaim::Processed,
        WebhookClaim::Saturated,
    ];
    let sets: BTreeMap<&str, BTreeSet<String>> = [
        ("Transport", names(Transport::ALL, Transport::as_str)),
        (
            "BackgroundUsageStopReason",
            names(
                BackgroundUsageStopReason::ALL,
                BackgroundUsageStopReason::as_str,
            ),
        ),
        ("SubjectKind", names(SubjectKind::ALL, SubjectKind::as_str)),
        ("MemberVia", names(MemberVia::ALL, MemberVia::as_str)),
        (
            "CredentialKind",
            names(CredentialKind::ALL, CredentialKind::as_str),
        ),
        (
            "EnvironmentKind",
            names(EnvironmentKind::ALL, EnvironmentKind::as_str),
        ),
        ("ReplayMode", names(ReplayMode::ALL, ReplayMode::as_str)),
        (
            "SignatureRefusalReason",
            names(SignatureRefusalReason::ALL, SignatureRefusalReason::as_str),
        ),
        (
            "WebhookClaimState",
            claims
                .iter()
                .map(|claim| claim.as_str().to_owned())
                .collect(),
        ),
        (
            "WebhookVerificationReason",
            names(WebhookVerifyError::ALL, WebhookVerifyError::as_str),
        ),
        (
            "WebhookOutcome",
            names(WebhookOutcome::ALL, WebhookOutcome::as_str),
        ),
        (
            "WebhookEventType",
            names(WebhookEventType::ALL, WebhookEventType::as_str),
        ),
    ]
    .into_iter()
    .collect();

    let shared: BTreeSet<&str> = vocabulary["valueSets"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let ours: BTreeSet<&str> = sets.keys().copied().collect();
    assert_eq!(
        shared, ours,
        "the SDK must define every shared value set, and only those"
    );
    for (set, members) in &sets {
        assert_eq!(
            *members,
            values_of(&vocabulary, set),
            "{set} differs from the shared vocabulary"
        );
    }
}

#[test]
fn every_error_code_exists_with_its_status() {
    let vocabulary = vocabulary();
    let mut shared = BTreeMap::new();
    for group in vocabulary["errorCodes"].as_object().unwrap().values() {
        for (code, status) in group["codes"].as_object().unwrap() {
            let status = status.as_u64().map(|status| u16::try_from(status).unwrap());
            shared.insert(code.clone(), status);
        }
    }
    let ours: BTreeMap<String, Option<u16>> = ErrorCode::ALL
        .iter()
        .map(|code| {
            (
                code.as_str().to_owned(),
                code.status().map(|status| status.as_u16()),
            )
        })
        .collect();
    assert_eq!(ours.len(), ErrorCode::ALL.len(), "a code is defined twice");
    assert_eq!(ours, shared);
    for code in ErrorCode::ALL {
        assert_eq!(ErrorCode::parse(code.as_str()), Some(*code));
    }
}

#[test]
fn the_environment_variable_and_webhook_path_match() {
    let vocabulary = vocabulary();
    assert_eq!(
        vocabulary["environmentVariables"]["SECRET_KEY"],
        SECRET_KEY_ENV
    );
    assert_eq!(vocabulary["paths"]["WEBHOOK"], WEBHOOK_PATH);
}

#[test]
fn the_readme_lists_every_error_code_with_its_status() {
    let readme = include_str!("../README.md");
    let rows: BTreeMap<String, (String, String)> = readme
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let code = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
            let variant = cells.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
            ErrorCode::parse(code)?;
            Some((
                code.to_owned(),
                (variant.to_owned(), (*cells.get(3)?).to_owned()),
            ))
        })
        .collect();
    for code in ErrorCode::ALL {
        let status = code
            .status()
            .map_or_else(|| "none".to_owned(), |status| status.as_u16().to_string());
        let expected = (format!("{code:?}"), status);
        assert_eq!(
            rows.get(code.as_str()),
            Some(&expected),
            "the README's Errors table is wrong for {code}"
        );
    }
}

#[test]
fn analytics_errors_match() {
    use farthershore_backend::{events::ProductEventErrorCode, ProductCostErrorCode};
    let vocabulary = vocabulary();
    for (name, ours) in [
        (
            "ProductEventErrorCode",
            names(ProductEventErrorCode::ALL, ProductEventErrorCode::as_str),
        ),
        (
            "ProductCostErrorCode",
            names(ProductCostErrorCode::ALL, ProductCostErrorCode::as_str),
        ),
    ] {
        let expected: BTreeSet<String> = vocabulary["analyticsErrorCodes"][name]["values"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ours, expected, "{name} differs from the shared inventory");
    }
}

#[test]
fn analytics_limits_match_shared_vocabulary() {
    use farthershore_backend::*;
    let expected = vocabulary();
    assert_eq!(
        expected["analyticsLimits"]["productEvents"],
        serde_json::json!({
            "inBandCount": PRODUCT_EVENT_IN_BAND_COUNT,
            "inBandBytes": PRODUCT_EVENT_IN_BAND_BYTES,
            "batchCount": PRODUCT_EVENT_BATCH_COUNT,
            "batchBytes": PRODUCT_EVENT_BATCH_BYTES,
            "nameChars": PRODUCT_EVENT_NAME_CHARS,
            "propertyKeyChars": PRODUCT_EVENT_PROPERTY_KEY_CHARS,
            "propertyStringChars": PRODUCT_EVENT_PROPERTY_STRING_CHARS,
            "propertiesBytes": PRODUCT_EVENT_PROPERTIES_BYTES,
        })
    );
    assert_eq!(
        expected["analyticsLimits"]["productCosts"],
        serde_json::json!({
            "inBandCount": PRODUCT_COST_IN_BAND_COUNT,
            "inBandBytes": PRODUCT_COST_IN_BAND_BYTES,
            "batchCount": PRODUCT_COST_BATCH_COUNT,
            "batchBytes": PRODUCT_COST_BATCH_BYTES,
            "categoryChars": PRODUCT_COST_CATEGORY_CHARS,
            "providerChars": PRODUCT_COST_PROVIDER_CHARS,
            "modelChars": PRODUCT_COST_MODEL_CHARS,
            "quantityKeyChars": PRODUCT_COST_QUANTITY_KEY_CHARS,
            "quantityCount": PRODUCT_COST_QUANTITY_COUNT,
            "requestIdChars": PRODUCT_COST_REQUEST_ID_CHARS,
        })
    );
}
