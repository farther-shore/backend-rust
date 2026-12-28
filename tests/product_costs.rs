//! Shared product-cost wire contract, exact signatures and pure helpers.
#![allow(clippy::unwrap_used, clippy::panic)]
use farthershore_backend::{costs, events, CostOptions, Quantities};
use serde_json::{json, Value};
#[path = "../src/analytics_json.rs"]
mod analytics_json;
fn vectors() -> Value {
    serde_json::from_str(include_str!("data/product-costs.json")).unwrap()
}
#[test]
fn all_cost_contract_cases_and_byte_boundaries() {
    for case in vectors()["cases"].as_array().unwrap() {
        let ok = match case["schema"].as_str().unwrap() {
            "inBand" => costs::validate(&case["input"]).is_ok(),
            "batch" => events::validate(&case["input"], true).is_ok(),
            "response" => events::validate_response(&case["input"]).is_ok(),
            other => panic!("unknown schema {other}"),
        };
        assert_eq!(ok, case["valid"], "{}", case["name"]);
        if let Some(bytes) = case["expectedBytes"].as_u64() {
            let size = if case["schema"] == "inBand" {
                analytics_json::compact(&case["input"]["costs"])
                    .unwrap()
                    .len()
            } else {
                analytics_json::compact(&case["input"]).unwrap().len()
            };
            assert_eq!(size as u64, bytes, "{}", case["name"]);
        }
    }
}
#[test]
fn all_cost_id_derivation_vectors() {
    for case in vectors()["idDerivation"].as_array().unwrap() {
        assert_eq!(
            costs::derive_product_cost_id(
                case["category"].as_str().unwrap(),
                case["dedupeKey"].as_str().unwrap()
            )
            .unwrap(),
            case["expectedId"]
        );
    }
}
#[test]
fn all_cost_amount_micros_vectors() {
    for case in vectors()["amountMicros"].as_array().unwrap() {
        assert_eq!(
            costs::cost_amount_micros(case["amount"].as_str().unwrap()).unwrap(),
            case["expectedMicros"]
        );
    }
    for invalid in [
        "",
        "00",
        "1.",
        "-1",
        "1e3",
        "0.0000001",
        "9007199254.740992",
        "99999999999999999999999999999999999999999",
    ] {
        assert!(costs::cost_amount_micros(invalid).is_err(), "{invalid}");
    }
}
#[test]
fn all_cost_pricing_basis_and_slots_vectors() {
    for case in vectors()["pricingBasis"].as_array().unwrap() {
        let quantities: Option<Quantities> = case["cost"]
            .get("quantities")
            .map(|v| serde_json::from_value(v.clone()).unwrap());
        assert_eq!(
            costs::cost_pricing_basis(case["cost"]["amount"].as_str(), quantities.as_ref()),
            case["basis"]
        );
        assert_eq!(
            costs::cost_quantity_slots(quantities.as_ref()),
            serde_json::from_value::<[Option<f64>; 4]>(case["slots"].clone()).unwrap()
        );
    }
}
#[test]
fn all_cost_signed_batch_vectors() {
    for case in vectors()["signedBatches"].as_array().unwrap() {
        let signed = events::sign_body(
            case["bodyUtf8"].as_str().unwrap(),
            case["secret"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(signed.body, case["bodyUtf8"]);
        assert_eq!(json!(signed.headers), case["expectedHeaders"]);
    }
}
#[test]
fn cost_batch_builder_presence_order_and_validation() {
    let input = events::ProductCostInput {
        category: "inference.tokens".into(),
        customer: "sub_1".into(),
        request_id: Some("request_1".into()),
        options: CostOptions::default()
            .quantity("input_tokens", 1.0)
            .dedupe_key("retry"),
    };
    let signed = events::sign(
        &[],
        events::SignOptions {
            costs: Some(&[input.clone(), input.clone()]),
            secret_key: "secret",
            now: Some(42),
        },
    )
    .unwrap();
    let value: Value = serde_json::from_str(&signed.body).unwrap();
    assert_eq!(value["costs"][0]["id"], value["costs"][1]["id"]);
    let id = costs::derive_product_cost_id("inference.tokens", "retry").unwrap();
    assert_eq!(signed.body, format!("{{\"eventsVersion\":1,\"events\":[],\"issuedAt\":42,\"costsVersion\":1,\"costs\":[{{\"id\":\"{id}\",\"category\":\"inference.tokens\",\"quantities\":{{\"input_tokens\":1}},\"customer\":\"sub_1\",\"requestId\":\"request_1\"}},{{\"id\":\"{id}\",\"category\":\"inference.tokens\",\"quantities\":{{\"input_tokens\":1}},\"customer\":\"sub_1\",\"requestId\":\"request_1\"}}]}}"));
    assert!(events::sign(
        &[],
        events::SignOptions {
            costs: Some(&vec![input.clone(); 500]),
            secret_key: "secret",
            now: Some(42)
        }
    )
    .is_ok());
    assert!(events::sign(
        &[],
        events::SignOptions {
            costs: Some(&vec![input; 501]),
            secret_key: "secret",
            now: Some(42)
        }
    )
    .is_err());
    assert!(!events::sign(
        &[],
        events::SignOptions {
            costs: None,
            secret_key: "secret",
            now: Some(42)
        }
    )
    .unwrap()
    .body
    .contains("costsVersion"));
    assert!(events::sign(
        &[],
        events::SignOptions {
            costs: Some(&[]),
            secret_key: "secret",
            now: Some(42)
        }
    )
    .unwrap()
    .body
    .contains("costsVersion"));
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn costs_only_and_mixed_batches_send_exact_bytes_and_parse_cost_results() {
    #[derive(Debug)]
    struct Http {
        batch: events::SignedBatch,
        response: Value,
    }
    impl farthershore_backend::HttpClient for Http {
        fn send(
            &self,
            request: http::Request<bytes::Bytes>,
        ) -> farthershore_backend::BoxFuture<
            '_,
            Result<http::Response<bytes::Bytes>, farthershore_backend::BoxError>,
        > {
            assert_eq!(request.uri(), "https://gateway.example/v1/events");
            assert_eq!(request.method(), "POST");
            assert_eq!(request.body().as_ref(), self.batch.body.as_bytes());
            for (key, value) in &self.batch.headers {
                assert_eq!(request.headers().get(key).unwrap().to_str().unwrap(), value);
            }
            Box::pin(async move {
                Ok(http::Response::builder()
                    .status(202)
                    .body(bytes::Bytes::from(self.response.to_string()))
                    .unwrap())
            })
        }
    }
    for inputs in [
        vec![],
        vec![events::ProductEventInput {
            name: "job.done".into(),
            customer: "sub_1".into(),
            properties: None,
            options: Default::default(),
        }],
    ] {
        let batch = events::sign(
            &inputs,
            events::SignOptions {
                costs: Some(&[events::ProductCostInput {
                    category: "a".into(),
                    customer: "sub_1".into(),
                    request_id: None,
                    options: CostOptions::default().amount("1.23", "EUR"),
                }]),
                secret_key: "secret",
                now: Some(42),
            },
        )
        .unwrap();
        let response = json!({"accepted":inputs.len(),"rejected":[],"quarantined":0,"costs":{"accepted":1,"rejected":[]}});
        let client = Http {
            batch: batch.clone(),
            response: response.clone(),
        };
        assert_eq!(
            events::send(
                &batch,
                "https://gateway.example/",
                &client,
                std::time::Duration::from_secs(1)
            )
            .await
            .map(|response| serde_json::to_value(response).unwrap())
            .unwrap(),
            response
        );
        let client = Http {
            batch: batch.clone(),
            response: json!({"accepted":0,"rejected":[],"quarantined":0,"costs":{"accepted":0,"rejected":[{"index":0,"code":"invalid_cost_amount","message":"Use an exact decimal"}]}}),
        };
        assert_eq!(
            events::send(
                &batch,
                "https://gateway.example",
                &client,
                std::time::Duration::from_secs(1)
            )
            .await
            .map(|response| serde_json::to_value(response).unwrap())
            .unwrap()["costs"]["rejected"][0]["code"],
            "invalid_cost_amount"
        );
    }
}

#[test]
fn mixed_batch_cost_failures_retain_the_cost_error_and_source() {
    use std::error::Error;
    let inputs = [events::ProductCostInput {
        category: "Invalid".into(),
        customer: "sub_1".into(),
        request_id: None,
        options: CostOptions::default().amount("1", "USD"),
    }];
    let error = events::sign(
        &[],
        events::SignOptions {
            secret_key: "secret",
            now: Some(42),
            costs: Some(&inputs),
        },
    )
    .unwrap_err();
    assert!(
        matches!(&error, events::BatchError::Cost(error) if error.code == costs::ProductCostErrorCode::InvalidCostCategory)
    );
    assert!(error.source().unwrap().is::<costs::ProductCostError>());
}

#[test]
fn mixed_builder_pins_signed_bytes() {
    let event = events::ProductEventInput {
        name: "job.done".into(),
        customer: "sub_1".into(),
        properties: None,
        options: events::TrackOptions::new().dedupe_key("retry"),
    };
    let cost = events::ProductCostInput {
        category: "inference.tokens".into(),
        customer: "sub_1".into(),
        request_id: None,
        options: CostOptions::default()
            .amount("1.23", "EUR")
            .dedupe_key("retry"),
    };
    let batch = events::sign(
        &[event],
        events::SignOptions {
            costs: Some(&[cost]),
            secret_key: "secret",
            now: Some(42),
        },
    )
    .unwrap();
    let event_id = events::derive_product_event_id("job.done", "retry").unwrap();
    let cost_id = costs::derive_product_cost_id("inference.tokens", "retry").unwrap();
    let body = format!(
        r#"{{"eventsVersion":1,"events":[{{"id":"{event_id}","name":"job.done","customer":"sub_1"}}],"issuedAt":42,"costsVersion":1,"costs":[{{"id":"{cost_id}","category":"inference.tokens","amount":"1.23","currency":"EUR","customer":"sub_1"}}]}}"#
    );
    assert_eq!(batch.body, body);
    assert_eq!(
        batch.headers,
        events::sign_body(&body, "secret").unwrap().headers
    );
}

#[test]
fn mixed_batches_preserve_all_optional_event_fields() {
    let input = events::ProductEventInput {
        name: "job.done".into(),
        customer: "sub_1".into(),
        properties: Some(serde_json::from_value(json!({"ok": true, "count": 1.5})).unwrap()),
        options: events::TrackOptions::default()
            .dedupe_key("retry")
            .at(std::time::UNIX_EPOCH + std::time::Duration::from_millis(123)),
    };
    let sign = |costs| {
        events::sign(
            std::slice::from_ref(&input),
            events::SignOptions {
                costs,
                secret_key: "secret",
                now: Some(42),
            },
        )
        .unwrap()
    };
    let events_only: Value = serde_json::from_str(&sign(None).body).unwrap();
    // Every optional cost field set, so a field the mixed builder drops fails here.
    let cost = events::ProductCostInput {
        category: "inference.tokens".into(),
        customer: "sub_1".into(),
        request_id: Some("req_1".into()),
        options: CostOptions::default()
            .provider("acme")
            .model("m-1")
            .quantity("tokens", 3.0)
            .amount("1.23", "EUR")
            .at(124)
            .dedupe_key("retry"),
    };
    let mixed: Value = serde_json::from_str(&sign(Some(std::slice::from_ref(&cost))).body).unwrap();
    assert_eq!(mixed["events"], events_only["events"]);
    assert_eq!(
        mixed["costs"][0],
        json!({
            "id": costs::derive_product_cost_id("inference.tokens", "retry").unwrap(),
            "category": "inference.tokens",
            "provider": "acme",
            "model": "m-1",
            "quantities": {"tokens": 3},
            "amount": "1.23",
            "currency": "EUR",
            "at": 124,
            "customer": "sub_1",
            "requestId": "req_1",
        })
    );
    assert_eq!(mixed["events"][0]["at"], 123);
    assert_eq!(
        mixed["events"][0]["properties"],
        json!({"ok": true, "count": 1.5})
    );
    assert_eq!(
        mixed["events"][0]["id"],
        events::derive_product_event_id("job.done", "retry").unwrap()
    );
}
