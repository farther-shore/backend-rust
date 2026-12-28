#![cfg_attr(docsrs, feature(doc_cfg))]
//! The Farther Shore backend SDK: verify requests the gateway signed, read
//! the caller, and report usage.
//!
//! Farther Shore's gateway authenticates your customers, enforces their
//! plans and forwards each request to your backend with an Ed25519
//! signature. This crate runs in that backend. It is not a client for the
//! Farther Shore management API.
//!
//! # Getting started
//!
//! Enable the feature for your framework and wrap your routes:
//!
//! | Feature     | Module          | For                                  |
//! | ----------- | --------------- | ------------------------------------ |
//! | `axum`      | `axum`          | axum 0.8: the layer and extractors   |
//! | `actix-web` | `actix`         | actix-web 4: middleware, extractors  |
//! | `tower`     | `tower`         | hyper, tonic and other tower servers |
//! | `testing`   | `testing`       | a fake platform for your tests       |
//!
//! Each integration verifies every request before your handler runs, and
//! there is no option to turn that off. A request that fails is answered
//! with the error's status and the JSON body `{"error": "<code>"}`, and
//! logged.
//!
//! Without a framework integration, call [`Client::verify_request`]
//! yourself:
//!
//! ```no_run
//! use farthershore_backend::{
//!     Client, Error, IncomingBody, IncomingRequest, Method, ResponseLane, Usage,
//! };
//!
//! async fn handle(
//!     fs: &Client,
//!     headers: &http::HeaderMap,
//!     body: &[u8],
//! ) -> Result<Vec<(http::HeaderName, http::HeaderValue)>, Error> {
//!     let response = ResponseLane::new();
//!     let request = IncomingRequest {
//!         method: Method::POST,
//!         path: "/v1/widgets",
//!         raw_query: "",
//!         headers,
//!         body: IncomingBody::Bytes(body),
//!         response: Some(response.clone()),
//!     };
//!     let verified = fs.verify_request(request).await?;
//!
//!     let caller = verified.require_principal()?;
//!     println!("request from {}", caller.org_id);
//!     verified.report(Usage::meter("widgets").value("created", 1)).await?;
//!
//!     // Send these with the response: they carry the usage, signed.
//!     Ok(response.close())
//! }
//! ```
//!
//! # What a verified request gives you
//!
//! A [`Context`] is a request that passed verification. It holds the caller
//! ([`Context::principal`]), their permissions
//! ([`Context::has_permission`]), the environment, and the one reporting
//! verb, [`Context::report`]. A [`Caller`] is a context that is known to
//! carry a caller.
//!
//! # Reporting usage
//!
//! [`Context::report`] attaches usage to the response as signed headers while
//! the response has not started, with no network call. After that it
//! delivers the usage with one signed call, retried on failure. For a
//! response produced over time, [`Context::meter_stream`] accumulates usage
//! and reports it once, even when the caller disconnects.
//!
//! # Runtime
//!
//! The SDK requires a Tokio runtime. It keeps no state that must survive a
//! restart. Once its configuration is cached, verifying a request makes no
//! network call: the platform's root keys come with this crate
//! ([`PINNED_PLATFORM_ROOTS`]).
//!
//! # Feature flags
//!
//! `reqwest` and `rustls` are on by default: the SDK calls the Farther Shore
//! API with [`reqwest`](https://docs.rs/reqwest) over rustls. Use
//! `native-tls` for the system TLS library, or disable default features and
//! pass your own [`HttpClient`] to [`ClientBuilder::http_client`].

mod analytics_id;
mod analytics_json;
mod background_usage;
mod base_path;
mod claims;
mod client;
mod context;
#[doc(hidden)]
pub mod costs;
mod error;
#[doc(hidden)]
pub mod events;
mod events_report;
mod http_client;
mod instant;
pub mod integration;
mod names;
mod nonce;
mod permissions;
mod platform;
mod post_stream;
mod properties;
mod reporter_phase;
mod request;
mod request_analytics;
mod routes;
mod shared;
mod signing;
mod track;
mod usage;
mod usage_totals;
mod verify;
mod vocabulary;
mod warning;
mod webhook_envelope;
mod webhook_receiver;
mod webhook_signature;
mod webhook_types;
pub mod webhooks;
mod wire;

#[cfg(feature = "actix-web")]
#[cfg_attr(docsrs, doc(cfg(feature = "actix-web")))]
pub mod actix;
#[cfg(feature = "axum")]
#[cfg_attr(docsrs, doc(cfg(feature = "axum")))]
pub mod axum;
#[cfg(any(test, feature = "testing"))]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub mod testing;
#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub mod tower;
#[cfg(any(test, feature = "testing"))]
mod tracked;

pub use background_usage::{BackgroundUsage, BackgroundUsageResult, Balance};
pub use claims::{Principal, SignedContext, Subject};
pub use client::{Client, ClientBuilder, Health, SignatureProof};
pub use context::{Caller, Context};
#[doc(hidden)]
pub use costs::{CostOptions, ProductCostError, ProductCostErrorCode, Quantities};
pub use error::Error;
pub use events::TrackOptions;
pub use http::{Method, StatusCode};
pub use http_client::{BoxError, HttpClient};
pub use nonce::{MemoryNonceStore, NonceStore};
pub use permissions::{permission_satisfies, route_permission};
pub use platform::{Environment, EnvironmentSelector};
pub use properties::{EventProperties, EventValue, PropertyValue};
pub use request::{body_hash_exempt, Headers, IncomingBody, IncomingRequest, MAX_BODY_BYTES};
pub use routes::RouteReport;
pub use signing::{PlatformRoot, PINNED_PLATFORM_ROOTS};
pub use track::AnalyticsEvent;
pub use usage::{BoxFuture, ReportError, ReportResult, ResponseLane, StreamMeter, Usage};
pub use vocabulary::{
    BackgroundUsageStopReason, CredentialKind, EnvironmentKind, ErrorCode, MemberVia, ReplayMode,
    SignatureRefusalReason, SubjectKind, Transport, SECRET_KEY_ENV, WEBHOOK_PATH,
};

#[doc(hidden)]
pub use vocabulary::{
    PRODUCT_COST_BATCH_BYTES, PRODUCT_COST_BATCH_COUNT, PRODUCT_COST_CATEGORY_CHARS,
    PRODUCT_COST_IN_BAND_BYTES, PRODUCT_COST_IN_BAND_COUNT, PRODUCT_COST_MODEL_CHARS,
    PRODUCT_COST_PROVIDER_CHARS, PRODUCT_COST_QUANTITY_COUNT, PRODUCT_COST_QUANTITY_KEY_CHARS,
    PRODUCT_COST_REQUEST_ID_CHARS, PRODUCT_EVENT_BATCH_BYTES, PRODUCT_EVENT_BATCH_COUNT,
    PRODUCT_EVENT_NAME_CHARS, PRODUCT_EVENT_PROPERTIES_BYTES, PRODUCT_EVENT_PROPERTY_KEY_CHARS,
    PRODUCT_EVENT_PROPERTY_STRING_CHARS, PRODUCT_EVENT_REPORT_COUNT,
};

/// Compiles the README's examples as documentation tests.
#[cfg(all(doctest, feature = "axum", feature = "actix-web", feature = "testing"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

/// The version of this SDK.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests;
