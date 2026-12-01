//! Extractors and responses for [axum](https://docs.rs/axum) 0.8.
//!
//! Mount the [`FartherShoreLayer`] around every route the gateway calls,
//! then take a [`Caller`] (a request with a caller) or a [`Context`] (any
//! verified request) as a handler argument. [`Error`] and [`ReportError`]
//! are responses, so `?` answers a refused request correctly.
//!
//! ```no_run
//! use axum::{routing::post, Json, Router};
//! use farthershore_backend::axum::FartherShoreLayer;
//! use farthershore_backend::{Caller, Client, Error, Usage};
//! use serde_json::{json, Value};
//!
//! async fn create_widget(fs: Caller, Json(input): Json<Value>) -> Result<Json<Value>, Error> {
//!     fs.require_permission("widgets:write")?;
//!     let _ = fs.report(Usage::meter("widgets").value("created", 1)).await;
//!     Ok(Json(json!({ "org": fs.org_id(), "input": input })))
//! }
//!
//! # async fn serve() -> Result<(), Box<dyn std::error::Error>> {
//! let fs = Client::from_env()?;
//! let app = Router::new()
//!     .route("/v1/widgets", post(create_widget))
//!     .layer(FartherShoreLayer::new(fs));
//! # let _: Router = app;
//! # Ok(())
//! # }
//! ```

use ::axum::extract::FromRequestParts;
use ::axum::response::{IntoResponse, Response};
use http::request::Parts;
use http::{header, StatusCode};

use crate::integration::unverified;
pub use crate::tower::FartherShoreLayer;
use crate::{Caller, Context, Error, ReportError};

const JSON: &str = "application/json; charset=utf-8";

impl<S: Send + Sync> FromRequestParts<S> for Context {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Error> {
        parts
            .extensions
            .get::<Context>()
            .cloned()
            .ok_or_else(unverified)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Error> {
        Caller::try_from(Context::from_request_parts(parts, state).await?)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, [(header::CONTENT_TYPE, JSON)], self.body()).into_response()
    }
}

/// Usage that could not be recorded is answered with 500 `internal_error`,
/// without exposing why.
impl IntoResponse for ReportError {
    fn into_response(self) -> Response {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CONTENT_TYPE, JSON)],
            r#"{"error":"internal_error"}"#,
        )
            .into_response()
    }
}
