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

use std::convert::Infallible;

use ::axum::extract::{FromRequestParts, OptionalFromRequestParts};
use ::axum::response::{IntoResponse, Response};
use http::header;
use http::request::Parts;

use crate::integration::{unverified, JSON_CONTENT_TYPE};
pub use crate::tower::FartherShoreLayer;
use crate::{Caller, Context, Error, ReportError};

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
        let context = <Context as FromRequestParts<S>>::from_request_parts(parts, state).await?;
        Caller::try_from(context)
    }
}

/// `Option<Context>` is `None` on a request the layer did not verify, for a
/// handler that also serves routes outside it.
impl<S: Send + Sync> OptionalFromRequestParts<S> for Context {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Option<Self>, Infallible> {
        Ok(parts.extensions.get::<Context>().cloned())
    }
}

/// `Option<Caller>` is `None` when the request has no caller, or was not
/// verified at all.
impl<S: Send + Sync> OptionalFromRequestParts<S> for Caller {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Option<Self>, Infallible> {
        let context = parts.extensions.get::<Context>().cloned();
        Ok(context.and_then(|context| Caller::try_from(context).ok()))
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (
            self.status(),
            [(header::CONTENT_TYPE, JSON_CONTENT_TYPE)],
            self.body(),
        )
            .into_response()
    }
}

/// Usage that could not be recorded is answered with 500 `internal_error`,
/// without exposing why.
impl IntoResponse for ReportError {
    fn into_response(self) -> Response {
        Error::from(self).into_response()
    }
}
