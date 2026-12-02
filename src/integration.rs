//! Building blocks for a framework integration.
//!
//! The `tower`, `axum` and `actix` modules are built from these and from the
//! rest of the public API, and nothing else. Use them to support a framework
//! this crate has no integration for:
//!
//! 1. Answer a failure of [`Client::preflight`](crate::Client::preflight)
//!    before reading any of the body. Then refuse a body over
//!    [`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES) with [`body_too_large`], and
//!    skip reading the body when its content type is
//!    [exempt](crate::body_hash_exempt).
//! 2. Call [`Client::verify_request`](crate::Client::verify_request) with a
//!    [`ResponseLane`](crate::ResponseLane), and answer a failure with the
//!    error's status and body.
//! 3. Remove every header for which [`is_platform_header`] is true, and give
//!    the handler the [`Context`].
//! 4. Hold a [`ResponseGuard`] for as long as the response is open. Call
//!    [`ResponseGuard::settle_complete`] when the whole response is ready,
//!    add what [`ResponseGuard::headers`] returns to the response headers,
//!    and drop the guard when the response body ends or is abandoned.

use std::sync::Arc;

use crate::error::Error;
use crate::http_client::BoxError;
use crate::shared::Pending;
use crate::vocabulary::ErrorCode;
use crate::{names, request, Context};

/// The header every request from the gateway carries.
pub const SIGNATURE_HEADER: &str = names::HEADER_SIGNATURE;

/// Whether a request header belongs to the platform and must be removed
/// before the handler runs, so the [`Context`] is the only source of
/// identity.
#[must_use]
pub fn is_platform_header(name: &str) -> bool {
    name.get(..names::HEADER_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(names::HEADER_PREFIX))
}

/// The refusal for a body over the ceiling: `body_too_large`, 413.
#[must_use]
pub fn body_too_large() -> Error {
    request::body_too_large()
}

/// The refusal for a body that could not be read: `body_hash_mismatch`,
/// 401, since the signed body cannot be checked. `cause` becomes the error's
/// [`source`](std::error::Error::source).
pub fn body_unreadable(cause: impl Into<BoxError>) -> Error {
    let cause: BoxError = cause.into();
    Error::new(
        ErrorCode::BodyHashMismatch,
        format!("request body could not be read: {cause}"),
    )
    .caused_by(Arc::from(cause))
}

/// The refusal for a handler that asks for a [`Context`] on a request no
/// integration verified: `context_unverified`, 401.
#[must_use]
pub fn unverified() -> Error {
    Error::new(
        ErrorCode::ContextUnverified,
        "no verified context on this request: the verifying middleware is not mounted before this handler",
    )
}

/// Held while a verified request's response is open.
///
/// Dropping it reports stream usage that was added and never reported: when
/// the response body ends, when the caller disconnects, or when the handler
/// fails. If it is dropped while the response lane is still open, the
/// response never carried the usage stamped for it, and that usage is
/// delivered with a separate call instead.
/// [`Client::shutdown`](crate::Client::shutdown) waits for every guard.
#[derive(Debug)]
pub struct ResponseGuard {
    context: Context,
    _open: Pending,
}

impl ResponseGuard {
    /// Marks the request's response as open. Create it as soon as the
    /// request has verified, before the handler runs.
    pub fn new(context: &Context) -> Self {
        Self {
            context: context.clone(),
            _open: context.hold(),
        }
    }

    /// Call when the handler has produced a complete response, before
    /// [`headers`](Self::headers): usage left on the stream meter then rides
    /// the response headers instead of a separate call.
    pub async fn settle_complete(&self) {
        self.context.finish_before_response().await;
    }

    /// Closes the response's header lane and returns the headers to add to
    /// the response: the same as calling `close` on the
    /// [`ResponseLane`](crate::ResponseLane) the request was verified with.
    #[must_use = "the headers carry the usage and must be added to the response"]
    pub fn headers(&self) -> Vec<(http::HeaderName, http::HeaderValue)> {
        self.context.take_headers()
    }
}

impl Drop for ResponseGuard {
    fn drop(&mut self) {
        // Does nothing when the lane was closed, which is how the headers
        // are handed over.
        self.context.abandon_headers();
        self.context.finish();
    }
}
