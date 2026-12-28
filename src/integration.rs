//! Building blocks for a framework integration.
//!
//! The `tower`, `axum` and `actix` modules are built from these and from the
//! rest of the public API, and nothing else. Use them to support a framework
//! this crate has no integration for:
//!
//! 1. Pass a request that already carries a [`Context`] on unchanged: an
//!    outer mount of the integration has verified it.
//! 2. Receive a webhook when
//!    [`Client::public_path`](crate::Client::public_path) of the request's
//!    path equals [`WEBHOOK_PATH`](crate::WEBHOOK_PATH). Read the raw body of
//!    a `POST`, up to
//!    [`Client::webhook_max_body_bytes`](crate::Client::webhook_max_body_bytes),
//!    and hand it to
//!    [`Client::handle_webhook`](crate::Client::handle_webhook) with the
//!    method and headers. Answer with the status, body and `Allow` header of
//!    the [`WebhookResponse`](crate::webhooks::WebhookResponse) it returns. It
//!    has an answer for a body that is too large
//!    ([`payload_too_large`](crate::webhooks::WebhookResponse::payload_too_large))
//!    or cannot be read
//!    ([`raw_body_unavailable`](crate::webhooks::WebhookResponse::raw_body_unavailable)).
//!    The steps below are for every other request.
//! 3. Call [`Client::check_signature`](crate::Client::check_signature) before
//!    reading any of the body. It proves the signature from the headers
//!    alone, so nothing is buffered for a sender without a valid one. When it
//!    refuses, discard the body with [`BoundedBody::discarding`] before
//!    answering, so the sender reads the refusal.
//! 4. Read the raw body, unless its content type is
//!    [exempt](crate::body_hash_exempt): leave that one for the handler to
//!    stream. [`BoundedBody`] does the reading. Refuse a body over
//!    [`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES) with [`body_too_large`], and
//!    one that cannot be read with [`body_unreadable`].
//! 5. Call [`Client::verify_checked`](crate::Client::verify_checked) with the
//!    proof from step 3, a [`ResponseLane`](crate::ResponseLane) and the path
//!    and query exactly as they were sent, before any router rewrote them.
//! 6. Answer a failure of steps 3 to 5 with the error's status and its JSON
//!    body, and call [`log_refusal`].
//! 7. Remove every request header for which [`is_platform_header`] is true,
//!    and give the handler the [`Context`] and the body you read. Answer a
//!    handler that asks for a context where there is none with [`unverified`].
//! 8. Hold a [`ResponseGuard`] from before the handler runs for as long as the
//!    response is open. Call [`ResponseGuard::settle_complete`] when the whole
//!    response is ready, add what [`ResponseGuard::headers`] returns to the
//!    response headers, and drop the guard when the response body ends or is
//!    abandoned.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::Error;
use crate::http_client::BoxError;
use crate::shared::Pending;
use crate::vocabulary::ErrorCode;
use crate::{names, request, Client, Context};

/// The header every request from the gateway carries.
pub const SIGNATURE_HEADER: &str = names::HEADER_SIGNATURE;

/// The content type of every answer an integration writes itself.
pub const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// How long an integration keeps discarding a body that is over the limit
/// before it answers. A server that answers while the sender is still writing
/// resets the connection, and the sender then never sees the refusal.
pub const DRAIN_TIME: Duration = Duration::from_secs(2);

/// How much of a body that is over the limit is discarded before the answer.
pub const DRAIN_BYTES: usize = 1024 * 1024;

/// What to do after a chunk was added to a [`BoundedBody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Progress {
    /// Keep reading.
    More,
    /// The body just passed the limit. Keep reading, to discard it, for at
    /// most [`DRAIN_TIME`] from now.
    Overflowed,
    /// Enough of an oversized body was discarded. Stop reading and refuse.
    Stop,
}

/// A request body read up to a limit, the same way in every integration.
///
/// Give it each chunk as it arrives. When the body ends, or [`Progress::Stop`]
/// or the [`DRAIN_TIME`] deadline comes first, [`finish`](Self::finish) is the
/// whole body, or `None` for one over the limit.
///
/// ```
/// use farthershore_backend::integration::{BoundedBody, Progress};
///
/// let mut body = BoundedBody::new(None, 8);
/// assert_eq!(body.push(&b"12345"[..]), Progress::More);
/// assert_eq!(body.push(&b"6789"[..]), Progress::Overflowed);
/// assert_eq!(body.finish(), None);
/// ```
#[derive(Debug)]
pub struct BoundedBody {
    buffer: BytesMut,
    limit: usize,
    seen: usize,
    fits: bool,
}

impl BoundedBody {
    /// `content_length` is the `Content-Length` header as it was sent. A
    /// length over `limit` is refused without buffering any of the body.
    #[must_use]
    pub fn new(content_length: Option<&str>, limit: usize) -> Self {
        let declared = content_length.and_then(|value| value.parse::<u64>().ok());
        Self {
            buffer: BytesMut::new(),
            limit,
            seen: 0,
            fits: declared.is_none_or(|length| length <= limit as u64),
        }
    }

    /// A body of which nothing is kept: every chunk is discarded, within the
    /// same bounds as the rest of a body over `limit`. An integration reads a
    /// refused request's body this way before it answers, so the sender sees
    /// the refusal and not a reset connection.
    #[must_use]
    pub fn discarding(limit: usize) -> Self {
        Self {
            buffer: BytesMut::new(),
            limit,
            seen: 0,
            fits: false,
        }
    }

    /// Whether everything read so far is within the limit.
    #[must_use]
    pub fn fits(&self) -> bool {
        self.fits
    }

    /// Adds the next chunk of the body.
    #[must_use = "the answer says whether to keep reading"]
    pub fn push(&mut self, chunk: impl Buf) -> Progress {
        self.seen = self.seen.saturating_add(chunk.remaining());
        if self.fits && self.seen <= self.limit {
            self.buffer.put(chunk);
            return Progress::More;
        }
        let overflowed = self.fits;
        self.fits = false;
        self.buffer = BytesMut::new();
        if self.seen > self.limit.saturating_add(DRAIN_BYTES) {
            return Progress::Stop;
        }
        if overflowed {
            return Progress::Overflowed;
        }
        Progress::More
    }

    /// The whole body, or `None` when it is larger than the limit.
    #[must_use]
    pub fn finish(self) -> Option<Bytes> {
        self.fits.then(|| self.buffer.freeze())
    }
}

/// Whether a request header belongs to the platform and must be removed
/// before the handler runs, so the [`Context`] is the only source of
/// identity.
#[must_use]
pub fn is_platform_header(name: &str) -> bool {
    name.get(..names::HEADER_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(names::HEADER_PREFIX))
}

/// Tells the client's warning sink that a request was refused, and why: the
/// error's code and its message, never the request's headers or body. The
/// integrations call it for every request they refuse; it cannot change the
/// answer.
pub fn log_refusal(client: &Client, refusal: &Error) {
    client.shared.warn(&format!(
        "[farthershore] request rejected ({}): {}",
        refusal.code(),
        refusal.message()
    ));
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

/// The refusal for a request whose method the integration cannot name:
/// `bad_signature`, 401, since a method that cannot be read cannot have been
/// signed. Never verify such a request as some other method.
#[must_use]
pub fn method_unreadable() -> Error {
    Error::new(
        ErrorCode::BadSignature,
        "the request method could not be read",
    )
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

    /// Call when the handler failed before it answered: its service returned
    /// an error that is answered as a `5xx`. The caller got no result, so the
    /// usage reported for the response and an open stream meter are dropped,
    /// and no usage is delivered afterwards. The analytics events the handler
    /// tracked are sent all the same: they are never billed, and nothing
    /// about the response changes them. A panic in the handler does the same
    /// without this call. Does nothing once [`headers`](Self::headers) was
    /// called.
    pub fn fail(&self) {
        self.context.discard_unsent();
    }
}

impl Drop for ResponseGuard {
    fn drop(&mut self) {
        // A handler that panicked gave the caller no result.
        if std::thread::panicking() {
            self.context.discard_unsent();
        }
        // Does nothing when the lane was closed, which is how the headers
        // are handed over.
        self.context.abandon_headers();
        self.context.finish();
    }
}
