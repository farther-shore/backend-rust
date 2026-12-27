//! A [`tower`](https://docs.rs/tower) layer that verifies every request.
//!
//! It works with any server built on `tower` and `http` 1: axum, hyper,
//! tonic, and others. With axum, also enable the `axum` feature for the
//! extractors. The layer reads a request's whole body before the wrapped
//! service runs, so behind tonic use it for unary calls only.
//!
//! ```no_run
//! use farthershore_backend::tower::FartherShoreLayer;
//! use farthershore_backend::{Client, Context};
//! use http::{Request, Response};
//! use tower_layer::Layer;
//!
//! # fn service<S>(inner: S) -> Result<(), farthershore_backend::Error> {
//! let fs = Client::from_env()?;
//! let service = FartherShoreLayer::new(fs).layer(inner);
//! # let _ = service;
//! # Ok(())
//! # }
//!
//! // Inside the wrapped service, the verified request is an extension.
//! fn caller_org<B>(request: &Request<B>) -> Option<&str> {
//!     let fs = request.extensions().get::<Context>()?;
//!     Some(&fs.principal()?.org_id)
//! }
//! ```
//!
//! For a request that passes, the layer adds the [`Context`] to the request
//! extensions, removes the inbound `x-fs-*` headers so the context is the
//! only source of identity, and hands the buffered body on unchanged. A body
//! whose content type is exempt from hashing is not read at all. A request
//! that fails is answered with the error's status and `{"error": "<code>"}`,
//! and the inner service is not called.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use pin_project_lite::pin_project;
use tower_layer::Layer;
use tower_service::Service;

use crate::integration::{
    body_too_large, body_unreadable, is_platform_header, log_refusal, BoundedBody, Progress,
    ResponseGuard, DRAIN_TIME, JSON_CONTENT_TYPE,
};
use crate::webhooks::WebhookResponse;
use crate::{body_hash_exempt, BoxError, Client, Context, Error, ResponseLane, MAX_BODY_BYTES};
use crate::{IncomingBody, IncomingRequest, WEBHOOK_PATH};

/// Wraps a service so every request is verified before it runs. See the
/// [module documentation](self).
#[derive(Clone, Debug)]
pub struct FartherShoreLayer {
    client: Client,
}

impl FartherShoreLayer {
    /// A layer that verifies requests with `client`.
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl<S> Layer<S> for FartherShoreLayer {
    type Service = FartherShore<S>;

    fn layer(&self, inner: S) -> Self::Service {
        FartherShore {
            inner,
            client: self.client.clone(),
        }
    }
}

/// The service produced by [`FartherShoreLayer`].
#[derive(Clone, Debug)]
pub struct FartherShore<S> {
    inner: S,
    client: Client,
}

pin_project! {
    /// The request body the wrapped service receives: the bytes the layer
    /// buffered to verify the request, or the untouched body of a request
    /// whose content type is exempt from hashing.
    pub struct RequestBody<B> {
        #[pin]
        inner: RequestInner<B>,
    }
}

pin_project! {
    #[project = RequestProjection]
    enum RequestInner<B> {
        Buffered { data: Option<Bytes> },
        Streaming { #[pin] body: B },
    }
}

impl<B> RequestBody<B> {
    fn buffered(data: Bytes) -> Self {
        Self {
            inner: RequestInner::Buffered { data: Some(data) },
        }
    }

    fn streaming(body: B) -> Self {
        Self {
            inner: RequestInner::Streaming { body },
        }
    }
}

impl<B> std::fmt::Debug for RequestBody<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBody").finish_non_exhaustive()
    }
}

fn into_bytes<D: Buf>(frame: Frame<D>) -> Frame<Bytes> {
    frame.map_data(|mut data| data.copy_to_bytes(data.remaining()))
}

impl<B: Body> Body for RequestBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        match self.project().inner.project() {
            RequestProjection::Buffered { data } => Poll::Ready(
                data.take()
                    .filter(|data| !data.is_empty())
                    .map(|data| Ok(Frame::data(data))),
            ),
            RequestProjection::Streaming { body } => body
                .poll_frame(cx)
                .map(|frame| frame.map(|frame| frame.map(into_bytes))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            RequestInner::Buffered { data } => data.as_ref().is_none_or(Bytes::is_empty),
            RequestInner::Streaming { body } => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            RequestInner::Buffered { data } => {
                SizeHint::with_exact(data.as_ref().map_or(0, Bytes::len) as u64)
            }
            RequestInner::Streaming { body } => body.size_hint(),
        }
    }
}

pin_project! {
    /// The response body the layer returns. It reports stream usage that was
    /// never reported when the body ends or is dropped, so a caller that
    /// disconnects mid-stream is billed for what it received.
    pub struct ResponseBody<B> {
        #[pin]
        inner: ResponseInner<B>,
    }
}

pin_project! {
    #[project = ResponseProjection]
    enum ResponseInner<B> {
        Inner { #[pin] body: B, guard: Option<ResponseGuard> },
        Full { data: Option<Bytes> },
    }
}

impl<B> ResponseBody<B> {
    fn wrap(body: B, guard: Option<ResponseGuard>) -> Self {
        Self {
            inner: ResponseInner::Inner { body, guard },
        }
    }

    fn full(data: Bytes) -> Self {
        Self {
            inner: ResponseInner::Full { data: Some(data) },
        }
    }
}

impl<B> std::fmt::Debug for ResponseBody<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseBody").finish_non_exhaustive()
    }
}

impl<B: Body> Body for ResponseBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        match self.project().inner.project() {
            ResponseProjection::Full { data } => {
                Poll::Ready(data.take().map(|data| Ok(Frame::data(data))))
            }
            ResponseProjection::Inner { body, guard } => {
                let frame = std::task::ready!(body.poll_frame(cx));
                if !matches!(frame, Some(Ok(_))) {
                    guard.take();
                }
                Poll::Ready(frame.map(|frame| frame.map(into_bytes)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            ResponseInner::Inner { body, .. } => body.is_end_stream(),
            ResponseInner::Full { data } => data.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            ResponseInner::Inner { body, .. } => body.size_hint(),
            ResponseInner::Full { data } => {
                SizeHint::with_exact(data.as_ref().map_or(0, Bytes::len) as u64)
            }
        }
    }
}

fn json_response<B>(status: StatusCode, body: String) -> Response<ResponseBody<B>> {
    let mut response = Response::new(ResponseBody::full(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    response
}

fn webhook_response<B>(answer: WebhookResponse) -> Response<ResponseBody<B>> {
    let mut response = json_response(answer.status, answer.body);
    if let Some(allow) = answer.allow {
        if let Ok(value) = http::HeaderValue::from_str(allow.as_str()) {
            response.headers_mut().insert(http::header::ALLOW, value);
        }
    }
    response
}

/// Reads a body up to `limit` bytes. `Ok(None)` means it is larger.
///
/// The rest of an oversized body is discarded, within bounds, before this
/// returns: a server that answers while the sender is still writing resets
/// the connection, and the sender then never sees the refusal.
async fn read_bounded<B>(
    headers: &HeaderMap,
    body: B,
    limit: usize,
) -> Result<Option<Bytes>, BoxError>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let declared = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok());
    read_into(BoundedBody::new(declared, limit), body).await
}

async fn read_into<B>(mut read: BoundedBody, body: B) -> Result<Option<Bytes>, BoxError>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let mut body = std::pin::pin!(body);
    let drain = tokio::time::sleep(DRAIN_TIME);
    tokio::pin!(drain);
    loop {
        let frame = tokio::select! {
            frame = body.frame() => frame,
            () = &mut drain, if !read.fits() => return Ok(None),
        };
        let Some(frame) = frame else {
            return Ok(read.finish());
        };
        let Ok(data) = frame.map_err(Into::into)?.into_data() else {
            continue;
        };
        match read.push(data) {
            Progress::More => {}
            Progress::Overflowed => drain
                .as_mut()
                .reset(tokio::time::Instant::now() + DRAIN_TIME),
            Progress::Stop => return Ok(None),
        }
    }
}

/// The path and query exactly as they were sent. A router that nests
/// services rewrites the request URI, and axum records the original.
fn sent_uri(parts: &http::request::Parts) -> http::Uri {
    #[cfg(feature = "axum")]
    if let Some(original) = parts.extensions.get::<::axum::extract::OriginalUri>() {
        return original.0.clone();
    }
    parts.uri.clone()
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for FartherShore<S>
where
    S: Service<Request<RequestBody<ReqBody>>, Response = Response<ResBody>>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    ReqBody: Body + Send + 'static,
    ReqBody::Data: Send,
    ReqBody::Error: Into<BoxError>,
    ResBody: Body + Send + 'static,
{
    type Response = Response<ResponseBody<ResBody>>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let client = self.client.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            if parts.extensions.get::<Context>().is_some() {
                let request = Request::from_parts(parts, RequestBody::streaming(body));
                let response = inner.call(request).await?;
                return Ok(response.map(|body| ResponseBody::wrap(body, None)));
            }

            let uri = sent_uri(&parts);
            if client.public_path(uri.path()) == WEBHOOK_PATH {
                let limit = client.webhook_max_body_bytes();
                let mut received = Bytes::new();
                if parts.method == http::Method::POST {
                    received = match read_bounded(&parts.headers, body, limit).await {
                        Ok(Some(body)) => body,
                        Ok(None) => {
                            return Ok(webhook_response(WebhookResponse::payload_too_large()))
                        }
                        Err(_) => {
                            return Ok(webhook_response(WebhookResponse::raw_body_unavailable()))
                        }
                    };
                }
                let answer = client.handle_webhook(&parts.method, &parts.headers, received);
                return Ok(webhook_response(answer.await));
            }

            let refuse = |error: Error| {
                log_refusal(&client, &error);
                Ok(json_response(error.status(), error.body()))
            };
            // A request whose headers do not carry a valid signature is
            // refused before any of its body is kept.
            let checking = client.check_signature(IncomingRequest {
                method: parts.method.clone(),
                path: uri.path(),
                raw_query: uri.query().unwrap_or_default(),
                headers: &parts.headers,
                body: IncomingBody::Exempt,
                response: None,
            });
            let proof = match checking.await {
                Ok(proof) => proof,
                Err(error) => {
                    // Nothing of the body is kept. It is discarded, within
                    // bounds, so the sender sees the refusal.
                    let _ = read_into(BoundedBody::discarding(MAX_BODY_BYTES), body).await;
                    return refuse(error);
                }
            };
            let content_type = parts
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let (body, buffered) = if body_hash_exempt(content_type) {
                (RequestBody::streaming(body), None)
            } else {
                match read_bounded(&parts.headers, body, MAX_BODY_BYTES).await {
                    Ok(Some(bytes)) => (RequestBody::buffered(bytes.clone()), Some(bytes)),
                    Ok(None) => return refuse(body_too_large()),
                    Err(error) => return refuse(body_unreadable(error)),
                }
            };

            let lane = ResponseLane::new();
            let verifying = client.verify_checked(
                proof,
                IncomingRequest {
                    method: parts.method.clone(),
                    path: uri.path(),
                    raw_query: uri.query().unwrap_or_default(),
                    headers: &parts.headers,
                    body: match &buffered {
                        Some(bytes) => IncomingBody::Bytes(bytes),
                        None => IncomingBody::Exempt,
                    },
                    response: Some(lane.clone()),
                },
            );
            let context = match verifying.await {
                Ok(context) => context,
                Err(error) => return refuse(error),
            };
            drop(buffered);

            let platform: Vec<_> = parts
                .headers
                .keys()
                .filter(|name| is_platform_header(name.as_str()))
                .cloned()
                .collect();
            for name in platform {
                parts.headers.remove(name);
            }
            parts.extensions.insert(context.clone());
            let guard = ResponseGuard::new(&context);

            let response = match inner.call(Request::from_parts(parts, body)).await {
                Ok(response) => response,
                Err(error) => {
                    // The host answers an error as a failure: no result
                    // reached the caller, so its usage is dropped.
                    guard.fail();
                    return Err(error);
                }
            };
            let (mut parts, body) = response.into_parts();
            // A complete body means the handler is done: usage it left on the
            // stream meter can still ride the response headers.
            if body.is_end_stream() || body.size_hint().exact().is_some() {
                guard.settle_complete().await;
            }
            for (name, value) in guard.headers() {
                parts.headers.insert(name, value);
            }
            Ok(Response::from_parts(
                parts,
                ResponseBody::wrap(body, Some(guard)),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use futures_util::{stream, StreamExt};
    use http_body_util::StreamBody;

    use super::*;
    use crate::integration::DRAIN_BYTES;

    const LIMIT: usize = 4096;

    fn chunks(
        count: usize,
        pulled: &Arc<AtomicUsize>,
    ) -> impl Body<Data = Bytes, Error = Infallible> {
        let pulled = Arc::clone(pulled);
        StreamBody::new(stream::iter(0..count).map(move |_| {
            pulled.fetch_add(1, Ordering::SeqCst);
            Ok(Frame::data(Bytes::from(vec![7u8; 1024])))
        }))
    }

    fn declared(length: usize) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from(length),
        );
        headers
    }

    #[tokio::test]
    async fn a_body_up_to_the_limit_is_buffered_whole() {
        let pulled = Arc::default();
        let body = read_bounded(&declared(LIMIT), chunks(4, &pulled), LIMIT)
            .await
            .unwrap();
        assert_eq!(body.unwrap(), vec![7u8; LIMIT]);
        let undeclared = read_bounded(&HeaderMap::new(), chunks(3, &pulled), LIMIT)
            .await
            .unwrap();
        assert_eq!(undeclared.unwrap().len(), 3072);
    }

    #[tokio::test]
    async fn a_declared_length_over_the_limit_is_refused_without_buffering() {
        let pulled = Arc::default();
        let body = read_bounded(&declared(LIMIT + 1), chunks(1, &pulled), LIMIT)
            .await
            .unwrap();
        assert!(body.is_none());
    }

    #[tokio::test]
    async fn reading_stops_soon_after_the_limit() {
        let pulled = Arc::default();
        let body = read_bounded(&HeaderMap::new(), chunks(100_000, &pulled), LIMIT)
            .await
            .unwrap();
        assert!(body.is_none());
        let most = (LIMIT + DRAIN_BYTES) / 1024 + 2;
        assert!(
            pulled.load(Ordering::SeqCst) <= most,
            "read {:?} chunks",
            pulled
        );

        let pulled = Arc::default();
        let one_over = read_bounded(&HeaderMap::new(), chunks(5, &pulled), LIMIT)
            .await
            .unwrap();
        assert!(one_over.is_none());
    }
}
