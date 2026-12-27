//! Middleware and extractors for [actix-web](https://docs.rs/actix-web) 4.
//!
//! Wrap the app (or a scope) with [`FartherShore`], then take a [`Caller`]
//! (a request with a caller) or a [`Context`] (any verified request) as a
//! handler argument. [`Error`] and [`ReportError`] are actix-web response
//! errors, so `?` answers a refused request correctly.
//!
//! ```no_run
//! use actix_web::{web, App, HttpResponse, HttpServer};
//! use farthershore_backend::actix::FartherShore;
//! use farthershore_backend::{Caller, Client, Error, Usage};
//!
//! async fn create_widget(fs: Caller, input: web::Json<serde_json::Value>) -> Result<HttpResponse, Error> {
//!     fs.require_permission("widgets:write")?;
//!     let _ = fs.report(Usage::meter("widgets").value("created", 1)).await;
//!     Ok(HttpResponse::Ok().json(serde_json::json!({ "org": fs.org_id(), "input": *input })))
//! }
//!
//! # async fn serve() -> Result<(), Box<dyn std::error::Error>> {
//! let fs = Client::from_env()?;
//! HttpServer::new(move || {
//!     App::new()
//!         .wrap(FartherShore::new(fs.clone()))
//!         .route("/v1/widgets", web::post().to(create_widget))
//! })
//! .bind(("0.0.0.0", 3000))?
//! .run()
//! .await?;
//! # Ok(())
//! # }
//! ```
//!
//! Mount it outermost, before any middleware that rewrites the path: the
//! signature covers the path exactly as it was sent.

use std::future::{ready, Future, Ready};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context as TaskContext, Poll};

use actix_web::body::{BodySize, EitherBody, MessageBody};
use actix_web::dev::{Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE};
use actix_web::http::StatusCode;
use actix_web::{FromRequest, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use bytes::Bytes;
use futures_core::Stream;
use pin_project_lite::pin_project;

use crate::integration::{
    body_too_large, body_unreadable, is_platform_header, log_refusal, method_unreadable,
    unverified, BoundedBody, Progress, ResponseGuard, DRAIN_TIME, JSON_CONTENT_TYPE,
};
use crate::webhooks::WebhookResponse;
use crate::{body_hash_exempt, Caller, Client, Context, Error, ReportError};
use crate::{Headers, IncomingBody, IncomingRequest, ResponseLane, MAX_BODY_BYTES, WEBHOOK_PATH};

impl Headers for HeaderMap {
    fn get(&self, name: &str) -> Option<&str> {
        HeaderMap::get(self, name).map(|value| value.to_str().unwrap_or_default())
    }
}

/// Middleware that verifies every request. See the
/// [module documentation](self).
#[derive(Clone, Debug)]
pub struct FartherShore {
    client: Client,
}

impl FartherShore {
    /// Middleware that verifies requests with `client`.
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl<S, B> Transform<S, ServiceRequest> for FartherShore
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<ResponseBody<B>>>;
    type Error = actix_web::Error;
    type Transform = FartherShoreMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, ()>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(FartherShoreMiddleware {
            service: Rc::new(service),
            client: self.client.clone(),
        }))
    }
}

/// The service produced by [`FartherShore`].
#[derive(Debug)]
pub struct FartherShoreMiddleware<S> {
    service: Rc<S>,
    client: Client,
}

pin_project! {
    /// The response body the middleware returns. It reports stream usage
    /// that was never reported when the body ends or is dropped, so a caller
    /// that disconnects mid-stream is billed for what it received.
    pub struct ResponseBody<B> {
        #[pin]
        body: B,
        guard: Option<ResponseGuard>,
    }
}

impl<B> std::fmt::Debug for ResponseBody<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseBody").finish_non_exhaustive()
    }
}

impl<B: MessageBody> MessageBody for ResponseBody<B> {
    type Error = B::Error;

    fn size(&self) -> BodySize {
        self.body.size()
    }

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Bytes, B::Error>>> {
        let this = self.project();
        let chunk = std::task::ready!(this.body.poll_next(cx));
        if !matches!(chunk, Some(Ok(_))) {
            this.guard.take();
        }
        Poll::Ready(chunk)
    }
}

/// Reads a payload up to `limit` bytes. `Ok(None)` means it is larger.
///
/// The rest of an oversized payload is discarded, within bounds, before this
/// returns: a server that answers while the sender is still writing resets
/// the connection, and the sender then never sees the refusal.
async fn read_bounded(
    headers: &HeaderMap,
    payload: &mut Payload,
    limit: usize,
) -> Result<Option<Bytes>, actix_web::error::PayloadError> {
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok());
    read_into(BoundedBody::new(declared, limit), payload).await
}

async fn read_into(
    mut read: BoundedBody,
    payload: &mut Payload,
) -> Result<Option<Bytes>, actix_web::error::PayloadError> {
    let drain = tokio::time::sleep(DRAIN_TIME);
    tokio::pin!(drain);
    loop {
        let chunk = tokio::select! {
            chunk = std::future::poll_fn(|cx| Pin::new(&mut *payload).poll_next(cx)) => chunk,
            () = &mut drain, if !read.fits() => return Ok(None),
        };
        let Some(chunk) = chunk else {
            return Ok(read.finish());
        };
        match read.push(chunk?) {
            Progress::More => {}
            Progress::Overflowed => drain
                .as_mut()
                .reset(tokio::time::Instant::now() + DRAIN_TIME),
            Progress::Stop => return Ok(None),
        }
    }
}

fn json_response(status: http::StatusCode, body: String) -> HttpResponse {
    let status = status.as_u16();
    HttpResponse::build(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .content_type(JSON_CONTENT_TYPE)
        .body(body)
}

fn refuse(client: &Client, error: &Error) -> HttpResponse {
    log_refusal(client, error);
    json_response(error.status(), error.body())
}

fn webhook_response(answer: WebhookResponse) -> HttpResponse {
    let mut response = json_response(answer.status, answer.body);
    if let Some(allow) = answer.allow {
        if let Ok(value) = HeaderValue::from_str(allow.as_str()) {
            response
                .headers_mut()
                .insert(actix_web::http::header::ALLOW, value);
        }
    }
    response
}

/// Reads the bounded body and puts it back for the handler. `None` is a body
/// that is exempt from hashing, left for the handler to stream.
async fn buffer(request: &mut ServiceRequest) -> Result<Option<Bytes>, Error> {
    let exempt = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(body_hash_exempt);
    if exempt {
        return Ok(None);
    }
    let mut payload = request.take_payload();
    match read_bounded(request.headers(), &mut payload, MAX_BODY_BYTES).await {
        Ok(Some(bytes)) => {
            request.set_payload(Payload::from(bytes.clone()));
            Ok(Some(bytes))
        }
        Ok(None) => Err(body_too_large()),
        Err(error) => Err(body_unreadable(error)),
    }
}

impl<S, B> Service<ServiceRequest> for FartherShoreMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<ResponseBody<B>>>;
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, actix_web::Error>>>>;

    fn poll_ready(&self, cx: &mut TaskContext<'_>) -> Poll<Result<(), actix_web::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&self, mut request: ServiceRequest) -> Self::Future {
        let client = self.client.clone();
        let service = Rc::clone(&self.service);

        Box::pin(async move {
            let nested = request.extensions().get::<Context>().is_some();
            if nested {
                let response = service.call(request).await?;
                return Ok(response
                    .map_body(|_, body| ResponseBody { body, guard: None })
                    .map_into_left_body());
            }

            // A method this crate cannot name cannot have been signed.
            let Some(method) = http_method(request.method()) else {
                let answer = refuse(&client, &method_unreadable());
                return Ok(request.into_response(answer).map_into_right_body());
            };
            let uri = request.head().uri.clone();
            if client.public_path(uri.path()) == WEBHOOK_PATH {
                let limit = client.webhook_max_body_bytes();
                let mut payload = request.take_payload();
                let mut body = Bytes::new();
                if method == http::Method::POST {
                    body = match read_bounded(request.headers(), &mut payload, limit).await {
                        Ok(Some(body)) => body,
                        Ok(None) => {
                            let answer = webhook_response(WebhookResponse::payload_too_large());
                            return Ok(request.into_response(answer).map_into_right_body());
                        }
                        Err(_) => {
                            let answer = webhook_response(WebhookResponse::raw_body_unavailable());
                            return Ok(request.into_response(answer).map_into_right_body());
                        }
                    };
                }
                let answer = client.handle_webhook(&method, request.headers(), body);
                let answer = webhook_response(answer.await);
                return Ok(request.into_response(answer).map_into_right_body());
            }

            // A request whose headers do not carry a valid signature is
            // refused before any of its body is kept.
            let checking = client.check_signature(IncomingRequest {
                method: method.clone(),
                path: uri.path(),
                raw_query: uri.query().unwrap_or_default(),
                headers: request.headers(),
                body: IncomingBody::Exempt,
                response: None,
            });
            let proof = match checking.await {
                Ok(proof) => proof,
                Err(error) => {
                    // Nothing of the body is kept. It is discarded, within
                    // bounds, so the sender sees the refusal.
                    let mut payload = request.take_payload();
                    let _ = read_into(BoundedBody::discarding(MAX_BODY_BYTES), &mut payload).await;
                    let answer = refuse(&client, &error);
                    return Ok(request.into_response(answer).map_into_right_body());
                }
            };
            let buffered = match buffer(&mut request).await {
                Ok(buffered) => buffered,
                Err(error) => {
                    let answer = refuse(&client, &error);
                    return Ok(request.into_response(answer).map_into_right_body());
                }
            };

            let lane = ResponseLane::new();
            let verifying = client.verify_checked(
                proof,
                IncomingRequest {
                    method,
                    path: uri.path(),
                    raw_query: uri.query().unwrap_or_default(),
                    headers: request.headers(),
                    body: match &buffered {
                        Some(bytes) => IncomingBody::Bytes(bytes),
                        None => IncomingBody::Exempt,
                    },
                    response: Some(lane.clone()),
                },
            );
            let context = match verifying.await {
                Ok(context) => context,
                Err(error) => {
                    let answer = refuse(&client, &error);
                    return Ok(request.into_response(answer).map_into_right_body());
                }
            };
            drop(buffered);

            let platform: Vec<HeaderName> = request
                .headers()
                .keys()
                .filter(|name| is_platform_header(name.as_str()))
                .cloned()
                .collect();
            for name in platform {
                request.headers_mut().remove(name);
            }
            request.extensions_mut().insert(context.clone());
            let guard = ResponseGuard::new(&context);

            let mut response = service.call(request).await.inspect_err(|error| {
                fail_on_5xx(&guard, error.as_response_error().status_code());
            })?;
            if response.response().error().is_some() {
                fail_on_5xx(&guard, response.status());
            }
            // A complete body means the handler is done: usage it left on the
            // stream meter can still ride the response headers.
            if !matches!(response.response().body().size(), BodySize::Stream) {
                guard.settle_complete().await;
            }
            for (name, value) in guard.headers() {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(name.as_str().as_bytes()),
                    HeaderValue::from_bytes(value.as_bytes()),
                ) {
                    response.headers_mut().insert(name, value);
                }
            }
            Ok(response
                .map_body(|_, body| ResponseBody {
                    body,
                    guard: Some(guard),
                })
                .map_into_left_body())
        })
    }
}

/// An error Actix answers as a `5xx` is a failure: no result reached the
/// caller, so its usage is dropped. One answered with a lower status is an
/// answer the app chose.
fn fail_on_5xx(guard: &ResponseGuard, status: StatusCode) {
    if status.is_server_error() {
        guard.fail();
    }
}

impl FromRequest for Context {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(request: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        ready(
            request
                .extensions()
                .get::<Context>()
                .cloned()
                .ok_or_else(unverified),
        )
    }
}

impl FromRequest for Caller {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(request: &HttpRequest, payload: &mut Payload) -> Self::Future {
        ready(
            Context::from_request(request, payload)
                .into_inner()
                .and_then(Caller::try_from),
        )
    }
}

impl ResponseError for Error {
    fn status_code(&self) -> StatusCode {
        StatusCode::from_u16(self.status().as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    fn error_response(&self) -> HttpResponse {
        json_response(self.status(), self.body())
    }
}

/// Usage that could not be recorded is answered with 500 `internal_error`,
/// without exposing why.
impl ResponseError for ReportError {
    fn error_response(&self) -> HttpResponse {
        Error::from(self.clone()).error_response()
    }
}

/// The request method as the `http` crate names it. actix-web 4 builds on an
/// older `http` crate, whose methods convert by name.
fn http_method(method: &actix_web::http::Method) -> Option<http::Method> {
    http::Method::from_bytes(method.as_str().as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use actix_web::error::PayloadError;
    use futures_util::{stream, StreamExt};

    use super::*;
    use crate::integration::DRAIN_BYTES;

    const LIMIT: usize = 4096;

    fn chunks(count: usize, pulled: &Arc<AtomicUsize>) -> Payload {
        let pulled = Arc::clone(pulled);
        Payload::Stream {
            payload: Box::pin(stream::iter(0..count).map(move |_| {
                pulled.fetch_add(1, Ordering::SeqCst);
                Ok::<_, PayloadError>(Bytes::from(vec![7u8; 1024]))
            })),
        }
    }

    fn declared(length: usize) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
        headers
    }

    #[tokio::test]
    async fn a_body_up_to_the_limit_is_buffered_whole() {
        let pulled = Arc::default();
        let body = read_bounded(&declared(LIMIT), &mut chunks(4, &pulled), LIMIT)
            .await
            .unwrap();
        assert_eq!(body.unwrap(), vec![7u8; LIMIT]);
        let undeclared = read_bounded(&HeaderMap::new(), &mut chunks(3, &pulled), LIMIT)
            .await
            .unwrap();
        assert_eq!(undeclared.unwrap().len(), 3072);
    }

    #[tokio::test]
    async fn a_declared_length_over_the_limit_is_refused_without_buffering() {
        let pulled = Arc::default();
        let body = read_bounded(&declared(LIMIT + 1), &mut chunks(1, &pulled), LIMIT)
            .await
            .unwrap();
        assert!(body.is_none());
    }

    #[tokio::test]
    async fn reading_stops_soon_after_the_limit() {
        let pulled = Arc::default();
        let body = read_bounded(&HeaderMap::new(), &mut chunks(100_000, &pulled), LIMIT)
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
        let one_over = read_bounded(&HeaderMap::new(), &mut chunks(5, &pulled), LIMIT)
            .await
            .unwrap();
        assert!(one_over.is_none());
    }

    #[test]
    fn a_method_converts_by_name_and_is_never_guessed() {
        let purge = actix_web::http::Method::from_bytes(b"PURGE").unwrap();
        assert_eq!(http_method(&purge).unwrap().as_str(), "PURGE");
        assert_eq!(
            http_method(&actix_web::http::Method::DELETE),
            Some(http::Method::DELETE)
        );
        let refusal = method_unreadable();
        assert_eq!(refusal.code(), crate::ErrorCode::BadSignature);
        assert_eq!(refusal.status(), http::StatusCode::UNAUTHORIZED);
    }
}
