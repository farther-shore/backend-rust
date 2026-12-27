use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{Request, Response};

use crate::wire::BoxFuture;

/// A boxed error from an [`HttpClient`] or a [`NonceStore`](crate::NonceStore).
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The HTTP client the SDK calls the Farther Shore API with.
///
/// With the default `reqwest` feature the SDK uses `reqwest::Client`, which
/// implements this trait. Implement it to use another client, or to add
/// tracing or a proxy:
///
/// ```
/// use bytes::Bytes;
/// use farthershore_backend::{BoxError, HttpClient};
/// use http::{Request, Response};
/// use std::future::Future;
/// use std::pin::Pin;
///
/// struct Recording<C>(C);
///
/// impl<C: HttpClient> HttpClient for Recording<C> {
///     fn send(
///         &self,
///         request: Request<Bytes>,
///     ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, BoxError>> + Send + '_>> {
///         println!("{} {}", request.method(), request.uri());
///         self.0.send(request)
///     }
/// }
/// ```
///
/// The SDK applies its own deadline to every call and never follows up on a
/// response body larger than 1 MiB.
pub trait HttpClient: Send + Sync + 'static {
    /// Sends one request and returns the whole response.
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, BoxError>>;
}

impl<T: HttpClient + ?Sized> HttpClient for Arc<T> {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, BoxError>> {
        (**self).send(request)
    }
}

pub(crate) const MAX_RESPONSE_BYTES: usize = 1 << 20;

#[cfg(feature = "reqwest")]
#[cfg_attr(docsrs, doc(cfg(feature = "reqwest")))]
impl HttpClient for reqwest::Client {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, BoxError>> {
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let mut response = self
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await?;
            let mut out = Response::builder().status(response.status());
            if let Some(headers) = out.headers_mut() {
                *headers = std::mem::take(response.headers_mut());
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                    return Err(format!("response body exceeded {MAX_RESPONSE_BYTES} bytes").into());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(out.body(Bytes::from(body))?)
        })
    }
}

pub(crate) type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

pub(crate) fn age(clock: &Clock, since: SystemTime) -> Duration {
    clock().duration_since(since).unwrap_or(Duration::ZERO)
}

/// The SDK's calls to the Farther Shore API: each has a deadline
/// and a bounded response.
#[derive(Clone)]
pub(crate) struct Api {
    pub http: Arc<dyn HttpClient>,
}

impl Api {
    pub(crate) async fn exchange(
        &self,
        request: Request<Bytes>,
        deadline: Duration,
    ) -> Result<Response<Bytes>, String> {
        tokio::time::timeout(deadline, self.send(request))
            .await
            .unwrap_or_else(|_| Err(format!("no response within {}s", deadline.as_secs())))
    }

    /// [`exchange`](Self::exchange) for a caller that keeps the deadline
    /// itself.
    pub(crate) async fn send(&self, request: Request<Bytes>) -> Result<Response<Bytes>, String> {
        match self.http.send(request).await {
            Err(error) => Err(error.to_string()),
            Ok(response) if response.body().len() > MAX_RESPONSE_BYTES => {
                Err(format!("response body exceeded {MAX_RESPONSE_BYTES} bytes"))
            }
            Ok(response) => Ok(response),
        }
    }

    pub(crate) fn request(
        method: http::Method,
        url: &str,
        bearer: Option<&str>,
        body: Option<Bytes>,
    ) -> Result<Request<Bytes>, String> {
        let mut builder = Request::builder()
            .method(method)
            .uri(url)
            .header(http::header::ACCEPT, "application/json");
        if let Some(token) = bearer {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        }
        builder
            .body(body.unwrap_or_default())
            .map_err(|error| error.to_string())
    }
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct PlatformError {
    #[serde(default)]
    pub error: PlatformErrorBody,
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct PlatformErrorBody {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

impl PlatformError {
    pub(crate) fn parse(body: &[u8]) -> Self {
        serde_json::from_slice(body).unwrap_or_default()
    }
}
