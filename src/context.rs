use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::claims::{Principal, SignedContext, Subject};
use crate::error::Error;
use crate::events::TrackOptions;
use crate::permissions::permission_satisfies;
use crate::platform::Environment;
use crate::properties::EventProperties;
use crate::shared::Shared;
use crate::usage::{lock, ReportError, ReportResult, Reporter, StreamMeter, Usage};
use crate::vocabulary::{CredentialKind, ErrorCode, MemberVia};

/// A request the gateway signed and this SDK verified. It says who the caller
/// is and reports what the request used.
///
/// The framework integrations attach one to every request they let through.
/// It is cheap to clone and can be moved into a task that outlives the
/// handler, to report usage for work finished later.
#[derive(Clone)]
pub struct Context(Arc<Inner>);

pub(crate) struct Verified {
    pub environment: Environment,
    pub environment_epoch: i64,
    pub report_url: String,
    pub request_id: String,
    pub business_id: String,
    pub backend_id: String,
    pub route_id: String,
    pub policy_version: String,
    pub signed_at: i64,
    pub body_hash: String,
    pub principal: Option<Principal>,
    pub signed_context: Option<SignedContext>,
}

struct Inner {
    verified: Verified,
    shared: Arc<Shared>,
    reporter: Arc<Reporter>,
    stream_warning: Option<&'static str>,
    meter: Mutex<Option<StreamMeter>>,
}

impl Context {
    pub(crate) fn new(
        verified: Verified,
        shared: Arc<Shared>,
        reporter: Arc<Reporter>,
        stream_warning: Option<&'static str>,
    ) -> Self {
        reporter.configure_costs(Arc::clone(&shared.warn));
        Self(Arc::new(Inner {
            verified,
            shared,
            reporter,
            stream_warning,
            meter: Mutex::new(None),
        }))
    }

    /// The environment the request was made in.
    pub fn environment(&self) -> &Environment {
        &self.0.verified.environment
    }

    /// The version of the environment the request was signed for. It changes
    /// when an environment is deleted and created again under the same name.
    pub fn environment_epoch(&self) -> i64 {
        self.0.verified.environment_epoch
    }

    /// Where usage for this customer is reported after the response, signed
    /// by the gateway. Save it with work that outlives the request and pass
    /// it to
    /// [`Client::report_background_usage`](crate::Client::report_background_usage).
    pub fn report_url(&self) -> &str {
        &self.0.verified.report_url
    }

    /// The id of this request across the platform.
    pub fn request_id(&self) -> &str {
        &self.0.verified.request_id
    }

    /// The business the request was made to.
    pub fn business_id(&self) -> &str {
        &self.0.verified.business_id
    }

    /// The backend the gateway routed the request to.
    pub fn backend_id(&self) -> &str {
        &self.0.verified.backend_id
    }

    /// The id of the route the gateway matched.
    pub fn route_id(&self) -> &str {
        &self.0.verified.route_id
    }

    /// The version of the business's policy the gateway applied.
    pub fn policy_version(&self) -> &str {
        &self.0.verified.policy_version
    }

    /// When the gateway signed the request.
    pub fn signed_at(&self) -> SystemTime {
        let seconds = self.0.verified.signed_at;
        let offset = Duration::from_secs(seconds.unsigned_abs());
        if seconds >= 0 {
            SystemTime::UNIX_EPOCH + offset
        } else {
            SystemTime::UNIX_EPOCH - offset
        }
    }

    /// The signed hash of the request body, or `"STREAM"` for a body whose
    /// content type is exempt from hashing.
    pub fn body_hash(&self) -> &str {
        &self.0.verified.body_hash
    }

    /// The verified caller, or `None` when the request carried none. Use
    /// [`require_principal`](Self::require_principal) to refuse such a
    /// request.
    pub fn principal(&self) -> Option<&Principal> {
        self.0.verified.principal.as_ref()
    }

    /// The claims the caller was derived from.
    pub fn signed_context(&self) -> Option<&SignedContext> {
        self.0.verified.signed_context.as_ref()
    }

    /// The caller's permissions. `None` means the request carried no
    /// permission set, which holds no permission.
    pub fn permissions(&self) -> Option<&[String]> {
        self.signed_context()?.permissions.as_deref()
    }

    /// The permissions the business allows by default for this request.
    pub fn unassigned_product_permissions(&self) -> &[String] {
        self.signed_context()
            .and_then(|context| context.unassigned_product_permissions.as_deref())
            .unwrap_or_default()
    }

    /// The caller's role keys, for display and audit.
    pub fn roles(&self) -> &[String] {
        self.signed_context()
            .and_then(|context| context.roles.as_deref())
            .unwrap_or_default()
    }

    /// The caller, or a `principal_required` error (401) when the request is
    /// verified but carries none.
    pub fn require_principal(&self) -> Result<&Principal, Error> {
        self.principal().ok_or_else(|| {
            Error::new(
                ErrorCode::PrincipalRequired,
                "the request is verified but carries no caller identity",
            )
        })
    }

    /// Whether the caller holds a permission. A request with no permission
    /// set holds none, whether or not it carries a caller.
    ///
    /// The gateway has already enforced a route's required permission. Use
    /// this for finer checks inside a handler, such as field-level rules.
    #[must_use]
    pub fn has_permission(&self, key: &str) -> bool {
        let Some(permissions) = self.permissions() else {
            return false;
        };
        permission_satisfies(key, permissions)
            || permission_satisfies(key, self.unassigned_product_permissions())
    }

    /// A `permission_denied` error (403) unless the caller holds the
    /// permission.
    pub fn require_permission(&self, key: &str) -> Result<(), Error> {
        if self.has_permission(key) {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::PermissionDenied,
            format!("missing required permission: {key}"),
        )
        .permission(key))
    }

    /// The member's id, or a `member_subject_required` error (403) for a
    /// service account or a request with no caller.
    pub fn require_member(&self) -> Result<&str, Error> {
        match self.principal().map(|principal| &principal.subject) {
            Some(Subject::Member { member_id, .. }) => Ok(member_id),
            _ => Err(Error::new(
                ErrorCode::MemberSubjectRequired,
                "this operation requires a member subject (a user session or a personal key)",
            )),
        }
    }

    /// The service account's id, or a `service_subject_required` error (403)
    /// for a member or a request with no caller.
    pub fn require_service(&self) -> Result<&str, Error> {
        match self.principal().map(|principal| &principal.subject) {
            Some(Subject::Service {
                service_account_id, ..
            }) => Ok(service_account_id),
            _ => Err(Error::new(
                ErrorCode::ServiceSubjectRequired,
                "this operation requires a service subject (an org-owned service-account key)",
            )),
        }
    }

    /// How the caller authenticated, or `None` when the request carried no
    /// caller.
    #[must_use]
    pub fn credential_kind(&self) -> Option<CredentialKind> {
        Some(match &self.principal()?.subject {
            Subject::Member {
                via: MemberVia::Session,
                ..
            } => CredentialKind::PortalSession,
            _ => CredentialKind::ApiKey,
        })
    }

    /// Records what the request used. Pass one [`Usage`], or every
    /// measurement for the request as an array or `Vec`. A request carries
    /// at most 50 measurements in all.
    ///
    /// While the response has not started, usage is attached to it as signed
    /// headers and no network call is made. After that, such as when
    /// streaming or from a task that outlives the handler, it is delivered
    /// with one call to the platform. That call is not interrupted when this
    /// future is dropped.
    ///
    /// ```no_run
    /// # async fn example(fs: farthershore_backend::Context) -> Result<(), farthershore_backend::ReportError> {
    /// use farthershore_backend::Usage;
    ///
    /// fs.report(Usage::meter("model_usage").value("input_tokens", 1200)).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn report(
        &self,
        usage: impl IntoIterator<Item = Usage>,
    ) -> Result<ReportResult, ReportError> {
        self.0.reporter.report(usage.into_iter().collect()).await
    }

    /// Reports your own cost statement for unit economics, never billing.
    #[doc(hidden)]
    pub fn cost(
        &self,
        category: &str,
        options: crate::costs::CostOptions,
    ) -> Result<(), crate::costs::ProductCostError> {
        self.0.reporter.cost(category, options)
    }

    /// Records that something happened for this customer, for analytics: a
    /// report was exported, a search found nothing.
    ///
    /// Events are analytics only. They are never billed and need no
    /// declaration in your business. This never fails and never panics: an
    /// event that cannot be recorded is dropped, and a warning in your logs
    /// says why ([`ClientBuilder::on_warning`](crate::ClientBuilder::on_warning)).
    ///
    /// `name` is lowercase words joined by dots, such as `report.exported`.
    /// `properties` holds up to 8 values that describe the event; one that
    /// cannot be stored is left out with a warning and the event keeps the
    /// rest.
    ///
    /// The SDK sends the event to Farther Shore in the background. Your
    /// response never waits for it. Nothing about the response changes that:
    /// the event is sent whether or not the request reports usage, when the
    /// handler fails, and when the caller has gone away.
    /// [`Client::flush`](crate::Client::flush) waits for every event being
    /// sent when it is called, and
    /// [`Client::shutdown`](crate::Client::shutdown) for every event still
    /// being sent. On a host that freezes your code once it has answered, do
    /// the work in a function of its own, then flush on its result before the
    /// handler returns, so an event of a handler that fails is delivered too.
    ///
    /// The event is recorded for the customer who made the request. A
    /// request with no customer records none, and a warning says so. Only
    /// events from production are kept: an event from a preview is
    /// discarded, with no warning.
    ///
    /// ```no_run
    /// # fn example(fs: farthershore_backend::Context) {
    /// use farthershore_backend::EventProperties;
    ///
    /// fs.track(
    ///     "report.exported",
    ///     EventProperties::new().set("format", "pdf").set("pages", 12),
    /// );
    /// # }
    /// ```
    ///
    /// With no request, such as in a background job, use
    /// [`Client::track`](crate::Client::track).
    pub fn track(&self, name: &str, properties: EventProperties) {
        self.track_with_options(name, properties, TrackOptions::default());
    }

    /// [`track`](Self::track) for an event that a retry must not record
    /// twice, or that happened at another time than now. The same name and
    /// dedupe key for the same customer records it once. With a dedupe key,
    /// also pass the time the event happened, so a retry on a later day is
    /// not counted again on that day.
    ///
    /// ```no_run
    /// # use std::time::SystemTime;
    /// # fn example(fs: farthershore_backend::Context, export_id: &str, finished_at: SystemTime) {
    /// use farthershore_backend::{EventProperties, TrackOptions};
    ///
    /// // A retried export records the event once.
    /// fs.track_with_options(
    ///     "report.exported",
    ///     EventProperties::new().set("format", "pdf"),
    ///     TrackOptions::new().dedupe_key(export_id).at(finished_at),
    /// );
    /// # }
    /// ```
    pub fn track_with_options(
        &self,
        name: &str,
        properties: EventProperties,
        options: TrackOptions,
    ) {
        self.0.reporter.track(name, &properties, options);
    }

    /// The meter for a response produced over time. Add to it as output is
    /// produced. When the response closes, the framework integration reports
    /// whatever was added and not yet reported, so a caller that disconnects
    /// mid-stream is still billed for what it received.
    ///
    /// A request has one meter: every call returns the same one.
    pub fn meter_stream(&self) -> StreamMeter {
        let mut meter = lock(&self.0.meter);
        if let Some(meter) = &*meter {
            return meter.clone();
        }
        let shared = Arc::clone(&self.0.shared);
        let created = StreamMeter::new(
            Arc::clone(&self.0.reporter),
            Arc::new(move |future| shared.spawn(future)),
            self.0.stream_warning,
        );
        *meter = Some(created.clone());
        drop(meter);
        if let Some(warning) = self.0.stream_warning {
            self.0
                .shared
                .warn(&format!("{warning} (route {})", self.route_id()));
        }
        created
    }

    /// Reports stream usage that was added but never reported, without
    /// waiting for it. [`Client::shutdown`](crate::Client::shutdown) waits
    /// for the delivery.
    ///
    /// The framework integrations call this when the response closes; call it
    /// yourself only when integrating a framework that has no integration.
    pub fn finish(&self) {
        let meter = lock(&self.0.meter).clone();
        // Ends the meter if nobody has; one that is already ending elsewhere
        // hands back the same outcome, so its report and the abandoned usage
        // cannot race for the one delivery.
        let mut outcome = meter.map(|meter| meter.start_end());
        // Most requests have nothing left to report: no task is started.
        let settled = outcome
            .as_ref()
            .is_none_or(|outcome| outcome.borrow().is_some());
        if settled && !self.0.reporter.has_abandoned() {
            self.0.reporter.warn_costs();
            return;
        }
        let reporter = Arc::clone(&self.0.reporter);
        let warn = Arc::clone(&self.0.shared.warn);
        self.0.shared.spawn_warning(Box::pin(async move {
            let mut failure = None;
            if let Some(outcome) = &mut outcome {
                if let Ok(settled) = outcome.wait_for(Option::is_some).await {
                    failure = settled.as_ref().and_then(|result| result.clone().err());
                }
            }
            if let Err(error) = reporter.deliver_abandoned().await {
                failure.get_or_insert(error);
            }
            if let Some(error) = failure {
                if !reporter.delivery_logged(&error) {
                    let code = match &error {
                        ReportError::Invalid { code, .. } => code.as_str(),
                        ReportError::NotRecorded { .. } => "not_recorded",
                    };
                    return Some((warn, format!("stream usage was not recorded: {code}")));
                }
            }
            None
        }));
        self.0.reporter.warn_costs();
    }

    /// Drops the usage of a request whose handler failed before it answered:
    /// what was stamped for the response and what the stream meter holds.
    /// Does nothing once the response's headers were handed over.
    pub(crate) fn discard_unsent(&self) {
        if !self.0.reporter.headers_open() {
            return;
        }
        if let Some(meter) = lock(&self.0.meter).clone() {
            meter.discard();
        }
        self.0.reporter.discard_unsent();
    }

    /// Marks the response headers as never sent. See
    /// `Reporter::abandon_headers`.
    pub(crate) fn abandon_headers(&self) {
        self.0.reporter.abandon_headers();
    }

    /// Closes the response lane and returns the headers to send.
    pub(crate) fn take_headers(&self) -> Vec<(http::HeaderName, http::HeaderValue)> {
        self.0
            .reporter
            .lane
            .as_ref()
            .map(crate::usage::ResponseLane::close)
            .unwrap_or_default()
    }

    /// Counts this request's response as open until the result is dropped.
    pub(crate) fn hold(&self) -> crate::shared::Pending {
        crate::shared::Pending::open_response(&self.0.shared)
    }

    /// Ends the meter on the response headers when the response is complete
    /// and they are still open.
    pub(crate) async fn finish_before_response(&self) {
        let meter = lock(&self.0.meter).clone();
        if let Some(meter) = meter {
            // The context holds one clone and this function another. Any more
            // belong to a stream or task that may still add usage, so the
            // meter is left open for when the response closes.
            if !meter.is_ended() && !meter.is_held_elsewhere(2) && self.0.reporter.headers_open() {
                if let Err(error) = meter.end().await {
                    if !self.0.reporter.delivery_logged(&error) {
                        let code = match &error {
                            ReportError::Invalid { code, .. } => code.as_str(),
                            ReportError::NotRecorded { .. } => "not_recorded",
                        };
                        self.0
                            .shared
                            .warn(&format!("stream usage was not recorded: {code}"));
                    }
                }
            }
        }
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("request_id", &self.request_id())
            .field("route_id", &self.route_id())
            .field("principal", &self.principal())
            .finish_non_exhaustive()
    }
}

/// A verified request that carries a caller.
///
/// With the `axum` or `actix-web` feature it is an extractor: a handler that
/// takes a `Caller` runs only for a request with a caller, and any other
/// request is answered with `principal_required` (401) before the handler
/// runs. It dereferences to the request's [`Context`].
///
/// Without a framework, convert a [`Context`] with `Caller::try_from`.
#[derive(Clone, Debug)]
pub struct Caller {
    context: Context,
    principal: Principal,
    claims: SignedContext,
}

impl Caller {
    /// The verified caller.
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The customer organization's stable id.
    pub fn org_id(&self) -> &str {
        &self.principal.org_id
    }

    /// The claims the caller was derived from.
    pub fn claims(&self) -> &SignedContext {
        &self.claims
    }

    /// The request's context.
    pub fn into_context(self) -> Context {
        self.context
    }
}

impl TryFrom<Context> for Caller {
    type Error = Error;

    fn try_from(context: Context) -> Result<Self, Error> {
        let principal = context.require_principal()?.clone();
        // A principal is only ever derived from signed claims.
        let claims = context.signed_context().cloned().ok_or_else(|| {
            Error::new(
                ErrorCode::ContextUnverified,
                "the request carries a principal without its signed source claims",
            )
        })?;
        Ok(Self {
            context,
            principal,
            claims,
        })
    }
}

impl std::ops::Deref for Caller {
    type Target = Context;

    fn deref(&self) -> &Context {
        &self.context
    }
}
