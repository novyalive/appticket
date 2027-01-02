//! The HTTP API the agents' UI uses. Its OpenAPI specification is served at /api/openapi.json.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    middleware::from_fn_with_state,
    response::{IntoResponse, Response},
    routing::get,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use time::Date;
use utoipa::{OpenApi, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::actor::Actor;
use crate::auth::{self, Activity, SESSION_COOKIE, SessionLimits, SignedIn};
use crate::installation_key::InstallationKey;
use crate::known_browsers::{self, Marks};
use crate::mail_status::MailStatus;
use crate::outbound::Sender;
use crate::pages::PageEnd;
use crate::passwords::{PasswordRefused, Passwords, Turn};
use crate::security_record::Recording;
use crate::security_record::retention::RetentionNotConfirmed;
use crate::sign_in_limits::{Attempt, Checked, CountedAttempt, SignInLimits, Tried};
use crate::sign_in_under_way::{self, SignIn, SignInStep, Try};
use crate::slas::{Day, PriorityTime, SlaRefused, year_month_day};
use crate::solution::{OutgoingMail, SolutionRefused};
use crate::spreadsheet::Language;
use crate::ticket_deadlines::Kind;
use crate::two_step_sign_in::{TwoStepRefused, require_checkable};
use crate::waiting::WaitingRefused;
use crate::working_time::NoAnswer;
use acting_agent::ActingAgent;
use client_address::ClientAddress;

mod acting_agent;
mod addon;
mod addon_catalog;
mod addon_conflicts;
mod addon_names;
mod admin;
mod browser_headers;
mod catalog;
mod client_address;
mod customers;
mod directory;
pub mod exports;
mod figures_per_agent;
mod identity_provider;
mod imports;
mod inbox;
mod own_pages;
mod password_links;
mod personal_data;
mod portal;
mod portal_identity_provider;
mod remote_access;
mod security_record;
mod slas;
mod statistics;
mod ticket_work_recording;
mod tickets;
mod topics;
mod two_step_sign_in;
mod web;
pub mod what_ifs;

pub use browser_headers::{FrameAncestors, parse_frame_ancestors};
pub use client_address::{TrustedProxies, parse_proxies};
pub use identity_provider::connect as connect_identity_provider;
pub use own_pages::OwnOrigin;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Help desk core API",
        description = "API of the help desk core.\n\nAn agent's requests carry the session \
            cookie `hd_session`. A request that also carries the header `hd-refresh`, with any \
            value, is one the UI makes on its own, such as a periodic refresh: it needs a live \
            session, on every route, but is no activity of the agent's and does not keep the \
            session open (ADR 0013).\n\nA sign-in whose password was right and that has steps left \
            carries the cookie `hd_sign_in` instead, which opens only the routes under \
            `/api/session/under-way`.\n\nA requester's requests to the portal's API, under \
            `/api/portal`, carry the session cookie `hd_portal_session` instead, which the \
            browser sends there only; each cookie opens its own API and not the other. The \
            header `hd-refresh` means the same there.\n\nA request with any of these cookies that changes \
            something (any method but GET, HEAD and OPTIONS) is taken only from the \
            installation's own pages, on every route: one that the browser says another site \
            started, in `Sec-Fetch-Site` or, without it, in `Origin`, is refused (403) with the \
            `code` `not_from_own_pages` before anything is read or changed. A request with \
            neither header, or without the cookies, such as an add-on's, is not checked."
    ),
    components(schemas(
        TicketStateChangedEvent,
        crate::live_details::LiveDetails,
        crate::asset_states::AssetStatesAnswer,
        crate::remote_access::RemoteAccessLinkRequest,
        crate::remote_access::RemoteAccessLinkAnswer,
        crate::remote_access::RemoteAccessRefused,
        crate::faults::Reason,
        crate::faults::EndedBy
    ))
)]
struct ApiDoc;

/// The body of a `ticket.state_changed` delivery to an add-on.
#[derive(ToSchema)]
#[allow(dead_code)] // Only describes the body in the specification.
struct TicketStateChangedEvent {
    /// The same on every retry: skip an id already handled.
    id: Uuid,
    /// `ticket.state_changed`.
    kind: String,
    created_at: time::OffsetDateTime,
    data: crate::tickets::TicketStateChanged,
}

/// The specification with the events the core sends to add-ons as webhooks (sdk/README.md).
fn with_events(mut spec: utoipa::openapi::OpenApi) -> utoipa::openapi::OpenApi {
    use utoipa::openapi::{
        ContentBuilder, HttpMethod, PathItem, PathsBuilder, Ref, Required, Response,
        path::OperationBuilder, request_body::RequestBodyBuilder,
    };
    let operation = OperationBuilder::new()
        .summary(Some("A ticket's state changed"))
        .description(Some(
            "Sent as `POST <url>/events` to the add-ons registered for `ticket.state_changed`, \
             signed with the add-on's event secret and retried until the add-on answers 2xx.",
        ))
        .request_body(Some(
            RequestBodyBuilder::new()
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(Some(Ref::from_schema_name("TicketStateChangedEvent")))
                        .build(),
                )
                .required(Some(Required::True))
                .build(),
        ))
        .response(
            "2XX",
            Response::new("Delivered: the core does not send it again."),
        )
        .build();
    spec.webhooks = Some(
        PathsBuilder::new()
            .path(
                crate::addons::TICKET_STATE_CHANGED,
                PathItem::new(HttpMethod::Post, operation),
            )
            .path(
                "live_details",
                PathItem::new(HttpMethod::Get, live_details()),
            )
            .path(
                "asset_states",
                PathItem::new(HttpMethod::Get, asset_states()),
            )
            .path(
                "remote_access",
                PathItem::new(HttpMethod::Post, remote_access_link()),
            )
            .build(),
    );
    spec
}

/// A path or header parameter of a request the core makes of an add-on.
fn addon_parameter(
    name: &str,
    place: utoipa::openapi::path::ParameterIn,
    description: &str,
) -> utoipa::openapi::path::Parameter {
    use utoipa::openapi::{
        Required,
        path::ParameterBuilder,
        schema::{ObjectBuilder, Type},
    };
    ParameterBuilder::new()
        .name(name)
        .parameter_in(place)
        .required(Required::True)
        .description(Some(description))
        .schema(Some(ObjectBuilder::new().schema_type(Type::String)))
        .build()
}

/// The request the core makes of an add-on for a link to one view of an asset (sdk/README.md,
/// "Remote access").
fn remote_access_link() -> utoipa::openapi::path::Operation {
    use utoipa::openapi::{
        ContentBuilder, Ref, Required, Response, path::OperationBuilder, path::ParameterIn,
        request_body::RequestBodyBuilder,
    };
    let json = |schema: &str| {
        ContentBuilder::new()
            .schema(Some(Ref::from_schema_name(schema)))
            .build()
    };
    OperationBuilder::new()
        .summary(Some("A link to one view of an asset"))
        .description(Some(format!(
            "Asked as `POST <url>/assets/{{reference}}/remote-access` of the add-on an agent opens \
             remote access through, which offers the view in its live details, once the core has \
             checked the agent's permission and customer access and recorded the remote session. \
             The core waits {} seconds at most; any answer but these two, or none in time, is the \
             add-on's failure, recorded so. The link goes to the agent's browser only: the core \
             neither keeps nor logs it.",
            crate::remote_access::LINK_TIMEOUT.as_secs(),
        )))
        .parameter(addon_parameter(
            "reference",
            ParameterIn::Path,
            "The add-on's reference for the asset, percent-encoded as one path segment.",
        ))
        .parameter(addon_parameter(
            crate::addons::HEADER_TIMESTAMP,
            ParameterIn::Header,
            "Seconds since the Unix epoch when the core asked.",
        ))
        .parameter(addon_parameter(
            crate::addons::HEADER_SIGNATURE,
            ParameterIn::Header,
            "`sha256=` and the hex HMAC-SHA-256 of `<hd-timestamp>.POST \
             /assets/<reference>/remote-access`, a line feed and the raw body, the reference not \
             percent-encoded, keyed with the add-on's event secret.",
        ))
        .request_body(Some(
            RequestBodyBuilder::new()
                .content("application/json", json("RemoteAccessLinkRequest"))
                .required(Some(Required::True))
                .build(),
        ))
        .response(
            "200",
            Response::builder()
                .description("The link, its end and the add-on's identifier for the session.")
                .content("application/json", json("RemoteAccessLinkAnswer"))
                .build(),
        )
        .response(
            "409",
            Response::builder()
                .description("The add-on gives no link, for the reason it names.")
                .content("application/json", json("RemoteAccessRefused"))
                .build(),
        )
        .build()
}

/// The read the core makes of an add-on for an asset's live details (sdk/README.md).
fn live_details() -> utoipa::openapi::path::Operation {
    use utoipa::openapi::{
        ContentBuilder, Ref, Response,
        path::{OperationBuilder, ParameterIn},
    };
    OperationBuilder::new()
        .summary(Some("The live details of an asset"))
        .description(Some(format!(
            "Asked as `GET <url>/assets/{{reference}}` of the source of an asset and of each \
             add-on linked to it, each with its own reference for the asset, whenever agents look \
             at the asset; at most {} reads \
             of one add-on at once. The core waits {} seconds at most; an add-on that does not \
             answer in time, answers another status (404 too) or something that is not live \
             details has its details shown as unavailable. A label may also be a single string, \
             taken as English. A key the core does not know is left out. Instants are RFC 3339.",
            crate::live_details::READS_PER_ADDON,
            crate::live_details::TIMEOUT.as_secs(),
        )))
        .parameter(addon_parameter(
            "reference",
            ParameterIn::Path,
            "The add-on's reference for the asset, percent-encoded as one path segment.",
        ))
        .parameter(addon_parameter(
            crate::addons::HEADER_TIMESTAMP,
            ParameterIn::Header,
            "Seconds since the Unix epoch when the core asked.",
        ))
        .parameter(addon_parameter(
            crate::addons::HEADER_SIGNATURE,
            ParameterIn::Header,
            "`sha256=` and the hex HMAC-SHA-256 of `<hd-timestamp>.GET /assets/<reference>`, \
             the reference not percent-encoded, keyed with the add-on's event secret.",
        ))
        .response(
            "200",
            Response::builder()
                .description("The asset's live details.")
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(Some(Ref::from_schema_name("LiveDetails")))
                        .build(),
                )
                .build(),
        )
        .build()
}

/// The bulk read the core makes of an add-on for the states of all its assets (sdk/README.md).
fn asset_states() -> utoipa::openapi::path::Operation {
    use crate::asset_states::{KEPT, MAX_ANSWER_BYTES, MAX_ASSETS, TIMEOUT};
    use utoipa::openapi::{
        ContentBuilder, Ref, Response,
        path::{OperationBuilder, ParameterIn},
    };
    OperationBuilder::new()
        .summary(Some("The states of all the add-on's assets"))
        .description(Some(format!(
            "Optional. Asked as `GET <url>/assets` of each switched-on add-on that is the source \
             of, or is linked to, an asset in the agents' asset list, problem count or single \
             asset read, or an asset of a ticket in the agents' ticket list, for every asset it \
             supplies or is linked to. The core waits {} seconds at most and keeps the \
             answer, or the lack of one, {} seconds in memory, never in the database, shared by \
             every agent, with one read of an add-on at a time. An add-on that does not answer in \
             time has no answer for its assets; one that answers another status (404 too, as one \
             that does not offer the read) or something that is not asset states (an unknown \
             state, more than {MAX_ASSETS} assets, more than {} MiB) gives them no state. An asset \
             it leaves out has no answer from it. A summary may also be a single string, taken as \
             English.",
            TIMEOUT.as_secs(),
            KEPT.as_secs(),
            MAX_ANSWER_BYTES / (1024 * 1024),
        )))
        .parameter(addon_parameter(
            crate::addons::HEADER_TIMESTAMP,
            ParameterIn::Header,
            "Seconds since the Unix epoch when the core asked.",
        ))
        .parameter(addon_parameter(
            crate::addons::HEADER_SIGNATURE,
            ParameterIn::Header,
            "`sha256=` and the hex HMAC-SHA-256 of `<hd-timestamp>.GET /assets`, keyed with the \
             add-on's event secret.",
        ))
        .response(
            "200",
            Response::builder()
                .description("The state of each of its assets.")
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(Some(Ref::from_schema_name("AssetStatesAnswer")))
                        .build(),
                )
                .build(),
        )
        .build()
}

/// What every handler can reach.
#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    /// The help desk's own address, when sending mail is configured.
    pub sender: Option<Sender>,
    /// What reading and sending mail last did.
    pub mail: MailStatus,
    /// What judges, hashes and checks agents' passwords.
    pub passwords: Passwords,
    /// The limits on failed sign-ins.
    pub sign_in_limits: SignInLimits,
    /// How long agents' sessions last.
    pub session_limits: SessionLimits,
    /// What encrypts the secrets of agents' apps.
    pub installation_key: InstallationKey,
    /// The reverse proxies whose forwarded client addresses are believed.
    pub trusted_proxies: TrustedProxies,
    /// Where the installation's own pages are, which changes with a session are taken from.
    pub own_origin: OwnOrigin,
    /// What the messages to the syslog server say they come from ([`crate::security_record::hostname`]).
    pub syslog_hostname: String,
    /// The OpenID Connect identity provider agents may sign in through, when configured.
    pub identity_provider: Option<Arc<crate::oidc::Provider>>,
    /// What signing in through the identity provider last did, when one is configured.
    pub identity_provider_activity: Option<crate::mail_status::Tracker>,
    /// The identity provider for requesters, which they may sign in to the portal through, when
    /// configured.
    pub portal_identity_provider: Option<Arc<crate::oidc::Provider>>,
    /// The client the core calls add-ons with ([`crate::addons::http_client`]).
    pub addon_client: reqwest::Client,
    /// The time tickets are opened, written on and changed at, remote sessions are recorded and read
    /// by, the entries of the activity record dated by, the add-ons' bulk reads of asset states
    /// kept, and the values of live details told current or old.
    pub clock: crate::clock::Clock,
    /// The add-ons' bulk reads of asset states, kept in memory and shared by every agent.
    pub asset_states: crate::asset_states::Cache,
    /// Where requesters' sign-in links lead and who sends them, when the deployment says both.
    pub portal_links: Option<crate::portal::LinkSender>,
    /// The same for the links with which agents choose a new password, when the deployment says both.
    pub password_links: Option<crate::password_links::PasswordLinkSender>,
    /// Work a request leaves running once it has answered, such as sending a sign-in link, so
    /// that how long the answer takes says nothing of it, or that goes on without whoever asked
    /// ([`AppState::to_its_end`]); tests wait for it here.
    pub after_answer: tokio_util::task::TaskTracker,
    /// The turns that the files agents export take.
    pub exports: exports::Exports,
    /// The turns that the what-ifs of the SLAs being edited take.
    pub what_ifs: what_ifs::WhatIfs,
    pub syslog_tries: security_record::SyslogTries,
    /// The turns to write when add-ons last used their tokens.
    pub token_uses: crate::addons::token::UsesBeingWritten,
}

impl AppState {
    /// Whether the help desk sends mail, which decides how a ticket is resolved.
    pub fn outgoing_mail(&self) -> OutgoingMail {
        match self.sender {
            Some(_) => OutgoingMail::Configured,
            None => OutgoingMail::NotConfigured,
        }
    }

    /// What `by` does, to be recorded by this core's clock.
    pub(crate) fn recording<'a>(&'a self, by: &'a Actor) -> Recording<'a> {
        Recording {
            by,
            clock: &self.clock,
        }
    }

    /// Does `work` to its end, also when whoever asked goes away before the answer: a request nobody
    /// waits for is dropped wherever it has got to. A core that stops gives it the short while it
    /// gives the work left after the answers.
    async fn to_its_end<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, tokio::task::JoinError> {
        self.after_answer.spawn(work).await
    }

    /// Counts an attempt by `actor` at the password of `account`, from `address` and in the browser that has
    /// `marks`, and waits until the password may be checked, which then goes on to its end. The waiting
    /// ends when whoever asked goes away, and gives up their place; the attempt has been counted, and
    /// stays so.
    async fn attempt(
        &self,
        actor: &Actor,
        account: &str,
        marks: &Marks,
        address: IpAddr,
    ) -> Result<(Attempt, Turn), ApiError> {
        let tried = Tried::Password(account.to_owned());
        let attempt = self.count_attempt(actor, tried, marks, address).await?;
        Ok((attempt, self.passwords.turn().await?))
    }

    /// As [`AppState::attempt`], for what is checked without working out a password.
    async fn count_attempt(
        &self,
        actor: &Actor,
        tried: Tried,
        marks: &Marks,
        address: IpAddr,
    ) -> Result<Attempt, ApiError> {
        let (core, actor) = (self.clone(), actor.clone());
        let marks = marks.clone();
        let counted = self.to_its_end(async move {
            core.sign_in_limits
                .count(&core.db, core.recording(&actor), &tried, &marks, address)
                .await
        });
        let attempt = match counted.await?? {
            CountedAttempt::Allowed(attempt) => attempt,
            CountedAttempt::Refused { retry_after } => {
                return Err(ApiError::TooManySignIns { retry_after });
            }
        };
        self.sign_in_limits.wait(&attempt).await;
        Ok(attempt)
    }
}

#[cfg(test)]
impl AppState {
    pub fn for_tests(db: &PgPool) -> AppState {
        AppState {
            addon_client: crate::addons::http_client().expect("an HTTP client"),
            db: db.clone(),
            sender: Some(crate::testing::sender()),
            mail: MailStatus::default(),
            passwords: Passwords::for_tests(),
            sign_in_limits: SignInLimits::for_tests(5, std::time::Duration::from_secs(15 * 60)),
            session_limits: SessionLimits::for_tests(),
            installation_key: InstallationKey::for_tests(),
            trusted_proxies: TrustedProxies::default(),
            own_origin: OwnOrigin::default(),
            syslog_hostname: crate::security_record::hostname(Some("https://helpdesk.example.com")),
            identity_provider: None,
            identity_provider_activity: None,
            portal_identity_provider: None,
            clock: crate::clock::Clock::shifted(),
            asset_states: crate::asset_states::Cache::default(),
            portal_links: Some(crate::portal::LinkSender::new(
                "https://helpdesk.example.com",
                crate::testing::sender(),
            )),
            password_links: Some(crate::password_links::PasswordLinkSender::new(
                "https://helpdesk.example.com",
                crate::testing::sender(),
                None,
            )),
            after_answer: tokio_util::task::TaskTracker::new(),
            exports: Default::default(),
            what_ifs: Default::default(),
            syslog_tries: Default::default(),
            token_uses: Default::default(),
        }
    }

    /// Waits until the work requests left running once they answered is done.
    pub async fn settle(&self) {
        self.after_answer.close();
        self.after_answer.wait().await;
        self.after_answer.reopen();
    }
}

/// All that the core serves: the API, and the built UI from `web_dir` when given, which the sites
/// of `frame_ancestors` may show in a frame.
fn app(state: AppState, web_dir: Option<&Path>, frame_ancestors: &FrameAncestors) -> Router {
    let app = match web_dir {
        Some(dir) => web::with_web(router(state), dir),
        None => router(state),
    };
    // Outermost, so that no answer leaves without them.
    browser_headers::on_every_answer(app, frame_ancestors)
}

/// Listens on `listen` for [`serve`].
pub async fn listener(listen: SocketAddr) -> anyhow::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))
}

/// Serves the API on `listener`, and the built UI from `web_dir` when given, which the sites of
/// `frame_ancestors` may show in a frame, until the core is told to stop.
pub async fn serve(
    state: AppState,
    listener: tokio::net::TcpListener,
    web_dir: Option<PathBuf>,
    frame_ancestors: FrameAncestors,
) -> anyhow::Result<()> {
    let listen = listener.local_addr()?;
    let after_answer = state.after_answer.clone();
    if let Some(dir) = &web_dir {
        tracing::info!(dir = %dir.display(), "serving the UI");
    }
    let app = app(state, web_dir.as_deref(), &frame_ancestors);
    tracing::info!(%listen, "serving the HTTP API");
    // Each request carries its connection's address, which failed sign-ins are counted under.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("serving the HTTP API")?;
    // The requests have answered: what they left running, such as a sign-in link the page said
    // was on its way, gets a short while to end before the process does.
    if !finish_after_answers(&after_answer, AFTER_ANSWER_LIMIT).await {
        tracing::warn!(
            left = after_answer.len(),
            "stopping before the work requests left running ended, such as sending sign-in links"
        );
    }
    Ok(())
}

/// How long a core that stops waits, once the requests under way have ended (which has no limit of
/// its own), for the work they left running after they answered.
const AFTER_ANSWER_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Takes no more work and waits up to `limit` for the work left running to end; false when some
/// is still running.
async fn finish_after_answers(
    tracker: &tokio_util::task::TaskTracker,
    limit: std::time::Duration,
) -> bool {
    tracker.close();
    tokio::time::timeout(limit, tracker.wait()).await.is_ok()
}

/// Ctrl-C, or SIGTERM where there is one: a container's stop signal.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub fn openapi() -> utoipa::openapi::OpenApi {
    api_router().split_for_parts().1
}

/// The largest request that carries an agent's password, which is held in memory while the password waits
/// for its turn: also a password from before there was a longest one fits, unless it has thousands of
/// characters.
const PASSWORD_BODY_LIMIT: usize = 4 * 1024;

fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(with_events(ApiDoc::openapi()))
        .routes(routes!(health))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(current_session, sign_in, sign_out))
                .routes(routes!(change_password))
                .routes(routes!(leave_sign_in))
                .routes(routes!(choose_password))
                .routes(routes!(give_code))
                .merge(two_step_sign_in::routes())
                .merge(password_links::routes())
                .layer(DefaultBodyLimit::max(PASSWORD_BODY_LIMIT)),
        )
        .routes(routes!(time_left))
        .routes(routes!(switch_single_key_shortcuts))
        .routes(routes!(sign_in_options))
        .merge(identity_provider::routes())
        .merge(tickets::routes())
        .merge(inbox::routes())
        .merge(directory::routes())
        .merge(customers::routes())
        .merge(imports::routes())
        .merge(catalog::routes())
        .merge(topics::routes())
        .merge(slas::routes())
        .merge(statistics::routes())
        .merge(figures_per_agent::routes())
        .merge(personal_data::routes())
        .merge(remote_access::routes())
        .merge(security_record::routes())
        .merge(ticket_work_recording::routes())
        .merge(addon::routes())
        .merge(admin::routes())
        .merge(portal::routes())
        .merge(portal_identity_provider::routes())
}

#[expect(
    clippy::disallowed_methods,
    reason = "the specification is not in itself; reading it changes nothing"
)]
pub fn router(state: AppState) -> Router {
    let (router, spec) = api_router().split_for_parts();
    let own_origin = state.own_origin.clone();
    router
        .route("/api/openapi.json", get(move || async move { Json(spec) }))
        // Last, so that it is in front of every route.
        .layer(from_fn_with_state(own_origin, own_pages::required))
        .with_state(state)
}

/// Refuses what goes by e-mail, a reply that resolves its ticket included, while the help desk sends no
/// mail: what to set, and what to do until then.
const NO_MAIL: &str = "this help desk sends no mail: whoever installs it sets HD_MAIL_FROM and \
                       HD_SMTP_URL. Until then a ticket is resolved with an internal note";

/// Refuses resolving the children of a parent with internal notes while the help desk sends mail.
const MAIL_IS_SENT: &str = "this help desk sends mail: send the solution to the children's requesters \
                            as a message, without as_note";

/// An error answered to the client; details of internal errors go to the log only.
#[derive(Debug)]
pub enum ApiError {
    Unauthorized,
    /// A call with an add-on's token that ended.
    AddonTokenEnded {
        addon: String,
        ended_at: time::OffsetDateTime,
    },
    /// The request itself is malformed; the text says how.
    BadRequest(String),
    NotFound(&'static str),
    /// The request is well formed but breaks a rule; the text says which.
    Conflict(String),
    /// The agent's role does not allow the request, or it needs access to all customers, which the
    /// agent does not have, or the request is not one to answer, whoever sends it; the text says
    /// what.
    Forbidden(String),
    /// An address outside the customer's mail domains, which an agent with access to all customers
    /// registers.
    AddressOutsideDomains,
    /// A ticket is not put in Waiting without a reason, or an agreed intervention without its date
    /// or for a day that is past.
    Waiting(WaitingRefused),
    /// A ticket is not resolved without its solution, or not closed before it is resolved.
    Solution(SolutionRefused),
    /// A reply, or another message, asked for while the help desk sends no mail.
    NoMail,
    /// The children of a parent resolved with internal notes while the help desk sends mail.
    MailIsSent,
    /// An SLA, a value of the settings that go with the SLAs or a customer's own value does not
    /// change as asked.
    Sla(SlaRefused),
    /// A password for an agent that the rule does not take.
    Password(PasswordRefused),
    CurrentPasswordNeeded,
    /// Two-step sign-in not set up, or a code of it not taken.
    TwoStep(TwoStepRefused),
    /// A shorter retention time of the activity record that does not say how many entries it removes,
    /// or says fewer.
    RetentionNotConfirmed(RetentionNotConfirmed),
    AnonymisingNotConfirmed(String),
    /// A change of anonymising by itself, or the guided step after an upgrade, when it is not its turn.
    UpgradeStep(crate::error::Error, ProblemCode),
    /// A syslog server without encryption that does not say that whoever asks knows what that means.
    UnencryptedNotAcknowledged,
    /// A text begun before a passage was removed from the ticket.
    PassageRemoved,
    /// A passage to remove that the text does not have there any more.
    PassageChanged,
    /// The inbox searched by what is neither a whole address nor a whole domain.
    SenderNotWhole,
    /// All the messages of a sender to discard, by a number that is not of the database as it is now.
    CountAgain,
    /// Anonymising confirmed for something else than what it concerns now.
    AnonymisingChanged(String),
    /// Anonymising confirmed for who, or what, is anonymised already: the sentence that says so.
    AlreadyAnonymised(&'static str),
    /// A change with a session that the browser says another site started.
    NotFromOwnPages,
    /// Too many failed sign-ins: attempts are refused for `retry_after`.
    TooManySignIns {
        retry_after: std::time::Duration,
    },
    /// Too many sign-ins through the identity provider begun from the address and not finished: the
    /// first ends after `retry_after`.
    TooManySignInsBegun {
        retry_after: std::time::Duration,
    },
    /// Too many tries at the steps of an agent's sign-ins under way: refused for `retry_after`.
    TooManyTries {
        retry_after: std::time::Duration,
    },
    /// A local password while local sign-in is off: the same answer for every account.
    LocalSignInOff,
    /// A sign-in link asked for while the deployment does not say where links lead or who sends
    /// them: the same answer for every address.
    SignInLinksUnavailable,
    /// A sign-in link asked for while the e-mail link is off: the same answer for every address.
    SignInLinksOff,
    /// A link to choose a new password asked for while the deployment does not say where links lead or who
    /// sends them: the same answer for every address.
    PasswordLinksUnavailable,
    /// A password chosen with a link that does not work, whatever the reason.
    PasswordLinkEnded,
    /// An export whose turn did not come: others are being made, or read.
    TooManyExports,
    /// A what-if of an SLA whose turn did not come: others are being counted.
    TooManyWhatIfs,
    /// A what-if of an SLA given up, as it takes too long to count.
    WhatIfTooLong,
    /// A syslog server to be tried while as many as can be at once are.
    TooManySyslogTries,
    Internal(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(error: E) -> Self {
        ApiError::Internal(error.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut retry_after = None;
        let mut code = None;
        let mut field = None;
        let (status, error) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "not signed in".to_owned()),
            ApiError::AddonTokenEnded { addon, ended_at } => {
                code = Some(ProblemCode::AddonTokenEnded);
                let ended_at = crate::addons::token::rfc3339_utc(ended_at);
                (
                    StatusCode::UNAUTHORIZED,
                    format!(
                        "the add-on's token ended at {ended_at}: `hd addon new-token {addon}` makes a new \
                         one, with a new event secret, and the add-on needs both"
                    ),
                )
            }
            ApiError::BadRequest(why) => (StatusCode::BAD_REQUEST, why),
            ApiError::NotFound(what) => (StatusCode::NOT_FOUND, format!("{what} not found")),
            ApiError::Conflict(why) => (StatusCode::CONFLICT, why),
            ApiError::Forbidden(why) => (StatusCode::FORBIDDEN, why),
            ApiError::AddressOutsideDomains => {
                code = Some(ProblemCode::AddressOutsideDomains);
                (
                    StatusCode::FORBIDDEN,
                    crate::error::Error::AddressOutsideDomains.to_string(),
                )
            }
            ApiError::Waiting(why) => {
                code = Some(match why {
                    WaitingRefused::NoReason => ProblemCode::WaitingReasonMissing,
                    WaitingRefused::NoDate => ProblemCode::AgreedDateMissing,
                    WaitingRefused::PastDate => ProblemCode::AgreedDatePast,
                    WaitingRefused::NotWaiting => ProblemCode::TicketNotWaiting,
                });
                (StatusCode::CONFLICT, why.to_string())
            }
            ApiError::Solution(why) => {
                code = Some(match why {
                    SolutionRefused::NoReply
                    | SolutionRefused::NoNote
                    | SolutionRefused::NoNoteWithoutMail => ProblemCode::SolutionMissing,
                    SolutionRefused::NotResolved => ProblemCode::TicketNotResolved,
                });
                (StatusCode::CONFLICT, why.to_string())
            }
            ApiError::NoMail => {
                code = Some(ProblemCode::MailNotConfigured);
                (StatusCode::CONFLICT, NO_MAIL.to_owned())
            }
            ApiError::MailIsSent => {
                code = Some(ProblemCode::MailConfigured);
                (StatusCode::CONFLICT, MAIL_IS_SENT.to_owned())
            }
            ApiError::Sla(why) => {
                let (what, about) = sla_refusal(&why);
                code = Some(what);
                field = about;
                (StatusCode::CONFLICT, why.to_string())
            }
            ApiError::Password(why) => {
                code = Some(match why {
                    PasswordRefused::TooShort => ProblemCode::PasswordTooShort,
                    PasswordRefused::TooLong => ProblemCode::PasswordTooLong,
                    PasswordRefused::HasName => ProblemCode::PasswordHasName,
                    PasswordRefused::HasEmail => ProblemCode::PasswordHasEmail,
                    PasswordRefused::HasHelpDeskName => ProblemCode::PasswordHasHelpDeskName,
                    PasswordRefused::EasilyGuessed => ProblemCode::PasswordEasilyGuessed,
                    PasswordRefused::SameAsGiven => ProblemCode::PasswordSameAsGiven,
                });
                (StatusCode::CONFLICT, why.to_string())
            }
            ApiError::TwoStep(why) => {
                let (status, its_code) = match why {
                    TwoStepRefused::AlreadyOn => {
                        (StatusCode::CONFLICT, ProblemCode::TwoStepAlreadyOn)
                    }
                    TwoStepRefused::NotOn => (StatusCode::CONFLICT, ProblemCode::TwoStepNotOn),
                    TwoStepRefused::NoWorkingKey => {
                        (StatusCode::CONFLICT, ProblemCode::InstallationKeyNotWorking)
                    }
                    TwoStepRefused::SetupEnded => {
                        (StatusCode::CONFLICT, ProblemCode::AppSetupEnded)
                    }
                    TwoStepRefused::NewCodesEnded => {
                        (StatusCode::CONFLICT, ProblemCode::RecoveryCodesEnded)
                    }
                    TwoStepRefused::WrongCode => (StatusCode::FORBIDDEN, ProblemCode::WrongCode),
                    TwoStepRefused::AppCodesNotChecked => {
                        (StatusCode::CONFLICT, ProblemCode::AppCodesNotChecked)
                    }
                };
                code = Some(its_code);
                (status, why.to_string())
            }
            ApiError::RetentionNotConfirmed(why) => {
                code = Some(ProblemCode::RetentionNotConfirmed);
                (StatusCode::CONFLICT, why.to_string())
            }
            ApiError::AnonymisingNotConfirmed(why) => {
                code = Some(ProblemCode::AnonymisingNotConfirmed);
                (StatusCode::CONFLICT, why)
            }
            ApiError::UpgradeStep(why, its_code) => {
                code = Some(its_code);
                (StatusCode::CONFLICT, why.to_string())
            }
            ApiError::UnencryptedNotAcknowledged => {
                code = Some(ProblemCode::UnencryptedNotAcknowledged);
                (
                    StatusCode::CONFLICT,
                    crate::error::Error::UnencryptedNotAcknowledged.to_string(),
                )
            }
            ApiError::PassageRemoved => {
                code = Some(ProblemCode::PassageRemoved);
                (
                    StatusCode::CONFLICT,
                    crate::error::Error::PassageRemoved.to_string(),
                )
            }
            ApiError::PassageChanged => {
                code = Some(ProblemCode::PassageChanged);
                (
                    StatusCode::CONFLICT,
                    crate::error::Error::PassageChanged.to_string(),
                )
            }
            ApiError::SenderNotWhole => {
                code = Some(ProblemCode::SenderNotWhole);
                (
                    StatusCode::BAD_REQUEST,
                    "the sender must be a whole address, such as ada@example.com, or a whole \
                     domain, such as example.com"
                        .into(),
                )
            }
            ApiError::CurrentPasswordNeeded => {
                code = Some(ProblemCode::CurrentPasswordNeeded);
                (
                    StatusCode::CONFLICT,
                    crate::error::Error::CurrentPasswordNeeded.to_string(),
                )
            }
            ApiError::CountAgain => {
                code = Some(ProblemCode::CountAgain);
                (
                    StatusCode::CONFLICT,
                    crate::error::Error::CountAgain.to_string(),
                )
            }
            ApiError::AnonymisingChanged(now) => {
                code = Some(ProblemCode::AnonymisingChanged);
                (
                    StatusCode::CONFLICT,
                    crate::error::Error::AnonymisingChanged(now).to_string(),
                )
            }
            ApiError::AlreadyAnonymised(why) => {
                code = Some(ProblemCode::AlreadyAnonymised);
                (StatusCode::CONFLICT, why.to_owned())
            }
            ApiError::NotFromOwnPages => {
                code = Some(ProblemCode::NotFromOwnPages);
                (
                    StatusCode::FORBIDDEN,
                    "nothing was changed, as the browser says that the request does not come from \
                     the help desk's own pages: open the help desk at its usual address and try \
                     again"
                        .to_owned(),
                )
            }
            ApiError::TooManySignIns { retry_after: wait } => {
                retry_after = Some(whole_seconds(wait));
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many failed sign-ins: try again later".to_owned(),
                )
            }
            ApiError::TooManySignInsBegun { retry_after: wait } => {
                retry_after = Some(whole_seconds(wait));
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many sign-ins through the identity provider were begun from this address \
                     and not finished: try again later"
                        .to_owned(),
                )
            }
            ApiError::TooManyTries { retry_after: wait } => {
                retry_after = Some(whole_seconds(wait));
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many tries: try again later".to_owned(),
                )
            }
            ApiError::TooManyExports => {
                retry_after = Some(60);
                code = Some(ProblemCode::TooManyExports);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "other exports are being made: try again in a minute".to_owned(),
                )
            }
            ApiError::TooManyWhatIfs => {
                retry_after = Some(10);
                code = Some(ProblemCode::TooManyWhatIfs);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "how other SLAs would have gone is being counted: try again in a moment"
                        .to_owned(),
                )
            }
            ApiError::TooManySyslogTries => {
                retry_after = Some(15);
                code = Some(ProblemCode::TooManySyslogTries);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "other syslog servers are being tried: try again in a few seconds".to_owned(),
                )
            }
            ApiError::WhatIfTooLong => {
                code = Some(ProblemCode::WhatIfTooLong);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "how the SLA would have gone took too long to count: try again later, or save \
                     without it"
                        .to_owned(),
                )
            }
            ApiError::LocalSignInOff => {
                code = Some(ProblemCode::LocalSignInOff);
                (
                    StatusCode::FORBIDDEN,
                    "local sign-in is off: sign in through the identity provider".to_owned(),
                )
            }
            ApiError::SignInLinksUnavailable => {
                code = Some(ProblemCode::SignInLinksUnavailable);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the help desk cannot send sign-in links: write to it by e-mail".to_owned(),
                )
            }
            ApiError::SignInLinksOff => {
                code = Some(ProblemCode::SignInLinksOff);
                (
                    StatusCode::FORBIDDEN,
                    "signing in with an e-mail link is off: sign in through the identity provider"
                        .to_owned(),
                )
            }
            ApiError::PasswordLinksUnavailable => {
                code = Some(ProblemCode::PasswordLinksUnavailable);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the help desk cannot send links to choose a new password: ask an agent who manages \
                     agents for a password"
                        .to_owned(),
                )
            }
            ApiError::PasswordLinkEnded => {
                code = Some(ProblemCode::PasswordLinkEnded);
                (
                    StatusCode::CONFLICT,
                    "this link does not work any more: ask for another one on the sign-in page"
                        .to_owned(),
                )
            }
            ApiError::Internal(error) => {
                tracing::error!(error = format!("{error:#}"), "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_owned(),
                )
            }
        };
        let mut response = (
            status,
            Json(Problem {
                error: sentence(&error),
                code,
                field,
            }),
        )
            .into_response();
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

/// The code of a refusal about the SLAs, and the part of what was sent it is about, if one: see
/// [`Problem::field`].
fn sla_refusal(why: &SlaRefused) -> (ProblemCode, Option<String>) {
    let name = || Some("name".to_owned());
    let closed_days = || Some("closed_days".to_owned());
    let hours = |day: &Day| Some(format!("coverage.{}", day.name()));
    let time = |time: &PriorityTime| {
        let kind = match time.kind {
            Kind::FirstResponse => "first_response",
            Kind::Solution => "solution",
        };
        Some(format!("times.{}.{kind}", time.priority))
    };
    match why {
        SlaRefused::NameMissing => (ProblemCode::SlaNameMissing, name()),
        SlaRefused::NameTooLong => (ProblemCode::SlaNameTooLong, name()),
        SlaRefused::NameNotOnOneLine => (ProblemCode::SlaNameNotOnOneLine, name()),
        SlaRefused::NameTaken(_) => (ProblemCode::SlaNameTaken, name()),
        SlaRefused::RetiredRenamed | SlaRefused::RetiredEdited => {
            (ProblemCode::RetiredSlaChanged, None)
        }
        SlaRefused::HoursNotWritten(day) => (ProblemCode::DayHoursNotWritten, hours(day)),
        SlaRefused::ClosesBeforeItOpens(day) => (ProblemCode::DayClosesBeforeItOpens, hours(day)),
        SlaRefused::TwoIntervals(day) => (ProblemCode::DayWithTwoIntervals, hours(day)),
        SlaRefused::NoClosedDay => (ProblemCode::ClosedDayNotADay, closed_days()),
        SlaRefused::TooManyClosedDays => (ProblemCode::TooManyClosedDays, closed_days()),
        SlaRefused::TimeUnderOne(which) => (ProblemCode::SlaTimeUnderOne, time(which)),
        SlaRefused::TimeNotCounted(which, NoAnswer::NoCoverage) => {
            (ProblemCode::SlaTimeWithoutCoverage, time(which))
        }
        SlaRefused::TimeNotCounted(which, NoAnswer::TooFar) => {
            (ProblemCode::SlaTimeTooFar, time(which))
        }
        SlaRefused::InstallationTimeZone(_) => (ProblemCode::InstallationTimeZoneUnknown, None),
        SlaRefused::RetiredAsDefault => (ProblemCode::RetiredSlaAsDefault, None),
        SlaRefused::AlreadyRetired => (ProblemCode::SlaAlreadyRetired, None),
        SlaRefused::RetiringDefault => (ProblemCode::RetiringDefaultSla, None),
        SlaRefused::UnknownTimeZone => (ProblemCode::UnknownTimeZone, None),
        SlaRefused::ShareOutOfRange => (ProblemCode::ShareToRespectOutOfRange, None),
        SlaRefused::ThresholdOutOfRange => (ProblemCode::AtRiskOutOfRange, None),
    }
}

/// Whole seconds for `Retry-After`, rounded up, so that a client retrying then is not refused
/// again.
fn whole_seconds(wait: std::time::Duration) -> u64 {
    wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
}

/// Every error the API answers (bad request, forbidden, conflict, not found), shown as is:
/// capitalised and ending with a full stop. No message therefore starts with a name or other
/// data, which would lose its case: "the asset mac-03 is offline", not "mac-03 is offline"; "the
/// add-on meshcentral offers no desktop on …", not "meshcentral offers …".
fn sentence(text: &str) -> String {
    let mut chars = text.trim().chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// A day that a period starts or ends with.
fn day(written: &str) -> Result<Date, ApiError> {
    year_month_day(written).ok_or_else(|| {
        ApiError::BadRequest(
            "the days of a period are written as year, month and day, such as 2026-11-27, and are \
             days of the calendar"
                .into(),
        )
    })
}

/// The language of the agent who asks for a file.
fn asked_language(value: &Option<String>) -> Result<Language, ApiError> {
    let Some(asked) = given(value) else {
        return Ok(Language::En);
    };
    Language::named(asked).ok_or_else(|| {
        let known = Language::ALL.map(Language::tag).join(" or ");
        ApiError::BadRequest(format!("the language must be {known}"))
    })
}

/// A parameter's value; none for an empty one.
fn given(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

/// The id a filter names, or `None` when it is left out or empty; `what` names it in the refusal
/// ("customer must be a customer's id").
fn optional_id(value: Option<&str>, what: &str) -> Result<Option<Uuid>, ApiError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(id) => Uuid::parse_str(id)
            .map(Some)
            .map_err(|_| ApiError::BadRequest(format!("{what} must be a {what}'s id"))),
    }
}

/// The end of the page read last, which a list read in pages is asked to go on from: `None` for its
/// first page. One that no page gave is refused as the list says it.
fn page_end(
    value: Option<&str>,
    refusal: impl FnOnce() -> ApiError,
) -> Result<Option<PageEnd>, ApiError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(end) => end.parse().map(Some).map_err(|()| refusal()),
    }
}

/// [`page_end`] for a list that is asked for what is `before`; `of` names the list in the refusal.
fn page_before(value: Option<&str>, of: &str) -> Result<Option<PageEnd>, ApiError> {
    page_end(value, || {
        ApiError::BadRequest(format!("before must be the next of a page of {of}"))
    })
}

/// The header in which a page of the ticket list, or of the inbox, gives the cursor of the next page.
pub const NEXT_CURSOR_HEADER: &str = "hd-next-cursor";

/// The most rows a page of these lists holds, and how many it holds when no size is asked for.
const PAGE_LIMIT: u16 = 200;

/// The size of a page the `limit` parameter asks for.
fn page_limit(limit: Option<&str>) -> Result<u16, ApiError> {
    match limit.map(str::trim) {
        None | Some("") => Ok(PAGE_LIMIT),
        Some(limit) => match limit.parse() {
            Ok(limit) if (1..=PAGE_LIMIT).contains(&limit) => Ok(limit),
            _ => Err(ApiError::BadRequest(format!(
                "the size of a page, limit, must be a number from 1 to {PAGE_LIMIT}"
            ))),
        },
    }
}

/// The refusal of a cursor that the list did not give.
fn unknown_cursor() -> ApiError {
    ApiError::BadRequest(
        "the cursor is not one the list gave: read the list again from its first page, without a \
         cursor"
            .into(),
    )
}

/// The headers of a page after which the one of `cursor` comes, if any.
fn next_page(cursor: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    // Hexadecimal digits, or digits and signs, which any header takes.
    if let Some(cursor) = cursor.and_then(|cursor| HeaderValue::from_str(cursor).ok()) {
        headers.insert(HeaderName::from_static(NEXT_CURSOR_HEADER), cursor);
    }
    headers
}

/// Why a request failed, in words an agent can read.
#[derive(Serialize, ToSchema)]
pub struct Problem {
    pub error: String,
    /// What went wrong, for the UI to tell apart from other refusals with the same status; only
    /// on the answers that need it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ProblemCode>,
    /// Which part of an SLA it is about, for the UI to say it there: `name`, `coverage.friday`,
    /// `closed_days`, `times.urgent.first_response`; only on the refusals about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// A refusal that whoever asked, the UI or a script, can tell apart, whatever the wording of `error`.
#[derive(Serialize, ToSchema, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    /// A new address, outside the customer's mail domains, given to a requester by an agent
    /// without access to all customers.
    AddressOutsideDomains,
    /// A ticket moved to Waiting without a waiting reason.
    WaitingReasonMissing,
    /// A ticket waiting for an agreed intervention without the date it is agreed for.
    AgreedDateMissing,
    /// A ticket waiting for an agreed intervention on a day before today, by the installation's
    /// time zone.
    AgreedDatePast,
    /// A change asked for only if the ticket is still waiting, on one that waits no longer.
    TicketNotWaiting,
    /// A ticket moved to Resolved without its solution: a reply to its requester or, on a ticket
    /// with nobody to reply to and on any while the help desk sends no mail, an internal note.
    SolutionMissing,
    /// A reply, an announcement or a message to the requesters of a parent's children, while the help
    /// desk sends no mail.
    MailNotConfigured,
    /// The children of a parent resolved with an internal note on each, while the help desk sends mail.
    MailConfigured,
    /// A ticket closed that is not resolved.
    TicketNotResolved,
    /// An SLA with no name.
    SlaNameMissing,
    /// A name of an SLA over 100 characters.
    SlaNameTooLong,
    /// A name of an SLA on more than one line.
    SlaNameNotOnOneLine,
    /// A name that another SLA has, among those not retired.
    SlaNameTaken,
    /// A retired SLA renamed or edited.
    RetiredSlaChanged,
    /// The hours of a day of a coverage not written as hours and minutes.
    DayHoursNotWritten,
    /// Hours of a day of a coverage that do not close after they open.
    DayClosesBeforeItOpens,
    /// A day given twice in a coverage.
    DayWithTwoIntervals,
    /// A closed day not written as year, month and day, or that is no day of the calendar.
    ClosedDayNotADay,
    /// More closed days than an SLA lists.
    TooManyClosedDays,
    /// A time of an SLA of less than 1.
    SlaTimeUnderOne,
    /// A time of an SLA counted in a coverage with no hours on any day.
    SlaTimeWithoutCoverage,
    /// A time of an SLA that ends further ahead than the product counts.
    SlaTimeTooFar,
    /// What needs the installation's time zone, while the core does not know the one there is.
    InstallationTimeZoneUnknown,
    /// A retired SLA made the default.
    RetiredSlaAsDefault,
    /// An SLA retired that is retired already.
    SlaAlreadyRetired,
    /// The default SLA retired before another is made the default.
    RetiringDefaultSla,
    /// A time zone for the installation that the core's time-zone database does not have by that
    /// name.
    UnknownTimeZone,
    /// A share of deadlines to respect, the installation's or a customer's own, not from 1 to 100.
    ShareToRespectOutOfRange,
    /// A threshold for at risk, the installation's or a customer's own, not from 0 to 100.
    AtRiskOutOfRange,
    /// A password for an agent of less than 12 characters.
    PasswordTooShort,
    /// A password for an agent of more than 128 characters.
    PasswordTooLong,
    /// A password with the agent's name in it, or a part of it of four letters or more.
    PasswordHasName,
    /// A password with what comes before the `@` of the agent's e-mail address in it, or a part of
    /// that of four letters or more.
    PasswordHasEmail,
    /// A password with the help desk's name in it.
    PasswordHasHelpDeskName,
    /// A password that is a common one or close to it, or made of few words, repetitions, sequences or
    /// dates.
    PasswordEasilyGuessed,
    /// A password that an agent was given by someone else, chosen in its own place.
    PasswordSameAsGiven,
    /// Two-step sign-in set up by an agent who has it already.
    TwoStepAlreadyOn,
    /// Two-step sign-in changed by an agent who has none, or has it no more.
    TwoStepNotOn,
    /// Two-step sign-in set up, or moved to another app, while the core has not the installation's key.
    InstallationKeyNotWorking,
    /// An app being set up that is no longer there: its time has passed, another was begun after it, or the recovery
    /// code given for it was used since.
    AppSetupEnded,
    /// Recovery codes just made that are no longer there, for the same reasons: those before them that
    /// were not used hold.
    RecoveryCodesEnded,
    /// A code that the app does not show now, or that was taken already, or no recovery code left.
    WrongCode,
    /// A code of the app while the core has not the key its codes are checked with: a recovery code is taken.
    AppCodesNotChecked,
    /// A shorter retention time of the activity record sent without the number of entries it removes,
    /// or with a smaller one.
    RetentionNotConfirmed,
    /// Anonymising tickets and requesters by itself turned on, or a shorter retention time of theirs, sent
    /// without how many it concerns, or with other numbers than those of that moment; the same for anonymising
    /// discarded messages, and for the guided step after an upgrade.
    AnonymisingNotConfirmed,
    /// Whether and when something is anonymised by itself, changed before the guided step after an upgrade is done.
    UpgradeStepDue,
    /// An agent's change of their own e-mail address sent without `current_password`: nothing was changed.
    CurrentPasswordNeeded,
    /// The guided step after an upgrade confirmed when it is not to be done, as when somebody else has just done it.
    UpgradeStepDone,
    /// A syslog server without encryption sent without `unencrypted_acknowledged`.
    UnencryptedNotAcknowledged,
    /// A reply, a note, a draft or another text for a ticket, begun before a passage was removed from what
    /// is written there, as its `removals` says: it may have the passage still.
    PassageRemoved,
    /// A passage to remove that the text does not have there any more, or in a conversation that changed
    /// just then: nothing was removed.
    PassageChanged,
    /// The inbox searched by something that is neither a whole address nor a whole domain.
    SenderNotWhole,
    /// The messages of a sender to discard as of a number that is not of the database as it is now, as after a
    /// backup is restored: nothing was discarded.
    CountAgain,
    /// Anonymising confirmed for something else than what it concerns now, which `error` says in short:
    /// nothing was changed.
    AnonymisingChanged,
    /// Anonymising confirmed for a requester who is anonymised already, or for a customer that is or is being:
    /// nothing was changed.
    AlreadyAnonymised,
    /// A change with a session that, as the browser says, does not come from the installation's
    /// own pages; on any route.
    NotFromOwnPages,
    /// A local password while local sign-in is off.
    LocalSignInOff,
    /// A sign-in link to the portal asked for while the help desk cannot send them.
    SignInLinksUnavailable,
    /// A sign-in link to the portal asked for while the e-mail link is off.
    SignInLinksOff,
    /// A link to choose a new password asked for while the help desk cannot send them.
    PasswordLinksUnavailable,
    /// A password chosen with a link that does not work any more, or never did.
    PasswordLinkEnded,
    /// An export asked for while others are being made, or read, whose turn did not come in time.
    TooManyExports,
    /// What an SLA being edited would have done, asked for while others are being counted, whose turn
    /// did not come in time.
    TooManyWhatIfs,
    /// What an SLA being edited would have done, given up as it took too long to count.
    WhatIfTooLong,
    /// A syslog server to be tried while others are.
    TooManySyslogTries,
    /// A call of an add-on with its own token, which has ended.
    AddonTokenEnded,
}

/// The header with which the UI says that a request is one it makes on its own, such as a
/// periodic refresh, and not the agent's activity: whatever its value, the request needs a live
/// session but does not keep it open (ADR 0013).
pub const REFRESH_HEADER: &str = "hd-refresh";

/// Requires a signed-in agent, in a live session. Unless the request carries [`REFRESH_HEADER`],
/// it is the agent's activity, and starts the time without activity again.
impl FromRequestParts<AppState> for SignedIn {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let (token, activity) = session_token(parts, SESSION_COOKIE)?;
        auth::agent_for(&state.db, &token, &state.session_limits, activity)
            .await?
            .ok_or(ApiError::Unauthorized)
    }
}

/// The session token a request carries in the cookie `name`, and whether the request is the
/// person's activity or, with [`REFRESH_HEADER`], one the UI makes on its own. Unauthorized
/// without the cookie.
fn session_token(parts: &Parts, name: &str) -> Result<(String, Activity), ApiError> {
    let jar = CookieJar::from_headers(&parts.headers);
    let token = jar
        .get(name)
        .map(|cookie| cookie.value().to_owned())
        .ok_or(ApiError::Unauthorized)?;
    let activity = if parts.headers.contains_key(REFRESH_HEADER) {
        Activity::OwnRefresh
    } else {
        Activity::Person
    };
    Ok((token, activity))
}

#[derive(Serialize, ToSchema)]
struct Health {
    status: String,
}

/// Whether the core and its database are up.
#[utoipa::path(get, path = "/api/health", tag = "system",
    responses((status = OK, body = Health), (status = SERVICE_UNAVAILABLE, body = Health)))]
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Health>) {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => (
            StatusCode::OK,
            Json(Health {
                status: "ok".into(),
            }),
        ),
        Err(error) => {
            tracing::warn!(%error, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(Health {
                    status: "database unavailable".into(),
                }),
            )
        }
    }
}

#[derive(Serialize, ToSchema)]
struct Agent {
    id: Uuid,
    email: String,
    name: String,
    /// Whether the agent has a local password to sign in and change; agents created by signing
    /// in through the identity provider have none.
    has_local_password: bool,
    role_name: String,
    /// Whether the agent's role is the Administrator role.
    administrator: bool,
    /// Everything the agent's role allows beyond reading; every permission for an Administrator.
    permissions: Vec<crate::roles::Permission>,
    /// The customers the agent may see and act on: all customers, or a list of them.
    customer_access: crate::customer_access::CustomerAccessView,
    /// Whether the shortcuts of the UI that are a single key are on for the agent, who switches them
    /// on and off with `PUT /api/session/single-key-shortcuts`; on until they do.
    single_key_shortcuts: bool,
}

#[derive(Deserialize, ToSchema)]
struct SignInRequest {
    email: String,
    password: String,
}

/// The signed-in agent, with what their role allows and their customer access.
#[utoipa::path(get, path = "/api/session", tag = "session",
    responses((status = OK, body = Agent), (status = UNAUTHORIZED, body = Problem)))]
async fn current_session(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<Agent>, ApiError> {
    Ok(Json(Agent {
        id: agent.id,
        permissions: agent.grant.effective(),
        administrator: agent.grant.administrator,
        customer_access: crate::customer_access::view(&state.db, &agent.customer_access).await?,
        email: agent.email,
        name: agent.name,
        has_local_password: agent.has_local_password,
        role_name: agent.role_name,
        single_key_shortcuts: crate::agents::single_key_shortcuts(&state.db, agent.id).await?,
    }))
}

/// How long the session has left before it ends, in whole seconds.
#[derive(Serialize, ToSchema)]
struct TimeLeft {
    /// Until the session ends unless the agent does something, whichever tab they do it in.
    inactivity_seconds: i64,
    /// Until the session reaches its maximum from the sign-in, which nothing extends.
    maximum_seconds: i64,
}

/// How long the session has left, for the UI to warn before either limit. Asked with the header
/// `hd-refresh`, as the UI's periodic refreshes ask, it is no activity; asked without, it is, and
/// keeps the agent signed in.
#[utoipa::path(get, path = "/api/session/time-left", tag = "session",
    params(("hd-refresh" = Option<String>, Header,
        description = "Any value: a request the UI makes on its own, which is no activity")),
    responses((status = OK, body = TimeLeft), (status = UNAUTHORIZED, body = Problem)))]
async fn time_left(agent: SignedIn) -> Json<TimeLeft> {
    Json(TimeLeft {
        inactivity_seconds: agent.time_left.inactivity.whole_seconds(),
        maximum_seconds: agent.time_left.maximum.whole_seconds(),
    })
}

/// How agents can sign in, for the sign-in page.
#[derive(Serialize, ToSchema)]
struct SignInOptions {
    /// The identity provider's button, when one is configured.
    identity_provider: Option<IdentityProviderButton>,
    /// Whether agents can sign in with a local password; when not, the page offers the identity
    /// provider only.
    local_sign_in: bool,
    /// Whether an agent who has forgotten their password can ask for a link by e-mail to choose another:
    /// while local sign-in is on and the help desk sends mail and knows its public address.
    forgotten_password: bool,
}

#[derive(Serialize, ToSchema)]
struct IdentityProviderButton {
    /// What the button names: "Sign in with <label>".
    label: String,
}

/// How agents can sign in; asked before anyone is signed in.
#[utoipa::path(get, path = "/api/session/options", tag = "session",
    responses((status = OK, body = SignInOptions)))]
async fn sign_in_options(State(state): State<AppState>) -> Result<Json<SignInOptions>, ApiError> {
    let local_sign_in = crate::local_sign_in::is_on(&state.db).await?;
    Ok(Json(SignInOptions {
        identity_provider: state.identity_provider.as_ref().map(|provider| {
            IdentityProviderButton {
                label: provider.label().to_owned(),
            }
        }),
        local_sign_in,
        forgotten_password: local_sign_in && state.password_links.is_some(),
    }))
}

#[derive(Deserialize, ToSchema)]
struct PasswordChange {
    current_password: String,
    new_password: String,
}

/// Changes the signed-in agent's password; their other sessions end. Refused (409) for an agent
/// without a local password, and for a new password that is too short, too long or easily guessed, or
/// that contains the agent's name, their e-mail or the help desk's name, or is the one they were given by
/// someone else: `code` says which.
///
/// A wrong current password (403) counts as a failed sign-in of the agent's account and from the
/// address, in the count of the browser when `hd_known_browser` says it is a known one, and failed
/// sign-ins count here: past the limits the change is slowed, then refused for a while (`Retry-After`
/// says how long) without the password being checked. Where the browser is a known one the change sets
/// `hd_known_browser` again, with another value.
#[utoipa::path(put, path = "/api/session/password", tag = "session", request_body = PasswordChange,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until attempts are accepted again")))))]
async fn change_password(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    ActingAgent { agent, actor }: ActingAgent,
    jar: CookieJar,
    Json(change): Json<PasswordChange>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    // Before the limits: there is no password to guess, so nothing is counted.
    if !agent.has_local_password {
        return Err(crate::agents::no_local_password().into());
    }
    let marks = marks_of(&jar);
    let attempt = state.attempt(&actor, &agent.email, &marks, address);
    let (attempt, turn) = attempt.await?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        let check = async {
            crate::agents::change_own_password(
                &core.db,
                turn,
                recording,
                &agent.token,
                &marks,
                &change.current_password,
                &change.new_password,
            )
            .await
            .map(|changed| changed.map_or(Checked::Wrong, Checked::CurrentPassword))
            // Not `into_anyhow`, which keeps a refusal's text only: which refusal it is decides the
            // answer below.
            .map_err(anyhow::Error::msg)
        };
        core.sign_in_limits
            .conclude(&core.db, recording, attempt, check)
            .await
    });
    match changed.await? {
        Ok(Some(changed)) => {
            let jar = match &changed.marks {
                Some(marks) => jar.add(known_browser_cookie(marks)),
                None => jar,
            };
            Ok((jar, StatusCode::NO_CONTENT))
        }
        Ok(None) => Err(ApiError::Forbidden("the current password is wrong".into())),
        // Refused for something else than the current password, which is no failure.
        Err(error) => Err(refused_or_internal(error)),
    }
}

#[derive(Deserialize, ToSchema)]
struct SwitchSingleKeyShortcuts {
    /// Whether to switch them on, or off.
    on: bool,
}

/// Switches the shortcuts of the UI that are a single key on or off for the signed-in agent, in
/// every session of theirs. It is their own choice, which needs no permission.
#[utoipa::path(put, path = "/api/session/single-key-shortcuts", tag = "session",
    request_body = SwitchSingleKeyShortcuts,
    responses((status = NO_CONTENT), (status = UNAUTHORIZED, body = Problem)))]
async fn switch_single_key_shortcuts(
    State(state): State<AppState>,
    agent: SignedIn,
    Json(SwitchSingleKeyShortcuts { on }): Json<SwitchSingleKeyShortcuts>,
) -> Result<StatusCode, ApiError> {
    crate::agents::switch_own_single_key_shortcuts(&state.db, agent.id, on).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A sign-in whose password was right and that has steps left: the agent is not signed in yet.
#[derive(Serialize, ToSchema)]
struct SignInUnderWay {
    /// What to do next: `give_code` with `POST /api/session/under-way/code`, `choose_password` with
    /// `PUT /api/session/under-way/password`.
    next_step: SignInStep,
}

/// The answer to the password or the step that got a sign-in as far as `sign_in`: the session's cookie,
/// and that of the known browser, when nothing is left, or else that of the sign-in under way, with the step
/// that is next. The session and the sign-in under way take each other's place, as [`end_what_it_replaces`]
/// does in the database.
fn signed_in_or_next_step(jar: CookieJar, sign_in: SignIn) -> Response {
    match with_its_cookies(jar, sign_in) {
        (jar, None) => (jar, StatusCode::NO_CONTENT).into_response(),
        (jar, Some(next_step)) => (jar, Json(SignInUnderWay { next_step })).into_response(),
    }
}

/// `jar` with the cookies of [`signed_in_or_next_step`], and the step that is next, if one is.
fn with_its_cookies(jar: CookieJar, sign_in: SignIn) -> (CookieJar, Option<SignInStep>) {
    match sign_in {
        SignIn::Completed { token, marks } => {
            let jar = without_sign_in_under_way(jar);
            let cookie = session_cookie(SESSION_COOKIE, "/", token);
            (jar.add(cookie).add(known_browser_cookie(&marks)), None)
        }
        SignIn::UnderWay { token, step } => {
            let jar = without_session(jar);
            let cookie = session_cookie(sign_in_under_way::COOKIE, SIGN_IN_PATH, token);
            (jar.add(cookie), Some(step))
        }
    }
}

/// Where the cookies that only the sign-in needs go, that of a sign-in under way and that of a known browser:
/// to the requests about an agent's own sign-in and session, and nowhere else. Signing in is at this path
/// itself and changing one's own password under it, so that none narrower reaches both.
const SIGN_IN_PATH: &str = "/api/session";

/// `jar` that makes the browser forget the sign-in under way it came with, if it did.
fn without_sign_in_under_way(jar: CookieJar) -> CookieJar {
    jar.remove(Cookie::build(sign_in_under_way::COOKIE).path(SIGN_IN_PATH))
}

/// `jar` that makes the browser forget the session it came with, if it did.
fn without_session(jar: CookieJar) -> CookieJar {
    jar.remove(Cookie::build(SESSION_COOKIE).path("/"))
}

/// The token of the sign-in under way a request came with.
fn under_way_of(jar: &CookieJar) -> Option<String> {
    jar.get(sign_in_under_way::COOKIE)
        .map(|cookie| cookie.value().to_owned())
}

/// The marks that make the browser of a request a known one, as far as it says.
fn marks_of(jar: &CookieJar) -> Marks {
    Marks::read(jar.get(known_browsers::COOKIE).map(Cookie::value))
}

/// The cookie that carries `marks`: kept from scripts and from plain HTTP as a session's is, but not forgotten
/// when the browser closes.
fn known_browser_cookie(marks: &Marks) -> Cookie<'static> {
    let mut cookie = session_cookie(known_browsers::COOKIE, SIGN_IN_PATH, marks.written());
    cookie.set_max_age(known_browsers::LASTS);
    cookie
}

/// Ends what the browser of a sign-in that got as far as `sign_in` had before, as its cookies said: the
/// sign-in `under_way`, and for one that is under way now the `session`, whose agent is signed out. So one
/// browser has one of the two, and a page loaded anew never shows the desk of another agent. Their session
/// at the identity provider stays: this browser is not sent there.
async fn end_what_it_replaces(
    core: &AppState,
    recording: Recording<'_>,
    sign_in: &SignIn,
    under_way: Option<&str>,
    session: Option<&str>,
) -> anyhow::Result<()> {
    sign_in_under_way::replaced(&core.db, under_way).await;
    if let (SignIn::UnderWay { .. }, Some(session)) = (sign_in, session) {
        auth::sign_out(&core.db, recording, session, &core.session_limits).await?;
    }
    Ok(())
}

/// Signs an agent in and sets the session cookie. With something left to do before, such as giving a code of
/// two-step sign-in or choosing a password in place of one given by someone else, the agent is not signed in
/// yet: the answer is 200 with the step that is next, and the cookie is that of the sign-in under way,
/// `hd_sign_in`, which opens nothing but the steps and lasts 10 minutes. The last step sets the session
/// cookie. A browser has one of the two: the sign-in ends the one it had under way, and, when a step is left,
/// signs out the agent whose session it had.
///
/// Repeated failures for the e-mail or from the same address are slowed, then refused for a
/// while (`Retry-After` says how long) without the password being checked. Signing in also sets the cookie
/// `hd_known_browser`, for 90 days: sent back with the next attempts, it has those for the agent's e-mail
/// counted apart from the ones of browsers they never signed in with. While local sign-in is
/// off every attempt is refused before anything is checked, the same way for every account.
#[utoipa::path(post, path = "/api/session", tag = "session", request_body = SignInRequest,
    responses((status = NO_CONTENT, description = "Signed in"),
        (status = OK, body = SignInUnderWay, description = "The password is right, and a step is left"),
        (status = UNAUTHORIZED, body = Problem),
        (status = FORBIDDEN, body = Problem, description = "Local sign-in is off: `code` is \
            `local_sign_in_off`, the same for every account"),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until attempts are accepted again")))))]
async fn sign_in(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(request): Json<SignInRequest>,
) -> Result<Response, ApiError> {
    // Before the limits: nothing is guessed, so nothing is counted.
    if !crate::local_sign_in::is_on(&state.db).await? {
        return Err(ApiError::LocalSignInOff);
    }
    let now = state.session_limits.now();
    let actor = Actor::nobody(address);
    let marks = marks_of(&jar);
    let attempt = state.attempt(&actor, &request.email, &marks, address);
    let (attempt, turn) = attempt.await?;
    let core = state.clone();
    let under_way = under_way_of(&jar);
    let session = jar.get(SESSION_COOKIE).map(|c| c.value().to_owned());
    let signed_in = state.to_its_end(async move {
        let recording = core.recording(&actor);
        let SignInRequest { email, password } = &request;
        let check = async {
            let signed_in =
                auth::sign_in(&core.db, turn, recording, email, password, &marks, now).await?;
            Ok(match signed_in {
                None => Checked::Wrong,
                Some(sign_in @ SignIn::Completed { .. }) => Checked::Completed(sign_in),
                Some(sign_in @ SignIn::UnderWay { .. }) => Checked::StepsLeft(sign_in),
            })
        };
        let signed_in = core
            .sign_in_limits
            .conclude(&core.db, recording, attempt, check)
            .await?;
        if let Some(sign_in) = &signed_in {
            let (under_way, session) = (under_way.as_deref(), session.as_deref());
            end_what_it_replaces(&core, recording, sign_in, under_way, session).await?;
        }
        anyhow::Ok(signed_in)
    });
    match signed_in.await? {
        Ok(Some(sign_in)) => Ok(signed_in_or_next_step(jar, sign_in)),
        Ok(None) => Err(ApiError::Unauthorized),
        // Switched off while the password was being checked.
        Err(error) if error.is::<crate::local_sign_in::Off>() => Err(ApiError::LocalSignInOff),
        Err(error) => Err(error.into()),
    }
}

#[derive(Deserialize, ToSchema)]
struct GivenCode {
    /// The six digits the authenticator app shows, or a recovery code.
    code: String,
}

/// What a code that was taken came to.
#[derive(Serialize, ToSchema)]
struct CodeTaken {
    /// What to do next, as in the answer to the password; null when nothing is left and the agent is signed in.
    next_step: Option<SignInStep>,
    /// How many recovery codes the agent has left, when the one taken was one; null after a code of the app.
    recovery_codes_left: Option<i64>,
    /// Whether the core has the key that the codes of the agent's app are checked with. Without it each sign-in
    /// needs a recovery code.
    key_works: bool,
}

/// Gives a code of the agent's authenticator app, or one of their recovery codes, the step of a sign-in under way
/// that `give_code` names, and signs them in when nothing is left. A code is taken once, and one of the app
/// while it is shown and for 30 seconds before and after.
///
/// A wrong code (403, `wrong_code`) counts as a failed sign-in of the agent's account and from the address, as a
/// wrong password does, and failed sign-ins count here: past the limits the code is refused for a while
/// (429, `Retry-After` says how long) without being checked. So it is after 20 tries in 10 minutes, over all
/// the sign-ins under way of an agent. Refused (409, `app_codes_not_checked`) for a code of the app while the
/// core has not the key its codes are checked with, which counts as no failure and no try: a recovery code is
/// taken still. Without a sign-in under way it is refused (401), as for `PUT /api/session/under-way/password`,
/// and so it is (409) when the code was given already: neither counts.
#[utoipa::path(post, path = "/api/session/under-way/code", tag = "session", request_body = GivenCode,
    responses((status = OK, body = CodeTaken,
            description = "The code is right: the agent is signed in, or a step is left"),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until codes are accepted again")))))]
async fn give_code(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(GivenCode { code }): Json<GivenCode>,
) -> Result<(CookieJar, Json<CodeTaken>), ApiError> {
    let token = under_way_of(&jar).ok_or(ApiError::Unauthorized)?;
    // A code is judged by when it came, also when it then waits.
    let now = state.session_limits.now();
    let step = SignInStep::GiveCode;
    let agent = sign_in_under_way::require_next(&state.db, &token, step, now).await?;
    let key = &state.installation_key;
    require_checkable(&state.db, key, agent, &code).await?;
    let actor = Actor::nobody(address);
    let marks = marks_of(&jar);
    // Before the try: one refused here takes none of the agent's, who may be giving theirs elsewhere.
    let attempt = state
        .count_attempt(&actor, Tried::Code(agent), &marks, address)
        .await?;
    let core = state.clone();
    let given = state.to_its_end(async move {
        let recording = core.recording(&actor);
        let check = async {
            match sign_in_under_way::count_try(&core.db, &token, now).await? {
                Try::Counted => {}
                Try::Ended => return Err(crate::error::Error::SessionEnded),
                // The code was not looked at: no failure.
                Try::TooMany { retry_after } => return Ok(Checked::StepsLeft(Err(retry_after))),
            }
            let key = &core.installation_key;
            let given =
                sign_in_under_way::give_code(&core.db, key, recording, &token, &marks, &code, now);
            Ok(match given.await? {
                None => Checked::WrongCode,
                Some(taken) => match taken.sign_in {
                    SignIn::Completed { .. } => Checked::Completed(Ok(taken)),
                    SignIn::UnderWay { .. } => Checked::StepsLeft(Ok(taken)),
                },
            })
        };
        // As in `change_password`: which refusal it is decides the answer.
        let check = async { check.await.map_err(anyhow::Error::msg) };
        core.sign_in_limits
            .conclude(&core.db, recording, attempt, check)
            .await
    });
    match given.await? {
        Ok(Some(Ok(taken))) => {
            let (jar, next_step) = with_its_cookies(jar, taken.sign_in);
            let answer = CodeTaken {
                next_step,
                recovery_codes_left: taken.recovery_codes_left,
                key_works: taken.key_works,
            };
            Ok((jar, Json(answer)))
        }
        Ok(Some(Err(retry_after))) => Err(ApiError::TooManyTries { retry_after }),
        Ok(None) => Err(ApiError::TwoStep(TwoStepRefused::WrongCode)),
        Err(error) => Err(refused_or_internal(error)),
    }
}

/// The answer to `error`, which a check of a password or a code ended with: the refusal it was, which is no
/// failure, or an internal error.
fn refused_or_internal(error: anyhow::Error) -> ApiError {
    match error.downcast::<crate::error::Error>() {
        Ok(refused) => refused.into(),
        Err(error) => ApiError::Internal(error),
    }
}

#[derive(Deserialize, ToSchema)]
struct ChosenPassword {
    new_password: String,
}

/// Chooses the agent's own password in place of the one given by someone else, the step of a sign-in under
/// way that `choose_password` names, and signs them in when nothing is left. Refused (409) for a password
/// that is too short, too long or easily guessed, that contains the agent's name, their e-mail or the help
/// desk's name, or that is the one given: `code` says which, and the sign-in goes on.
///
/// Without a sign-in under way it is refused (401): it ends 10 minutes after the password, once it is used
/// or left, when the browser signs in anew, and when the password changes, the agent is deactivated or local
/// sign-in is switched off. The agent then signs in again. While a code is to be given first it is refused (409),
/// and counts as no try. After 20 tries in 10 minutes, over all the sign-ins under way of an agent, it is refused
/// (429) until the 10 minutes have passed.
#[utoipa::path(put, path = "/api/session/under-way/password", tag = "session",
    request_body = ChosenPassword,
    responses((status = NO_CONTENT, description = "Signed in"),
        (status = OK, body = SignInUnderWay, description = "The password is changed, and a step is left"),
        (status = CONFLICT, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until tries are accepted again")))))]
async fn choose_password(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(ChosenPassword { new_password }): Json<ChosenPassword>,
) -> Result<Response, ApiError> {
    let token = under_way_of(&jar).ok_or(ApiError::Unauthorized)?;
    let marks = marks_of(&jar);
    let now = state.session_limits.now();
    let step = SignInStep::ChoosePassword;
    sign_in_under_way::require_next(&state.db, &token, step, now).await?;
    // Before the turn, which only a sign-in under way is given.
    match sign_in_under_way::count_try(&state.db, &token, now).await? {
        Try::Counted => {}
        Try::Ended => return Err(ApiError::Unauthorized),
        Try::TooMany { retry_after } => return Err(ApiError::TooManyTries { retry_after }),
    }
    let turn = state.passwords.turn().await?;
    let core = state.clone();
    let chosen = state.to_its_end(async move {
        let actor = Actor::nobody(address);
        let chosen = sign_in_under_way::choose_password(
            &core.db,
            turn,
            core.recording(&actor),
            &token,
            &marks,
            &new_password,
            core.session_limits.now(),
        )
        .await?;
        if let SignIn::Completed { .. } = chosen.sign_in
            && let Err(error) = core
                .sign_in_limits
                .clear_failures_in_unknown_browsers(&core.db, chosen.agent)
                .await
        {
            // The agent is signed in and their password changed, which an error would not tell them.
            tracing::warn!(%error, "clearing the failed sign-ins of an account");
        }
        Ok::<_, ApiError>(chosen.sign_in)
    });
    Ok(signed_in_or_next_step(jar, chosen.await??))
}

/// The cookie `name` that carries a session's token to the API under `path`. It has no expiry, so
/// that the browser forgets it when it closes; how long the session lasts is the core's to say
/// (ADR 0013).
fn session_cookie(name: &'static str, path: &'static str, token: String) -> Cookie<'static> {
    Cookie::build((name, token))
        .path(path)
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build()
}

/// What is left to do once the help desk's session has ended.
#[derive(Serialize, ToSchema)]
struct SignedOut {
    /// Where to send the browser for the identity provider to end its session too, which then
    /// sends it back to the sign-in page: for a live session opened through a provider that
    /// offers it. Null otherwise, and when the provider cannot be reached.
    identity_provider_sign_out: Option<String>,
}

/// Leaves the sign-in under way, which ends. Nobody is signed out, and without one it does nothing.
#[utoipa::path(delete, path = "/api/session/under-way", tag = "session",
    responses((status = NO_CONTENT)))]
async fn leave_sign_in(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), ApiError> {
    if let Some(token) = under_way_of(&jar) {
        sign_in_under_way::leave(&state.db, &token).await?;
    }
    Ok((without_sign_in_under_way(jar), StatusCode::NO_CONTENT))
}

/// Signs the agent out of the help desk, and says where the browser goes to sign out of the
/// identity provider too. Ends a sign-in under way as well.
#[utoipa::path(delete, path = "/api/session", tag = "session",
    responses((status = OK, body = SignedOut)))]
async fn sign_out(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
) -> Result<(CookieJar, Json<SignedOut>), ApiError> {
    if let Some(token) = under_way_of(&jar) {
        sign_in_under_way::leave(&state.db, &token).await?;
    }
    let mut identity_provider_sign_out = None;
    if let Some(cookie) = jar.get(SESSION_COOKIE) {
        let (core, token) = (state.clone(), cookie.value().to_owned());
        let signed_out = state.to_its_end(async move {
            let recording = Recording {
                by: &Actor::nobody(address),
                clock: &core.clock,
            };
            auth::sign_out(&core.db, recording, &token, &core.session_limits).await
        });
        if let Some(id_token) = signed_out.await?? {
            identity_provider_sign_out = identity_provider::sign_out(&state, &id_token).await;
        }
    }
    Ok((
        without_session(without_sign_in_under_way(jar)),
        Json(SignedOut {
            identity_provider_sign_out,
        }),
    ))
}

impl From<crate::error::Error> for ApiError {
    fn from(error: crate::error::Error) -> Self {
        match error {
            crate::error::Error::NotFound(what) => ApiError::NotFound(what),
            crate::error::Error::Rule(why) => ApiError::Conflict(why),
            crate::error::Error::Forbidden(why) => ApiError::Forbidden(why),
            crate::error::Error::AddressOutsideDomains => ApiError::AddressOutsideDomains,
            crate::error::Error::Waiting(why) => ApiError::Waiting(why),
            crate::error::Error::Solution(why) => ApiError::Solution(why),
            crate::error::Error::Sla(why) => ApiError::Sla(why),
            crate::error::Error::Password(why) => ApiError::Password(why),
            crate::error::Error::TwoStep(why) => ApiError::TwoStep(why),
            crate::error::Error::RetentionNotConfirmed(why) => ApiError::RetentionNotConfirmed(why),
            crate::error::Error::AnonymisingNotConfirmed(why) => {
                ApiError::AnonymisingNotConfirmed(why)
            }
            why @ crate::error::Error::UpgradeStepDue => {
                ApiError::UpgradeStep(why, ProblemCode::UpgradeStepDue)
            }
            why @ crate::error::Error::UpgradeStepDone => {
                ApiError::UpgradeStep(why, ProblemCode::UpgradeStepDone)
            }
            crate::error::Error::UnencryptedNotAcknowledged => ApiError::UnencryptedNotAcknowledged,
            crate::error::Error::PassageRemoved => ApiError::PassageRemoved,
            crate::error::Error::PassageChanged => ApiError::PassageChanged,
            crate::error::Error::CurrentPasswordNeeded => ApiError::CurrentPasswordNeeded,
            crate::error::Error::CountAgain => ApiError::CountAgain,
            crate::error::Error::AnonymisingChanged(now) => ApiError::AnonymisingChanged(now),
            crate::error::Error::SessionEnded => ApiError::Unauthorized,
            crate::error::Error::Internal(error) => ApiError::Internal(error),
        }
    }
}

#[cfg(test)]
pub mod tests;
