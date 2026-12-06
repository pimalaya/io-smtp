//! # SMTP client surfaces
//!
//! Two traits and one implementation of them. [`SmtpClient`] and
//! [`SmtpClientAsync`] carry the command surface: implement one `run`
//! method that pumps a coroutine against your transport, and inherit
//! every command. [`SmtpClientStd`] is the opinionated blocking
//! implementation, answering every request with pimalaya-stream's
//! [`NetHost`] on the stream its session opened.
//!
//! SMTP has no long-lived session context like IMAP: capabilities are
//! returned by [`greeting`] / [`ehlo`] and consumed by the caller, and
//! each coroutine is otherwise stateless.
//!
//! [`connect`] produces a ready-to-use authenticated client end-to-end,
//! its host opening the stream itself. It owns no
//! protocol logic of its own: the ordering, the scheme table and the SASL
//! dispatch all live in [`smtp_session_open`], and the client only answers
//! its transport, read and write requests with the host.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, a TLS connect
//! or upgrade fails.
//!
//! [`smtp_session_open`]: crate::session::smtp_session_open
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`connect`]: SmtpClientStd::connect
//! [`greeting`]: SmtpClient::greeting
//! [`ehlo`]: SmtpClient::ehlo

use core::{
    error::Error,
    fmt,
    future::Future,
    pin::{Pin, pin},
    time::Duration,
};

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

#[cfg(feature = "scram")]
use io_sasl::rfc5802::{SaslScramCreds, SaslScramOptions};
use pimalaya_stream::net::NetHost;
use secrecy::SecretString;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    coroutine::*,
    message::*,
    rfc3207::starttls::*,
    rfc5321::{
        SmtpDomain, SmtpEhloDomain, SmtpForwardPath, SmtpGreeting, SmtpParameter, SmtpReversePath,
        data::*, ehlo::*, greeting::*, helo::*, mail::*, noop::*, quit::*, raw::*, rcpt::*,
        rset::*,
    },
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::SMTP_MAX_REPLY_LEN,
    session::*,
};
use io_free::{buffer::*, io::*, net::*, pump::*};

mod connect;

#[doc(inline)]
pub use connect::SmtpClientStdConnectOptions;

/// Errors returned by the client surfaces.
#[derive(Debug)]
pub enum SmtpClientError {
    /// The greeting coroutine failed.
    SmtpGreeting(SmtpGreetingGetError),
    /// The EHLO coroutine failed.
    Ehlo(SmtpEhloError),
    /// The HELO coroutine failed.
    Helo(SmtpHeloError),
    /// The STARTTLS coroutine failed.
    StartTls(SmtpStartTlsError),
    /// The AUTH ANONYMOUS coroutine failed.
    AuthAnonymous(SmtpAuthAnonymousError),
    /// The AUTH LOGIN coroutine failed.
    AuthLogin(SmtpAuthLoginError),
    /// The AUTH PLAIN coroutine failed.
    AuthPlain(SmtpAuthPlainError),
    /// The AUTH OAUTHBEARER coroutine failed.
    AuthOAuthBearer(SmtpAuthOauthbearerError),
    /// The AUTH XOAUTH2 coroutine failed.
    AuthXOAuth2(SmtpAuthXoauth2Error),
    /// The AUTH SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    AuthScramSha256(SmtpAuthScramSha256Error),
    /// The session-opening coroutine failed.
    SessionOpen(SmtpSessionOpenError),
    /// The MAIL FROM coroutine failed.
    Mail(SmtpMailError),
    /// The RCPT TO coroutine failed.
    Rcpt(SmtpRcptError),
    /// The DATA coroutine failed.
    Data(SmtpDataError),
    /// The NOOP coroutine failed.
    Noop(SmtpNoopError),
    /// The raw passthrough coroutine failed.
    Raw(SmtpRawError),
    /// The RSET coroutine failed.
    Rset(SmtpRsetError),
    /// The QUIT coroutine failed.
    Quit(SmtpQuitError),
    /// The composite message send coroutine failed.
    MessageSend(SmtpMessageSendError),
    /// The ALPN protocols were set both in the TLS options and in the
    /// session options of `SmtpClientStd::connect`, and differ: which
    /// to offer is ambiguous, so the connect fails before opening a
    /// socket.
    AlpnConflict {
        /// The protocols of `tls.rustls.alpn`.
        tls: Vec<String>,
        /// The protocols of `session.alpn`.
        session: Vec<String>,
    },
    /// The implementor's own transport failed.
    ///
    /// [`SmtpClientStd`] answers its I/O failures to the coroutine, so they
    /// come back in its error; this variant is for failures outside any
    /// coroutine, such as a JNI upcall or a runtime-specific socket error.
    Transport(Box<dyn Error + Send + Sync>),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one was
    /// refused unwritten: what is left of a reply on the stream would
    /// answer it.
    ConnectionLost,
}

impl fmt::Display for SmtpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SmtpGreeting(err) => fmt::Display::fmt(err, f),
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
            Self::Helo(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::AuthAnonymous(err) => fmt::Display::fmt(err, f),
            Self::AuthLogin(err) => fmt::Display::fmt(err, f),
            Self::AuthPlain(err) => fmt::Display::fmt(err, f),
            Self::AuthOAuthBearer(err) => fmt::Display::fmt(err, f),
            Self::AuthXOAuth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::Mail(err) => fmt::Display::fmt(err, f),
            Self::Rcpt(err) => fmt::Display::fmt(err, f),
            Self::Data(err) => fmt::Display::fmt(err, f),
            Self::Noop(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::Rset(err) => fmt::Display::fmt(err, f),
            Self::Quit(err) => fmt::Display::fmt(err, f),
            Self::MessageSend(err) => fmt::Display::fmt(err, f),
            Self::AlpnConflict { tls, session } => write!(
                f,
                "ALPN set in the TLS options as {tls:?} and in the session options as {session:?}"
            ),
            Self::Transport(err) => fmt::Display::fmt(err, f),
            Self::ConnectionLost => {
                f.write_str("SMTP connection lost: reconnect before sending a command")
            }
        }
    }
}

impl Error for SmtpClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SmtpGreeting(err) => err.source(),
            Self::Ehlo(err) => err.source(),
            Self::Helo(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::AuthAnonymous(err) => err.source(),
            Self::AuthLogin(err) => err.source(),
            Self::AuthPlain(err) => err.source(),
            Self::AuthOAuthBearer(err) => err.source(),
            Self::AuthXOAuth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::Mail(err) => err.source(),
            Self::Rcpt(err) => err.source(),
            Self::Data(err) => err.source(),
            Self::Noop(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::Rset(err) => err.source(),
            Self::Quit(err) => err.source(),
            Self::MessageSend(err) => err.source(),
            Self::AlpnConflict { .. } => None,
            Self::Transport(err) => err.source(),
            Self::ConnectionLost => None,
        }
    }
}

impl SmtpClientError {
    /// Whether the command left the stream out of step with the server,
    /// so that no command may run on it again.
    ///
    /// SMTP has no tags: a reply is the one following its command. A
    /// command failing after its write may leave the rest of its reply on
    /// the stream, which would answer the next command. That is the case
    /// of a network failure or a read deadline passed, the end of the
    /// stream, a reply past [`SMTP_MAX_REPLY_LEN`] or that does not parse,
    /// the DATA terminator sent with its reply failed
    /// ([`SmtpDataError::Unconfirmed`]), a greeting or a STARTTLS reply
    /// carrying more bytes, an AUTH exchange failing on a challenge or in
    /// its mechanism (its cancellation's reply may be left unread), a
    /// failure of the implementor's transport, and
    /// [`ConnectionLost`](Self::ConnectionLost) itself.
    ///
    /// A refusal read whole loses nothing, and neither does a refusal
    /// before any write. A refusal followed by a recovery the coroutine
    /// sends itself (the `*` cancelling an AUTH LOGIN prompt, the RSET of
    /// a message send) comes back as is even when that recovery failed,
    /// so it is not seen here.
    pub fn is_connection_lost(&self) -> bool {
        match self {
            Self::SmtpGreeting(err) => !matches!(err, SmtpGreetingGetError::Rejected { .. }),
            Self::Ehlo(err) => ehlo_lost(err),
            Self::Helo(err) => matches!(err, SmtpHeloError::Send(_)),
            Self::StartTls(err) => start_tls_lost(err),
            Self::AuthAnonymous(err) => err.lost(),
            Self::AuthLogin(err) => err.lost(),
            Self::AuthPlain(err) => err.lost(),
            Self::AuthOAuthBearer(err) => err.lost(),
            Self::AuthXOAuth2(err) => err.lost(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.lost(),
            Self::SessionOpen(err) => session_open_lost(err),
            Self::Mail(err) => matches!(err, SmtpMailError::Send(_)),
            Self::Rcpt(err) => matches!(err, SmtpRcptError::Send(_)),
            Self::Data(err) => data_lost(err),
            Self::Noop(err) => matches!(err, SmtpNoopError::Send(_)),
            Self::Raw(SmtpRawError::Send(_)) => true,
            Self::Rset(err) => matches!(err, SmtpRsetError::Send(_)),
            Self::Quit(err) => matches!(err, SmtpQuitError::Send(_)),
            Self::MessageSend(err) => message_send_lost(err),
            Self::AlpnConflict { .. } => false,
            Self::Transport(_) | Self::ConnectionLost => true,
        }
    }
}

/// Whether an EHLO failure lost the connection: anything but a refusal
/// read whole.
fn ehlo_lost(err: &SmtpEhloError) -> bool {
    !matches!(err, SmtpEhloError::Rejected { .. })
}

/// Whether a STARTTLS failure lost the connection: anything but a
/// refusal read whole.
fn start_tls_lost(err: &SmtpStartTlsError) -> bool {
    !matches!(err, SmtpStartTlsError::Rejected { .. })
}

/// Whether a DATA failure lost the connection: anything but a refusal
/// of the command or of the body, read whole.
fn data_lost(err: &SmtpDataError) -> bool {
    matches!(err, SmtpDataError::Send(_) | SmtpDataError::Unconfirmed(_))
}

/// Whether a message send lost the connection, step by step.
fn message_send_lost(err: &SmtpMessageSendError) -> bool {
    match err {
        SmtpMessageSendError::MailFrom(err) => matches!(err, SmtpMailError::Send(_)),
        SmtpMessageSendError::RcptTo { error, .. } => matches!(error, SmtpRcptError::Send(_)),
        SmtpMessageSendError::NoRecipient(_) => false,
        SmtpMessageSendError::Data(err) => data_lost(err),
    }
}

/// Whether a session open lost the connection: a network failure, its
/// steps by their own rule, and none of its refusals before a write.
fn session_open_lost(err: &SmtpSessionOpenError) -> bool {
    use SmtpSessionOpenError as Session;

    match err {
        Session::StartTlsOverTls | Session::StartTlsOverUnix | Session::UnsupportedMechanism(_) => {
            false
        }
        #[cfg(feature = "url")]
        Session::UrlMissingHost(_) | Session::UrlUnsupportedScheme(..) => false,
        Session::StartTlsInjection | Session::Net(_) => true,
        Session::Greeting(err) => !matches!(err, SmtpGreetingGetError::Rejected { .. }),
        Session::Ehlo(err) => ehlo_lost(err),
        Session::StartTls(err) => start_tls_lost(err),
        Session::AuthAnonymous(err) => err.lost(),
        Session::AuthLogin(err) => err.lost(),
        Session::AuthPlain(err) => err.lost(),
        Session::AuthOauthbearer(err) => err.lost(),
        Session::AuthXoauth2(err) => err.lost(),
        #[cfg(feature = "scram")]
        Session::AuthScramSha256(err) => err.lost(),
    }
}

/// The failure of an AUTH exchange, told apart for
/// [`SmtpClientError::is_connection_lost`].
trait SmtpAuthLost {
    /// Whether the exchange lost the connection: anything but a refusal
    /// read whole, or a success where a challenge was expected.
    fn lost(&self) -> bool;
}

/// Implements [`SmtpAuthLost`] for AUTH errors whose refusals are the
/// variants named.
macro_rules! smtp_auth_lost {
    ($($err:ty => $($refusal:ident)|+;)+) => {
        $(
            impl SmtpAuthLost for $err {
                fn lost(&self) -> bool {
                    match self {
                        $(Self::$refusal { .. })|+ => false,
                        Self::Ehlo(err) => ehlo_lost(err),
                        _ => true,
                    }
                }
            }
        )+
    };
}

smtp_auth_lost! {
    SmtpAuthAnonymousError => Rejected | ExpectedContinuationRequest;
    SmtpAuthLoginError => Rejected | ExpectedContinuationRequest;
    SmtpAuthPlainError => Rejected | ExpectedContinuationRequest;
    SmtpAuthOauthbearerError => Rejected | RejectedWithError | ExpectedContinuationRequest;
    SmtpAuthXoauth2Error => Rejected | RejectedWithError | ExpectedContinuationRequest;
}

#[cfg(feature = "scram")]
smtp_auth_lost! {
    SmtpAuthScramSha256Error => Rejected;
}

impl From<SmtpGreetingGetError> for SmtpClientError {
    fn from(err: SmtpGreetingGetError) -> Self {
        Self::SmtpGreeting(err)
    }
}

impl From<SmtpEhloError> for SmtpClientError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl From<SmtpHeloError> for SmtpClientError {
    fn from(err: SmtpHeloError) -> Self {
        Self::Helo(err)
    }
}

impl From<SmtpStartTlsError> for SmtpClientError {
    fn from(err: SmtpStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<SmtpAuthAnonymousError> for SmtpClientError {
    fn from(err: SmtpAuthAnonymousError) -> Self {
        Self::AuthAnonymous(err)
    }
}

impl From<SmtpAuthLoginError> for SmtpClientError {
    fn from(err: SmtpAuthLoginError) -> Self {
        Self::AuthLogin(err)
    }
}

impl From<SmtpAuthPlainError> for SmtpClientError {
    fn from(err: SmtpAuthPlainError) -> Self {
        Self::AuthPlain(err)
    }
}

impl From<SmtpAuthOauthbearerError> for SmtpClientError {
    fn from(err: SmtpAuthOauthbearerError) -> Self {
        Self::AuthOAuthBearer(err)
    }
}

impl From<SmtpAuthXoauth2Error> for SmtpClientError {
    fn from(err: SmtpAuthXoauth2Error) -> Self {
        Self::AuthXOAuth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<SmtpAuthScramSha256Error> for SmtpClientError {
    fn from(err: SmtpAuthScramSha256Error) -> Self {
        Self::AuthScramSha256(err)
    }
}

impl From<SmtpSessionOpenError> for SmtpClientError {
    fn from(err: SmtpSessionOpenError) -> Self {
        Self::SessionOpen(err)
    }
}

impl From<SmtpMailError> for SmtpClientError {
    fn from(err: SmtpMailError) -> Self {
        Self::Mail(err)
    }
}

impl From<SmtpRcptError> for SmtpClientError {
    fn from(err: SmtpRcptError) -> Self {
        Self::Rcpt(err)
    }
}

impl From<SmtpDataError> for SmtpClientError {
    fn from(err: SmtpDataError) -> Self {
        Self::Data(err)
    }
}

impl From<SmtpNoopError> for SmtpClientError {
    fn from(err: SmtpNoopError) -> Self {
        Self::Noop(err)
    }
}

impl From<SmtpRawError> for SmtpClientError {
    fn from(err: SmtpRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<SmtpRsetError> for SmtpClientError {
    fn from(err: SmtpRsetError) -> Self {
        Self::Rset(err)
    }
}

impl From<SmtpQuitError> for SmtpClientError {
    fn from(err: SmtpQuitError) -> Self {
        Self::Quit(err)
    }
}

impl From<SmtpMessageSendError> for SmtpClientError {
    fn from(err: SmtpMessageSendError) -> Self {
        Self::MessageSend(err)
    }
}

/// Emits the [`SmtpClient`] and [`SmtpClientAsync`] command surfaces
/// from a single list of delegations.
///
/// Both traits carry the same one-line bodies, differing only in
/// whether they hand back a value or a future. Writing them twice is how
/// two implementations of one thing drift apart, so the list is written
/// once and expanded twice.
///
/// The invocation opens with `|handle|`, the name its command expressions
/// give the stream they run on: each generated body binds it to
/// `self.handle()` first, hygiene keeping the expressions from naming
/// `self` themselves.
macro_rules! smtp_client_commands {
    (
        |$h:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $coroutine:expr
            }
        )*
    ) => {
        /// Blocking SMTP command surface: implement [`run`] and inherit
        /// every command.
        ///
        /// [`SmtpClientStd`] implements it over pimalaya-stream's
        /// `NetHost`; a caller whose transport is its own (a JNI upcall
        /// bridge, a pre-authenticated proxy socket, an in-memory test
        /// double) implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Smtp`] vocabulary on
        /// the stream [`handle`] names, [`HANDLE`] by default. They read
        /// with no timeout, leaving the deadline to the implementation,
        /// as [`SmtpClientStd`] does with its read timeout.
        ///
        /// SMTP has no tags, so a command failing after its write can
        /// leave the rest of its reply on the stream, where it would
        /// answer the next command. An implementation of [`run`] on its
        /// own host must do what [`SmtpClientStd`] does: once a command
        /// failed with an error whose [`is_connection_lost`] is true,
        /// refuse every command on that stream, with
        /// [`SmtpClientError::ConnectionLost`], until it is reconnected.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
        /// [`is_connection_lost`]: SmtpClientError::is_connection_lost
        pub trait SmtpClient {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
            where
                F: Future<Output = Result<T, E>>,
                SmtpClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, SmtpClientError> {
                    let $h = self.handle();
                    self.run($coroutine)
                }
            )*
        }

        /// Async SMTP command surface, the [`SmtpClient`] twin for
        /// callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every command spawnable.
        ///
        /// An implementation of [`run`] bounds the reads asking no
        /// timeout and refuses every command once one lost the
        /// connection, as [`SmtpClient`] says.
        ///
        /// [`run`]: Self::run
        pub trait SmtpClientAsync: Send {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, SmtpClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                SmtpClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, SmtpClientError>> + Send {
                    let $h = self.handle();
                    async move { self.run($coroutine).await }
                }
            )*
        }
    };
}

/// The vocabulary token every client command runs with.
pub const IO: Io<Smtp> = Io::new();

/// The handle a client runs its commands on by default, the first one a
/// host gives.
pub const HANDLE: Handle = Handle(0);

smtp_client_commands! {
    |handle|

    /// Reads the initial server greeting. Call it once on a freshly
    /// opened connection.
    fn greeting() -> SmtpGreeting<'static> {
        smtp_greeting_get(IO, handle)
    }

    /// `EHLO <domain>` (RFC 5321 §4.1.1.1), returning the raw
    /// capability lines the server reports.
    fn ehlo(domain: SmtpEhloDomain<'_>) -> Vec<Cow<'static, str>> {
        smtp_ehlo(IO, handle, &domain)
    }

    /// `HELO <domain>` (RFC 5321 §4.1.1.1).
    ///
    /// Use [`ehlo`](Self::ehlo) on any modern server; fall back to HELO
    /// only when the server rejects EHLO with 500/502, which
    /// [`SmtpEhloError::Rejected`] reports.
    fn helo(domain: SmtpDomain<'_>) -> () {
        smtp_helo(IO, handle, &domain)
    }

    /// `STARTTLS` (RFC 3207).
    ///
    /// On success the caller upgrades the stream to TLS under the same
    /// handle and re-issues [`ehlo`](Self::ehlo); [`SmtpClientStd`] does
    /// both inside [`connect`](SmtpClientStd::connect), through
    /// [`smtp_session_open`]. Bytes the server sent past its 220 reply
    /// fail it with [`SmtpStartTlsError::Injection`]: the upgrade must not
    /// happen.
    fn starttls() -> () {
        smtp_start_tls(IO, handle)
    }

    /// `QUIT` (RFC 5321 §4.1.1.10).
    fn quit() -> () {
        smtp_quit(IO, handle)
    }

    /// SASL `AUTH ANONYMOUS` (RFC 4505).
    ///
    /// The optional trace token is sent in cleartext for server-side
    /// logging; do not put credentials in it.
    fn auth_anonymous(trace: Option<&str>, domain: SmtpEhloDomain<'_>) -> () {
        smtp_auth_anonymous(IO, handle, trace, &domain, &SmtpAuthAnonymousOptions::default())
    }

    /// SASL `AUTH LOGIN` (legacy mechanism).
    ///
    /// Prefer [`auth_plain`](Self::auth_plain) or
    /// [`auth_scram_sha256`](Self::auth_scram_sha256) when the server
    /// supports them.
    fn auth_login(
        login: &str,
        password: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_login(IO, handle, login, password, &domain, &SmtpAuthLoginOptions::default())
    }

    /// SASL `AUTH PLAIN` (RFC 4616).
    fn auth_plain(
        authzid: Option<&str>,
        authcid: &str,
        password: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_plain(
            IO,
            handle,
            authzid,
            authcid,
            password,
            &domain,
            &SmtpAuthPlainOptions::default(),
        )
    }

    /// SASL `AUTH OAUTHBEARER` (RFC 7628). Channel must be
    /// TLS-protected.
    ///
    /// `host` and `port` travel verbatim in the GS2 header and should
    /// match the server the stream is connected to.
    fn auth_oauthbearer(
        username: &str,
        host: &str,
        port: u16,
        token: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_oauthbearer(
            IO,
            handle,
            username,
            host,
            port,
            token,
            &domain,
            &SmtpAuthOauthbearerOptions::default(),
        )
    }

    /// SASL `AUTH XOAUTH2` (Google's pre-standard OAuth 2.0 mechanism).
    /// Channel must be TLS-protected.
    ///
    /// Prefer [`auth_oauthbearer`](Self::auth_oauthbearer) on servers
    /// supporting both.
    fn auth_xoauth2(
        username: &str,
        token: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_xoauth2(IO, handle, username, token, &domain, &SmtpAuthXoauth2Options::default())
    }

    /// SASL `AUTH SCRAM-SHA-256` (RFC 7677).
    ///
    /// The credentials carry the client nonce, which RFC 5802 wants
    /// drawn from at least 18 bytes of cryptographic randomness, and the
    /// channel binding deciding whether the exchange announces
    /// `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`. The options bound the
    /// iteration count the server may announce.
    #[cfg(feature = "scram")]
    fn auth_scram_sha256(
        creds: SaslScramCreds,
        domain: SmtpEhloDomain<'_>,
        opts: SaslScramOptions,
    ) -> () {
        smtp_auth_scram_sha256(
            IO,
            handle,
            creds,
            &domain,
            &SmtpAuthScramSha256Options {
                scram: opts,
                ..Default::default()
            },
        )
    }

    /// `MAIL FROM:<reverse-path>` (RFC 5321 §4.1.1.2).
    ///
    /// Pass an empty `parameters` vector for the bare form, non-empty
    /// entries for ESMTP parameters (`SIZE=`, `BODY=`, DSN).
    fn mail(
        reverse_path: SmtpReversePath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_mail(IO, handle, &reverse_path, &parameters)
    }

    /// `RCPT TO:<forward-path>` (RFC 5321 §4.1.1.3).
    ///
    /// Pass an empty `parameters` vector for the bare form, non-empty
    /// entries for ESMTP parameters (DSN `NOTIFY=`, `ORCPT=`).
    fn rcpt(
        forward_path: SmtpForwardPath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_rcpt(IO, handle, &forward_path, &parameters)
    }

    /// `DATA` followed by the body terminator (RFC 5321 §4.1.1.4). The
    /// coroutine dot-stuffs the message as it writes it, in requests of at
    /// most `WRITE_CHUNK` bytes.
    fn data(message: &[u8]) -> () {
        smtp_data(IO, handle, message)
    }

    /// `RSET` (RFC 5321 §4.1.1.5), aborting the current mail
    /// transaction.
    fn rset() -> () {
        smtp_rset(IO, handle)
    }

    /// `NOOP` (RFC 5321 §4.1.1.9).
    fn noop() -> () {
        smtp_noop(IO, handle)
    }

    /// Sends an arbitrary command line (without the trailing CRLF) and
    /// returns the server reply verbatim.
    ///
    /// Reserved for simple request/reply commands: DATA and STARTTLS
    /// switch the stream into a different mode and have their own
    /// methods. The line is sent unchecked: a CR or LF in it starts
    /// another command.
    fn raw(command: Cow<'_, str>) -> String {
        smtp_raw(IO, handle, &command)
    }

    /// A complete `MAIL FROM` / `RCPT TO` (one per recipient) / `DATA`
    /// exchange in one call.
    ///
    /// Returns the recipients the server refused, always none unless
    /// [`SmtpMessageSendOptions::skip_refused_recipients`] is set. After
    /// an error naming a refused command, `RSET` was sent and the
    /// client can send again.
    fn send(
        reverse_path: SmtpReversePath<'_>,
        forward_paths: Vec<SmtpForwardPath<'_>>,
        message: &[u8],
        options: SmtpMessageSendOptions,
    ) -> Vec<SmtpMessageSendRefusal> {
        smtp_message_send(IO, handle, &reverse_path, &forward_paths, message, &options)
    }
}

/// How long a read of [`SmtpClientStd`] waits for the server, by default:
/// 60 s, what the streams of pimalaya-stream waited before.
///
/// It bounds the connect, the TLS handshake of a connect or an upgrade,
/// and each write to a server not reading as well, as the connect and
/// write timeouts of pimalaya-stream's [`NetHost`].
pub const SMTP_READ_TIMEOUT: Duration = Duration::from_secs(60);

const READ_BUFFER_SIZE: usize = 16 * 1024;

/// Twice the longest reply, so that a reply too long fails in its
/// coroutine, past [`SMTP_MAX_REPLY_LEN`], before the buffer is full.
const READ_BUFFER_LIMIT: usize = 2 * SMTP_MAX_REPLY_LEN;

// NOTE: both are protocol constants rather than client state, so they
// live next to the scheme table in the session module and stay reachable
// without the client feature. Re-exported here because config layers
// already reach for them through this path.
pub use crate::session::{default_alpn, default_port};

/// Std-blocking SMTP client: pimalaya-stream's [`NetHost`], the handle of
/// the stream its commands run on, and the buffer the coroutines read its
/// replies in.
///
/// The buffer outlives every command, so bytes a reply left unread reach
/// the next command, and a TLS upgrade asked while any is unread is
/// refused before the host sees it: plaintext never passes for bytes read
/// over TLS.
///
/// Once a command failed with an error whose
/// [`is_connection_lost`](SmtpClientError::is_connection_lost) is true,
/// every command is refused unwritten with
/// [`SmtpClientError::ConnectionLost`]: what is left of a reply on the
/// stream would answer it. A new client from
/// [`connect`](Self::connect) reconnects.
pub struct SmtpClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    lost: bool,
}

impl SmtpClient for SmtpClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        if self.lost {
            return Err(SmtpClientError::ConnectionLost);
        }

        let coroutine = pin!(coroutine);
        let output = self.pump(coroutine).map_err(SmtpClientError::from);

        if output
            .as_ref()
            .is_err_and(SmtpClientError::is_connection_lost)
        {
            self.lost = true;
        }

        output
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

impl SmtpClientStd {
    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            lost: false,
        }
    }

    /// Default ALPN protocol identifier offered during the TLS handshake for
    /// SMTP submission connections (RFC 7595 registers the `smtp` token).
    /// Exposed so config-based callers can use it as a serde default and so
    /// wizard/discovery code shares a single source of truth.
    ///
    /// Delegates to [`session::default_alpn`], where the protocol
    /// constants live; a caller without the client feature reaches them
    /// there.
    ///
    /// [`session::default_alpn`]: crate::session::default_alpn
    pub fn default_alpn() -> Vec<String> {
        default_alpn()
    }

    /// Default SMTP port for `scheme`: 465 for `smtps`, 25 otherwise.
    ///
    /// Delegates to [`session::default_port`], where the scheme table
    /// lives.
    ///
    /// [`session::default_port`]: crate::session::default_port
    pub fn default_port(scheme: &str) -> u16 {
        default_port(scheme)
    }

    /// Runs a coroutine to completion, each arm of the [`Smtp`]
    /// vocabulary answered by its [`NetHost`] method, a read asking no
    /// timeout waiting the host's read timeout at most.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self { host, buffer, .. } = self;
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Connect(NetConnectTo { endpoint, profile }) => {
                        match host.connect(endpoint, profile) {
                            Ok(handle) => answer.reply(SmtpOutput::Connect(Ok(handle))),
                            Err(err) => answer.fail::<NetConnect>(err),
                        }
                    }
                    SmtpYield::TlsUpgrade((handle, name, alpn)) => {
                        match host.tls_upgrade(handle, &name, alpn) {
                            Ok(()) => answer.reply(SmtpOutput::TlsUpgrade(Ok(()))),
                            Err(err) => answer.fail::<NetTlsUpgrade>(err),
                        }
                    }
                    SmtpYield::Read((handle, timeout)) => {
                        let read = match answer.spare(handle) {
                            Ok(spare) => host.read(handle, spare, timeout),
                            Err(err) => Err(err.into()),
                        };

                        match read {
                            Ok(n) => answer.filled(handle, n),
                            Err(err) => answer.fail::<NetRead>(err),
                        }
                    }
                    SmtpYield::Write((handle, bytes)) => {
                        let written = host.write(handle, &bytes);
                        answer.reply(SmtpOutput::Write(written));
                    }
                },
                PumpState::Complete(output) => break output,
            }
        }
    }
}

impl fmt::Debug for SmtpClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpClientStd").finish_non_exhaustive()
    }
}
