//! # SMTP client surfaces
//!
//! Two traits and one implementation of them. [`SmtpClient`] and
//! [`SmtpClientAsync`] carry the command surface (`client` feature):
//! implement one `run` method that pumps a coroutine against your
//! transport, and inherit every command. [`SmtpClientStd`] (`std`
//! feature) is the opinionated blocking implementation, answering every
//! request with pimalaya-stream's [`NetHost`] on the stream its session
//! opened.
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

#[cfg(feature = "std")]
mod connect;

use core::{error::Error, fmt, future::Future};
#[cfg(feature = "std")]
use core::{
    pin::{Pin, pin},
    time::Duration,
};

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

#[cfg(feature = "std")]
use io_free::{
    buffer::ReadBuffer,
    pump::{Pump, PumpState},
};
use io_free::{
    io::Io,
    net::{Handle, NetProfile},
};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "std")]
use pimalaya_stream::net::NetHost;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
#[cfg(feature = "std")]
use crate::send::SMTP_MAX_REPLY_LEN;
use crate::{
    coroutine::*,
    message::*,
    rfc3207::starttls::*,
    rfc4954::authenticate::*,
    rfc5321::{
        SmtpDomain, SmtpEhloDomain, SmtpForwardPath, SmtpGreeting, SmtpParameter, SmtpReversePath,
        data::*, ehlo::*, greeting::*, helo::*, mail::*, noop::*, quit::*, raw::*, rcpt::*,
        rset::*,
    },
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::{SmtpCommandError, SmtpCommandFailure},
    session::*,
};

#[cfg(feature = "std")]
#[doc(inline)]
pub use connect::SmtpClientStdConnectOptions;

/// Errors returned by the client surfaces.
#[derive(Debug)]
pub enum SmtpClientError {
    /// A command failed, one of those with no failure of their own: HELO,
    /// MAIL FROM, RCPT TO, NOOP, RSET or QUIT.
    Command(SmtpCommandError),
    /// The greeting coroutine failed.
    Greeting(SmtpGreetingGetError),
    /// The EHLO coroutine failed.
    Ehlo(SmtpEhloError),
    /// The STARTTLS coroutine failed.
    StartTls(SmtpStartTlsError),
    /// The AUTH coroutine failed.
    Authenticate(SmtpAuthenticateError),
    /// The session-opening coroutine failed.
    SessionOpen(SmtpSessionOpenError),
    /// The DATA coroutine failed.
    Data(SmtpDataError),
    /// The raw passthrough coroutine failed.
    Raw(SmtpRawError),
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
    /// The session options name a network profile other than the
    /// default, while [`SmtpClientStd`] holds the settings of profile 0
    /// only: [`SmtpClientStd::connect`] fails with it before opening a
    /// socket.
    ProfileUnsupported(NetProfile),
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
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::Authenticate(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::Data(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::MessageSend(err) => fmt::Display::fmt(err, f),
            Self::AlpnConflict { tls, session } => write!(
                f,
                "ALPN set in the TLS options as {tls:?} and in the session options as {session:?}"
            ),
            Self::ProfileUnsupported(profile) => write!(
                f,
                "SMTP network profile {} unsupported: the std client connects with profile 0 only",
                profile.0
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
            Self::Command(err) => err.source(),
            Self::Greeting(err) => err.source(),
            Self::Ehlo(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::Authenticate(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::Data(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::MessageSend(err) => err.source(),
            Self::Transport(err) => err.source(),
            _ => None,
        }
    }
}

impl From<SmtpCommandError> for SmtpClientError {
    fn from(err: SmtpCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<SmtpGreetingGetError> for SmtpClientError {
    fn from(err: SmtpGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<SmtpEhloError> for SmtpClientError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl From<SmtpStartTlsError> for SmtpClientError {
    fn from(err: SmtpStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<SmtpAuthenticateError> for SmtpClientError {
    fn from(err: SmtpAuthenticateError) -> Self {
        Self::Authenticate(err)
    }
}

impl From<SmtpSessionOpenError> for SmtpClientError {
    fn from(err: SmtpSessionOpenError) -> Self {
        Self::SessionOpen(err)
    }
}

impl From<SmtpDataError> for SmtpClientError {
    fn from(err: SmtpDataError) -> Self {
        Self::Data(err)
    }
}

impl From<SmtpRawError> for SmtpClientError {
    fn from(err: SmtpRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<SmtpMessageSendError> for SmtpClientError {
    fn from(err: SmtpMessageSendError) -> Self {
        Self::MessageSend(err)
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
    /// ([`SmtpDataError::Unconfirmed`]), bytes past a STARTTLS reply, an
    /// AUTH exchange failing on a challenge or in its mechanism (its
    /// cancellation's reply may be left unread), the RSET of a message
    /// send failing ([`SmtpMessageSendError::ResetFailed`]), a failure of
    /// the implementor's transport, and
    /// [`ConnectionLost`](Self::ConnectionLost) itself.
    ///
    /// A command refused with 421 loses the connection too, whatever the
    /// command: the server is closing it (RFC 5321 §3.8). Any other
    /// refusal read whole loses nothing, and neither does a refusal before
    /// any write.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-3.8>
    ///
    /// [`SMTP_MAX_REPLY_LEN`]: crate::send::SMTP_MAX_REPLY_LEN
    pub fn is_connection_lost(&self) -> bool {
        match self {
            Self::Command(err) => command_lost(err),
            Self::Greeting(err) => greeting_lost(err),
            Self::Ehlo(err) => ehlo_lost(err),
            Self::StartTls(err) => start_tls_lost(err),
            Self::Authenticate(err) => authenticate_lost(err),
            Self::SessionOpen(err) => session_open_lost(err),
            Self::Data(err) => data_lost(err),
            Self::Raw(SmtpRawError::Send(_)) => true,
            Self::MessageSend(err) => message_send_lost(err),
            Self::AlpnConflict { .. } | Self::ProfileUnsupported(_) => false,
            Self::Transport(_) | Self::ConnectionLost => true,
        }
    }
}

/// Whether a command failure lost the connection: the 421 of a server
/// closing it, and anything but a refusal read whole.
fn command_lost(err: &SmtpCommandError) -> bool {
    match &err.failure {
        SmtpCommandFailure::Rejected { code, .. } => *code == CLOSING,
        SmtpCommandFailure::Send(_) => true,
    }
}

/// Whether a greeting failure lost the connection: the 421 of a server
/// closing it, and anything but a refusal read whole.
fn greeting_lost(err: &SmtpGreetingGetError) -> bool {
    match err {
        SmtpGreetingGetError::Rejected { code, .. } => *code == CLOSING,
        SmtpGreetingGetError::Eof
        | SmtpGreetingGetError::TooLarge(_)
        | SmtpGreetingGetError::ParseResponse(_)
        | SmtpGreetingGetError::Net(_) => true,
    }
}

/// Whether an EHLO failure lost the connection: the 421 of a server
/// closing it, and anything but a refusal read whole.
fn ehlo_lost(err: &SmtpEhloError) -> bool {
    match err {
        SmtpEhloError::Rejected { code, .. } => *code == CLOSING,
        SmtpEhloError::Eof
        | SmtpEhloError::TooLarge(_)
        | SmtpEhloError::ParseResponse(_)
        | SmtpEhloError::Net(_) => true,
    }
}

/// Whether a STARTTLS failure lost the connection: the 421 of a server
/// closing it, and anything but a refusal read whole.
fn start_tls_lost(err: &SmtpStartTlsError) -> bool {
    match err {
        SmtpStartTlsError::Rejected { code, .. } => *code == CLOSING,
        SmtpStartTlsError::Injection | SmtpStartTlsError::Send(_) => true,
    }
}

/// Whether a DATA failure lost the connection: the 421 of a server
/// closing it, and anything but a refusal of the command or of the body,
/// read whole.
fn data_lost(err: &SmtpDataError) -> bool {
    match err {
        SmtpDataError::CommandRejected { code, .. } | SmtpDataError::BodyRejected { code, .. } => {
            *code == CLOSING
        }
        SmtpDataError::Send(_) | SmtpDataError::Unconfirmed(_) => true,
    }
}

/// Whether a message send lost the connection, step by step.
fn message_send_lost(err: &SmtpMessageSendError) -> bool {
    match err {
        SmtpMessageSendError::MailFrom(err) => command_lost(err),
        SmtpMessageSendError::RcptTo { error, .. } => command_lost(error),
        SmtpMessageSendError::NoRecipient(_) => false,
        SmtpMessageSendError::Data(err) => data_lost(err),
        SmtpMessageSendError::ResetFailed { .. } => true,
    }
}

/// Whether an AUTH exchange lost the connection, by the rule of its
/// mechanism; a mechanism refused before any write loses nothing.
fn authenticate_lost(err: &SmtpAuthenticateError) -> bool {
    match err {
        SmtpAuthenticateError::UnsupportedMechanism(_) => false,
        SmtpAuthenticateError::Anonymous(err) => err.lost(),
        SmtpAuthenticateError::Login(err) => err.lost(),
        SmtpAuthenticateError::Plain(err) => err.lost(),
        SmtpAuthenticateError::Oauthbearer(err) => err.lost(),
        SmtpAuthenticateError::Xoauth2(err) => err.lost(),
        #[cfg(feature = "scram")]
        SmtpAuthenticateError::ScramSha256(err) => err.lost(),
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
        Session::Greeting(err) => greeting_lost(err),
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
    /// Whether the exchange lost the connection: the 421 of a server
    /// closing it, and anything but a refusal read whole or a success
    /// where a challenge was expected.
    fn lost(&self) -> bool;
}

/// Implements [`SmtpAuthLost`] for AUTH errors whose refusals, each with
/// its reply code, are the variants named, then the success read where
/// a challenge was expected when the mechanism has one.
macro_rules! smtp_auth_lost {
    ($($err:ty => $($refusal:ident)|+ $(, $success:ident)?;)+) => {
        $(
            impl SmtpAuthLost for $err {
                fn lost(&self) -> bool {
                    match self {
                        $(Self::$refusal { code, .. })|+ => *code == CLOSING,
                        $(Self::$success => false,)?
                        Self::Ehlo(err) => ehlo_lost(err),
                        Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => true,
                    }
                }
            }
        )+
    };
}

smtp_auth_lost! {
    SmtpAuthAnonymousError => Rejected, ExpectedContinuationRequest;
    SmtpAuthLoginError => Rejected, ExpectedContinuationRequest;
    SmtpAuthPlainError => Rejected, ExpectedContinuationRequest;
    SmtpAuthOauthbearerError => Rejected | RejectedWithError, ExpectedContinuationRequest;
    SmtpAuthXoauth2Error => Rejected | RejectedWithError, ExpectedContinuationRequest;
}

#[cfg(feature = "scram")]
smtp_auth_lost! {
    SmtpAuthScramSha256Error => Rejected;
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
        /// [`SmtpClientStd`] implements it over pimalaya-stream's `NetHost`
        /// (`std` feature); a caller whose transport is its own (a JNI
        /// upcall bridge, a pre-authenticated proxy socket, an in-memory
        /// test double) implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Smtp`] vocabulary on
        /// the stream [`handle`] names, [`HANDLE`] by default.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine of
        /// another vocabulary, or a future that is no coroutine at all,
        /// compiles and panics at its first resume. The commands below run
        /// over [`Smtp`] only.
        ///
        /// SMTP has no tags, so a command failing after its write can
        /// leave the rest of its reply on the stream, where it would
        /// answer the next command. An implementation of [`run`] on its
        /// own host must do what [`SmtpClientStd`] does: once a command
        /// failed with an error whose [`is_connection_lost`] is true,
        /// refuse every command on that stream, with
        /// [`SmtpClientError::ConnectionLost`], until it is reconnected.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
        /// [`is_connection_lost`]: SmtpClientError::is_connection_lost
        pub trait SmtpClient {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as [`SmtpClientStd`] does with the read timeout
            /// of its `NetHost`, or a silent server holds a command for
            /// ever.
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
        /// resumes. The `Send` bounds keep every command spawnable: a plain
        /// `async fn` in a trait cannot promise that the future it returns
        /// is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so
        /// `&mut Self` carries through. [`SmtpClient`] carries no such
        /// bound: a blocking call returns a value, and requiring `Send`
        /// there would exclude a client built on a thread-affine handle.
        ///
        /// An implementation of [`run`] refuses every command once one
        /// lost the connection, as [`SmtpClient`] says. A [`run`] future
        /// dropped before it completes (a timeout, a `select`) leaves a
        /// reply of its command on the stream, so an implementation must
        /// not run the next command on it: it opens a new stream, or
        /// refuses with io-free's [`RunGuard`], returned as a lost
        /// connection.
        ///
        /// [`run`]: Self::run
        /// [`RunGuard`]: io_free::run::RunGuard
        pub trait SmtpClientAsync: Send {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as [`SmtpClientStd`] does with the read timeout
            /// of its `NetHost`, or a silent server holds a command for
            /// ever.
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

    /// SASL `AUTH` (RFC 4954) with the mechanism the credentials name:
    /// ANONYMOUS, LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 or SCRAM-SHA-256.
    ///
    /// `domain` is the one an EHLO refreshing the capabilities sends, when
    /// `opts.ensure_capabilities` asks for it. SCRAM credentials carry the
    /// client nonce, which RFC 5802 wants drawn from at least 18 bytes of
    /// cryptographic randomness. A mechanism this crate does not frame
    /// fails with [`SmtpAuthenticateError::UnsupportedMechanism`] before
    /// anything is written.
    fn authenticate(
        sasl: Sasl,
        domain: SmtpEhloDomain<'_>,
        opts: SmtpAuthenticateOptions,
    ) -> () {
        smtp_authenticate(IO, handle, sasl, &domain, &opts)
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
    fn message_send(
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
/// and each write to a server not reading as well, as the read, connect
/// and write timeouts of pimalaya-stream's [`NetHost`].
#[cfg(feature = "std")]
pub const SMTP_READ_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(feature = "std")]
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// Twice the longest reply, so that a reply too long fails in its
/// coroutine, past [`SMTP_MAX_REPLY_LEN`], before the buffer is full.
#[cfg(feature = "std")]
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
#[cfg(feature = "std")]
pub struct SmtpClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    lost: bool,
}

#[cfg(feature = "std")]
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

#[cfg(feature = "std")]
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

    /// Runs a coroutine to completion, each network request of the
    /// [`Smtp`] vocabulary answered by its [`NetHost`], a read asking no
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
                    request: SmtpYield::Net(ask),
                    answer,
                } => host.answer(ask, answer),
                PumpState::Complete(output) => break output,
            }
        }
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for SmtpClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpClientStd").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use core::{error::Error, future::Future};

    use alloc::{
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::net::NetError;
    use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};

    use crate::{
        client::*,
        coroutine::script::{Scripted, Step, Step::*},
        rfc5321::{SmtpDomain, SmtpEhloDomain, SmtpForwardPath, SmtpMailbox, SmtpReversePath},
    };

    impl SmtpClient for Scripted<'_> {
        fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
        where
            F: Future<Output = Result<T, E>>,
            SmtpClientError: From<E>,
        {
            Ok(self.pump(coroutine)?)
        }
    }

    /// `authenticate` runs the mechanism the credentials name, its options
    /// reaching the coroutine of the mechanism: the EHLO refreshing the
    /// capabilities follows the exchange when asked.
    #[test]
    fn authenticate_runs_the_mechanism_of_the_credentials() {
        let steps = [
            Write(b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"235 2.7.0 Authentication successful\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 example.com\r\n"),
        ];
        let mut client = Scripted::new(&steps);
        let sasl = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("secret").into(),
        });
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let opts = SmtpAuthenticateOptions {
            ensure_capabilities: true,
            ..Default::default()
        };

        client.authenticate(sasl, domain, opts).unwrap();
        client.finish();
    }

    /// An RSET recovering from a refused recipient that never got its
    /// reply leaves the stream out of step: the send counts as lost.
    #[test]
    fn a_send_whose_rset_got_no_reply_loses_the_connection() {
        let steps = [
            Write(b"MAIL FROM:<a@x>\r\n"),
            Read(b"250 OK\r\n"),
            Write(b"RCPT TO:<c@x>\r\n"),
            Read(b"550 no such user\r\n"),
            Write(b"RSET\r\n"),
            Read(b""),
        ];
        let mut client = Scripted::new(&steps);
        let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
        let to = vec![SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap())];

        let err = client
            .message_send(from, to, b"\r\nbody\r\n", Default::default())
            .unwrap_err();
        client.finish();

        assert!(err.is_connection_lost(), "{err:?}");
    }

    /// Every command with no failure of its own, alone then as a step of
    /// a message send, each refused with a 550, closed with a 421, then
    /// failing on its read: the failure names its command, says each
    /// level of its chain once, and loses the connection on the 421 and on
    /// the failed read only.
    #[test]
    fn a_failed_command_names_itself_and_says_each_level_once() {
        const COMMANDS: [&str; 7] = [
            "HELO",
            "MAIL FROM",
            "RCPT TO",
            "NOOP",
            "RSET",
            "QUIT",
            "MAIL FROM",
        ];

        let from = || SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
        let to = || SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap());

        let chain = |err: &SmtpClientError| {
            let mut chain = Vec::new();
            let mut level: Option<&dyn Error> = Some(err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            chain
        };

        let fail = |answer: Step<'static>| {
            let steps = [
                Write(b"HELO example.com\r\n"),
                answer.clone(),
                Write(b"MAIL FROM:<a@x>\r\n"),
                answer.clone(),
                Write(b"RCPT TO:<c@x>\r\n"),
                answer.clone(),
                Write(b"NOOP\r\n"),
                answer.clone(),
                Write(b"RSET\r\n"),
                answer.clone(),
                Write(b"QUIT\r\n"),
                answer.clone(),
                Write(b"MAIL FROM:<a@x>\r\n"),
                answer,
            ];
            let mut client = Scripted::new(&steps);
            let domain = SmtpDomain::try_from("example.com").unwrap();
            let send = Default::default();

            let errs = [
                client.helo(domain).unwrap_err(),
                client.mail(from(), Vec::new()).unwrap_err(),
                client.rcpt(to(), Vec::new()).unwrap_err(),
                client.noop().unwrap_err(),
                client.rset().unwrap_err(),
                client.quit().unwrap_err(),
                client
                    .message_send(from(), vec![to()], b"\r\nbody\r\n", send)
                    .unwrap_err(),
            ];
            client.finish();

            errs
        };

        let cases: [(Step<'static>, &[&str], bool); 3] = [
            (Read(b"550 no\r\n"), &[": rejected 550 no"], false),
            (Read(b"421 closing\r\n"), &[": rejected 421 closing"], true),
            (
                Fail(NetError::TimedOut),
                &["", "SMTP command failed", "Network request timed out"],
                true,
            ),
        ];

        for (answer, levels, lost) in cases {
            let levels_of = |command: &str| {
                let mut expected = vec![format!("SMTP {command} failed{}", levels[0])];
                expected.extend(levels[1..].iter().map(ToString::to_string));
                expected
            };

            for (err, command) in fail(answer.clone()).iter().zip(COMMANDS) {
                assert_eq!(chain(err), levels_of(command));
                assert_eq!(err.is_connection_lost(), lost, "{err:?}");
            }

            let mut steps = vec![
                Write(b"MAIL FROM:<a@x>\r\n"),
                Read(b"250 OK\r\n"),
                Write(b"RCPT TO:<c@x>\r\n"),
                answer,
            ];

            if !lost {
                steps.push(Write(b"RSET\r\n"));
                steps.push(Read(b"250 OK\r\n"));
            }

            let mut client = Scripted::new(&steps);
            let send = Default::default();
            let err = client
                .message_send(from(), vec![to()], b"\r\nbody\r\n", send)
                .unwrap_err();
            client.finish();

            let mut expected = vec![String::from("Recipient <c@x>")];
            expected.extend(levels_of("RCPT TO"));

            assert_eq!(chain(&err), expected);
            assert_eq!(err.is_connection_lost(), lost, "{err:?}");
        }
    }
}
