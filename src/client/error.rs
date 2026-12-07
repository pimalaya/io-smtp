//! # SMTP client error
//!
//! [`SmtpClientError`], the error of every client surface: the error of
//! each command forwarded, plus the failures of a connect and of a
//! transport, and the rule telling whether one lost the connection.

use core::{error::Error, fmt};

use alloc::{boxed::Box, string::String, vec::Vec};

use io_free::net::NetProfile;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    message::*,
    rfc3207::starttls::*,
    rfc4954::authenticate::*,
    rfc5321::{data::*, ehlo::*, greeting::*, raw::*},
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::{SmtpCommandError, SmtpCommandFailure},
    session::error::SmtpSessionOpenError,
};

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
    ///
    /// [`SmtpClientStd`]: crate::client::std::SmtpClientStd
    /// [`SmtpClientStd::connect`]: crate::client::std::SmtpClientStd::connect
    ProfileUnsupported(NetProfile),
    /// The implementor's own transport failed.
    ///
    /// [`SmtpClientStd`] answers its I/O failures to the coroutine, so they
    /// come back in its error; this variant is for failures outside any
    /// coroutine, such as a JNI upcall or a runtime-specific socket error.
    ///
    /// [`SmtpClientStd`]: crate::client::std::SmtpClientStd
    Transport(Box<dyn Error + Send + Sync>),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one was
    /// refused unwritten: what is left of a reply on the stream would
    /// answer it.
    ConnectionLost,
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
        SmtpGreetingGetError::Send(_) => true,
    }
}

/// Whether an EHLO failure lost the connection: the 421 of a server
/// closing it, and anything but a refusal read whole.
fn ehlo_lost(err: &SmtpEhloError) -> bool {
    match err {
        SmtpEhloError::Rejected { code, .. } => *code == CLOSING,
        SmtpEhloError::Send(_) => true,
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
