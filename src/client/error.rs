//! # SMTP client error
//!
//! [`SmtpClientError`], the error of every client surface, and the rule
//! telling whether it lost the connection.

use core::{error::Error, fmt};

use alloc::{boxed::Box, string::String, vec::Vec};

use io_free::net::connect::NetProfile;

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

/// The error of the client surfaces.
#[derive(Debug)]
pub enum SmtpClientError {
    /// HELO, MAIL FROM, RCPT TO, NOOP, RSET or QUIT failed.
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
    /// The TLS and session options set two different ALPN lists.
    ///
    /// Which one to offer is ambiguous, so the connect fails before any socket.
    AlpnConflict {
        /// The protocols of `tls.rustls.alpn`.
        tls: Vec<String>,
        /// The protocols of `session.alpn`.
        session: Vec<String>,
    },
    /// A network profile other than 0, the only one the std client holds.
    ProfileUnsupported(NetProfile),
    /// The implementor's own transport failed, outside any coroutine.
    Transport(Box<dyn Error + Send + Sync>),
    /// Refused unwritten: an earlier command lost the connection.
    ConnectionLost,
}

impl SmtpClientError {
    /// Whether the stream is out of step with the server, closed to commands.
    ///
    /// SMTP has no tags: a failure past the write may leave a reply that would
    /// answer the next command, and a 421 closes the connection (RFC 5321
    /// §3.8). A refusal read whole, or before any write, loses nothing.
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

/// An AUTH failure, told apart for [`SmtpClientError::is_connection_lost`].
trait SmtpAuthLost {
    /// Whether the exchange lost the connection.
    ///
    /// Only a refusal read whole, 421 aside, and a success where a challenge
    /// was expected keep it.
    fn lost(&self) -> bool;
}

/// Implements [`SmtpAuthLost`] for AUTH errors.
///
/// Each names its refusal variants, holding a reply code, then the success
/// read where a challenge was expected, when the mechanism has one.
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

/// Whether a command failure lost the connection.
fn command_lost(err: &SmtpCommandError) -> bool {
    match &err.failure {
        SmtpCommandFailure::Rejected { code, .. } => *code == CLOSING,
        SmtpCommandFailure::Send(_) => true,
    }
}

/// Whether a greeting failure lost the connection.
fn greeting_lost(err: &SmtpGreetingGetError) -> bool {
    match err {
        SmtpGreetingGetError::Rejected { code, .. } => *code == CLOSING,
        SmtpGreetingGetError::Send(_) => true,
    }
}

/// Whether an EHLO failure lost the connection.
fn ehlo_lost(err: &SmtpEhloError) -> bool {
    match err {
        SmtpEhloError::Rejected { code, .. } => *code == CLOSING,
        SmtpEhloError::Send(_) => true,
    }
}

/// Whether a STARTTLS failure lost the connection.
fn start_tls_lost(err: &SmtpStartTlsError) -> bool {
    match err {
        SmtpStartTlsError::Rejected { code, .. } => *code == CLOSING,
        SmtpStartTlsError::Injection | SmtpStartTlsError::Send(_) => true,
    }
}

/// Whether a DATA failure lost the connection.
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

/// Whether an AUTH exchange lost the connection, by its mechanism.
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

/// Whether a session open lost the connection, step by step.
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
