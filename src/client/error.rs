//! # SMTP client error
//!
//! [`SmtpClientError`], the error of every command, and the rule telling
//! whether it lost the connection.

use core::{error::Error, fmt};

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

/// The error of the SMTP commands.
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
            Self::ConnectionLost => true,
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
            Self::ConnectionLost => None,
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
    /// Only a refusal read whole, 421 aside, a success where a challenge was
    /// expected, and a refusal before any write keep it.
    fn lost(&self) -> bool;
}

/// Implements [`SmtpAuthLost`] for AUTH errors.
///
/// Each names its refusal variants, holding a reply code, then the variant
/// keeping the connection without one, when the mechanism has it: the
/// success read where a challenge was expected, or a refusal before any
/// write.
macro_rules! smtp_auth_lost {
    ($($err:ty => $($refusal:ident)|+ $(, $kept:ident)?;)+) => {
        $(
            impl SmtpAuthLost for $err {
                fn lost(&self) -> bool {
                    match self {
                        $(Self::$refusal { code, .. })|+ => *code == CLOSING,
                        $(Self::$kept => false,)?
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

/// A nonce not drawn fails before any write, keeping the connection.
#[cfg(feature = "scram")]
impl SmtpAuthLost for SmtpAuthScramSha256Error {
    fn lost(&self) -> bool {
        match self {
            Self::Rejected { code, .. } => *code == CLOSING,
            Self::Random(_) => false,
            Self::Ehlo(err) => ehlo_lost(err),
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => true,
        }
    }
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

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec::Vec};

    use io_net::NetError;
    #[cfg(feature = "scram")]
    use io_random::RandomError;

    #[cfg(feature = "scram")]
    use crate::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;
    use crate::{
        client::error::SmtpClientError,
        message::SmtpMessageSendError,
        rfc3207::starttls::SmtpStartTlsError,
        rfc4954::{auth_data::SmtpAuthChallengeError, authenticate::SmtpAuthenticateError},
        rfc5321::{data::SmtpDataError, greeting::SmtpGreetingGetError},
        sasl::auth_login::SmtpAuthLoginError,
        send::{SmtpCommandError, SmtpCommandFailure, SmtpCommandSendError},
        session::error::SmtpSessionOpenError,
    };

    fn noop(failure: SmtpCommandFailure) -> SmtpClientError {
        SmtpClientError::from(SmtpCommandError {
            command: "NOOP",
            failure,
        })
    }

    fn refused() -> SmtpCommandFailure {
        SmtpCommandFailure::Rejected {
            code: 550,
            message: String::from("no"),
        }
    }

    /// Only a failure that may leave a reply on the stream loses the
    /// connection.
    ///
    /// A refusal read whole does not, a reply half read does.
    #[test]
    fn the_connection_is_lost_mid_reply_only() {
        let lost = [
            noop(SmtpCommandFailure::Send(SmtpCommandSendError::Eof)),
            noop(SmtpCommandFailure::Send(SmtpCommandSendError::Net(
                NetError::TimedOut,
            ))),
            SmtpClientError::Data(SmtpDataError::Unconfirmed(SmtpCommandSendError::Eof)),
            SmtpClientError::MessageSend(SmtpMessageSendError::Data(SmtpDataError::Send(
                SmtpCommandSendError::TooLarge(1),
            ))),
            SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(
                SmtpGreetingGetError::Send(SmtpCommandSendError::Net(NetError::TimedOut)),
            )),
            SmtpClientError::SessionOpen(SmtpSessionOpenError::StartTlsInjection),
            SmtpClientError::StartTls(SmtpStartTlsError::Injection),
            SmtpClientError::Authenticate(SmtpAuthenticateError::Login(
                SmtpAuthLoginError::Challenge(SmtpAuthChallengeError::Base64),
            )),
            SmtpClientError::ConnectionLost,
        ];

        for err in lost {
            assert!(err.is_connection_lost(), "{err:?}");
        }

        let kept = [
            noop(refused()),
            SmtpClientError::Data(SmtpDataError::BodyRejected {
                code: 554,
                message: String::from("no"),
            }),
            SmtpClientError::MessageSend(SmtpMessageSendError::NoRecipient(Vec::new())),
            SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(
                SmtpGreetingGetError::Rejected {
                    code: 554,
                    message: String::from("no"),
                },
            )),
            SmtpClientError::SessionOpen(SmtpSessionOpenError::StartTlsOverTls),
            SmtpClientError::Authenticate(SmtpAuthenticateError::Login(
                SmtpAuthLoginError::Rejected {
                    code: 535,
                    message: String::from("no"),
                },
            )),
        ];

        for err in kept {
            assert!(!err.is_connection_lost(), "{err:?}");
        }
    }

    /// A host without random bytes fails SCRAM before AUTH is written: the
    /// connection stays in step.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_nonce_the_host_cannot_draw_loses_nothing() {
        let unavailable = SmtpAuthScramSha256Error::Random(RandomError::Unavailable);
        let err = SmtpClientError::SessionOpen(SmtpSessionOpenError::AuthScramSha256(unavailable));
        assert!(!err.is_connection_lost(), "{err:?}");
    }
}
