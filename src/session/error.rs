//! # SMTP session open error
//!
//! [`SmtpSessionOpenError`], the failure of opening a session: a refusal
//! before any write, the host's network error, or the error of a step.

use core::{error::Error, fmt};

#[cfg(feature = "url")]
use alloc::string::String;

use io_free::net::NetError;
use io_sasl::mechanism::SaslMechanism;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    rfc3207::starttls::*,
    rfc4954::authenticate::*,
    rfc5321::{ehlo::*, greeting::*},
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
};

/// Failure causes while opening an SMTP session.
#[derive(Debug)]
pub enum SmtpSessionOpenError {
    /// STARTTLS was requested on a transport that is already TLS.
    StartTlsOverTls,
    /// STARTTLS was requested on a local socket, which has no host name
    /// for the server's certificate to carry.
    StartTlsOverUnix,
    /// The server sent bytes past the STARTTLS 220 reply.
    ///
    /// RFC 3207 §4 forbids them, so their presence means an attacker
    /// injected plaintext commands the server will replay inside the TLS
    /// session. The upgrade is refused rather than performed: this is
    /// [`SmtpStartTlsError::Injection`] lifted to the session.
    StartTlsInjection,
    /// Credentials were given for a mechanism this crate does not
    /// frame.
    ///
    /// io-sasl computes more mechanisms than SMTP wires up here; the
    /// ones left out are named rather than silently skipped, so a
    /// caller learns which of its credentials this crate cannot use.
    UnsupportedMechanism(SaslMechanism),
    /// The host failed to connect or to upgrade the stream to TLS.
    Net(NetError),
    /// The URL carries no host to connect to.
    #[cfg(feature = "url")]
    UrlMissingHost(String),
    /// The URL scheme is none of smtp, smtps and unix.
    #[cfg(feature = "url")]
    UrlUnsupportedScheme(String, String),
    /// The greeting coroutine failed.
    Greeting(SmtpGreetingGetError),
    /// The EHLO coroutine failed.
    Ehlo(SmtpEhloError),
    /// The STARTTLS coroutine failed.
    StartTls(SmtpStartTlsError),
    /// The AUTH ANONYMOUS coroutine failed.
    AuthAnonymous(SmtpAuthAnonymousError),
    /// The AUTH LOGIN coroutine failed.
    AuthLogin(SmtpAuthLoginError),
    /// The AUTH PLAIN coroutine failed.
    AuthPlain(SmtpAuthPlainError),
    /// The AUTH OAUTHBEARER coroutine failed.
    AuthOauthbearer(SmtpAuthOauthbearerError),
    /// The AUTH XOAUTH2 coroutine failed.
    AuthXoauth2(SmtpAuthXoauth2Error),
    /// The AUTH SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    AuthScramSha256(SmtpAuthScramSha256Error),
}

impl fmt::Display for SmtpSessionOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartTlsOverTls => f.write_str(
                "STARTTLS requested on an already-encrypted transport: TLS is active",
            ),
            Self::StartTlsOverUnix => f.write_str(
                "STARTTLS requested on a unix socket: no host name to verify the certificate against",
            ),
            Self::StartTlsInjection => f.write_str(
                "SMTP STARTTLS reply carried trailing bytes: refusing the TLS upgrade",
            ),
            Self::UnsupportedMechanism(mechanism) => write!(
                f,
                "{} SASL mechanism is not supported by this crate",
                mechanism.as_str()
            ),
            Self::Net(_) => f.write_str("SMTP session failed"),
            #[cfg(feature = "url")]
            Self::UrlMissingHost(url) => write!(f, "SMTP URL `{url}` has no host"),
            #[cfg(feature = "url")]
            Self::UrlUnsupportedScheme(url, scheme) => write!(
                f,
                "SMTP URL `{url}` has unsupported scheme `{scheme}` (expected `smtp`, `smtps` or `unix`)"
            ),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::AuthAnonymous(err) => fmt::Display::fmt(err, f),
            Self::AuthLogin(err) => fmt::Display::fmt(err, f),
            Self::AuthPlain(err) => fmt::Display::fmt(err, f),
            Self::AuthOauthbearer(err) => fmt::Display::fmt(err, f),
            Self::AuthXoauth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpSessionOpenError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::Greeting(err) => err.source(),
            Self::Ehlo(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::AuthAnonymous(err) => err.source(),
            Self::AuthLogin(err) => err.source(),
            Self::AuthPlain(err) => err.source(),
            Self::AuthOauthbearer(err) => err.source(),
            Self::AuthXoauth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.source(),
            _ => None,
        }
    }
}

impl From<NetError> for SmtpSessionOpenError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

impl From<SmtpGreetingGetError> for SmtpSessionOpenError {
    fn from(err: SmtpGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<SmtpEhloError> for SmtpSessionOpenError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl From<SmtpStartTlsError> for SmtpSessionOpenError {
    fn from(err: SmtpStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<SmtpAuthAnonymousError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthAnonymousError) -> Self {
        Self::AuthAnonymous(err)
    }
}

impl From<SmtpAuthLoginError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthLoginError) -> Self {
        Self::AuthLogin(err)
    }
}

impl From<SmtpAuthPlainError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthPlainError) -> Self {
        Self::AuthPlain(err)
    }
}

impl From<SmtpAuthOauthbearerError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthOauthbearerError) -> Self {
        Self::AuthOauthbearer(err)
    }
}

impl From<SmtpAuthXoauth2Error> for SmtpSessionOpenError {
    fn from(err: SmtpAuthXoauth2Error) -> Self {
        Self::AuthXoauth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<SmtpAuthScramSha256Error> for SmtpSessionOpenError {
    fn from(err: SmtpAuthScramSha256Error) -> Self {
        Self::AuthScramSha256(err)
    }
}

/// Lifts the failure of the mechanism to the session, each to its own
/// variant.
impl From<SmtpAuthenticateError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthenticateError) -> Self {
        match err {
            SmtpAuthenticateError::UnsupportedMechanism(mechanism) => {
                Self::UnsupportedMechanism(mechanism)
            }
            SmtpAuthenticateError::Anonymous(err) => Self::AuthAnonymous(err),
            SmtpAuthenticateError::Login(err) => Self::AuthLogin(err),
            SmtpAuthenticateError::Plain(err) => Self::AuthPlain(err),
            SmtpAuthenticateError::Oauthbearer(err) => Self::AuthOauthbearer(err),
            SmtpAuthenticateError::Xoauth2(err) => Self::AuthXoauth2(err),
            #[cfg(feature = "scram")]
            SmtpAuthenticateError::ScramSha256(err) => Self::AuthScramSha256(err),
        }
    }
}
