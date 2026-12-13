//! # AUTH OAUTHBEARER
//!
//! The OAUTHBEARER mechanism (RFC 7628) over AUTH (RFC 4954), inline
//! (SASL-IR) or after an empty challenge.
//!
//! [`SaslOauthbearer`] from io-sasl computes every response: it answers an
//! error challenge with the single `%x01` of RFC 7628 §3.2.3, and hands the
//! error JSON back once the exchange is over.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use secrecy::SecretString;
//!
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc5321::ehlo_domain::SmtpEhloDomain,
//!     rfc7628::auth_oauthbearer::{SmtpAuthOauthbearerOptions, smtp_auth_oauthbearer},
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A ready stream: connected, TLS negotiated, EHLO done.
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let token = SecretString::from("ya29.tokenvalue".to_string());
//! let domain = SmtpEhloDomain::try_from("client.example.org").unwrap();
//! let opts = SmtpAuthOauthbearerOptions::default();
//!
//! let io = Io::<Smtp>::new();
//! let (username, host, port) = ("alice@example.org", "smtp.example.org", 587);
//! let coroutine = smtp_auth_oauthbearer(io, Handle(0), username, host, port, &token, &domain, &opts);
//! let coroutine = pin!(coroutine);
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request: ask, mut answer } => {
//!             match ask {
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
//!                 }
//!                 _ => unreachable!("AUTH OAUTHBEARER only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::string::{String, ToString};

use io_free::{buffer::Handle, io::Io};
use io_sasl::{
    coroutine::{SaslArg, SaslCoroutine, SaslCoroutineState},
    rfc7628::oauthbearer::{SaslOauthbearer, SaslOauthbearerCreds, SaslOauthbearerError},
};
use secrecy::SecretString;

use crate::{
    coroutine::SmtpIo,
    rfc4954::{
        auth_data::SmtpAuthChallengeError,
        exchange::{SmtpAuthFailure, auth_initial_response},
    },
    rfc5321::{ehlo::SmtpEhloError, ehlo_domain::SmtpEhloDomain},
    send::SmtpCommandSendError,
};

/// The mechanism name, as on the wire.
pub const OAUTHBEARER: &str = "OAUTHBEARER";

/// The failure of [`smtp_auth_oauthbearer`].
#[derive(Debug)]
pub enum SmtpAuthOauthbearerError {
    /// The server rejected the authentication.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The server rejected the authentication, after a challenge saying why.
    RejectedWithError {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
        /// The error payload of the challenge.
        err: String,
    },
    /// The server accepted before the expected challenge.
    ExpectedContinuationRequest,
    /// The challenge carried a payload that is not valid base64.
    Challenge(SmtpAuthChallengeError),
    /// The mechanism refused the exchange.
    ///
    /// A rejected token the server ended with a success lands here with its
    /// JSON, as does a challenge out of order.
    Mechanism(SaslOauthbearerError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The capability refresh after success failed.
    Ehlo(SmtpEhloError),
}

impl fmt::Display for SmtpAuthOauthbearerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP AUTH OAUTHBEARER failed: rejected {code} {message}")
            }
            Self::RejectedWithError { code, message, err } => write!(
                f,
                "SMTP AUTH OAUTHBEARER failed: rejected {code} {message} ({err})"
            ),
            Self::ExpectedContinuationRequest => f.write_str(
                "SMTP AUTH OAUTHBEARER failed: server did not send the expected continuation request",
            ),
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => {
                f.write_str("SMTP AUTH OAUTHBEARER failed")
            }
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpAuthOauthbearerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Challenge(err) => Some(err),
            Self::Mechanism(err) => Some(err),
            Self::Send(err) => Some(err),
            Self::Ehlo(err) => err.source(),
            _ => None,
        }
    }
}

impl From<SmtpAuthChallengeError> for SmtpAuthOauthbearerError {
    fn from(err: SmtpAuthChallengeError) -> Self {
        Self::Challenge(err)
    }
}

impl From<SaslOauthbearerError> for SmtpAuthOauthbearerError {
    fn from(err: SaslOauthbearerError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<SmtpCommandSendError> for SmtpAuthOauthbearerError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<SmtpEhloError> for SmtpAuthOauthbearerError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl SmtpAuthFailure<SaslOauthbearer> for SmtpAuthOauthbearerError {
    fn rejected(mechanism: &mut SaslOauthbearer, code: u16, message: String) -> Self {
        match mechanism.resume(SaslArg::Done) {
            SaslCoroutineState::Complete(Err(SaslOauthbearerError::Rejected(err))) => {
                Self::RejectedWithError { code, message, err }
            }
            _ => Self::Rejected { code, message },
        }
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }
}

/// Options of [`smtp_auth_oauthbearer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthOauthbearerOptions {
    /// Sends the credentials inline (SASL-IR) rather than after a challenge.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: OAUTHBEARER adds no security layer.
    pub ensure_capabilities: bool,
}

impl Default for SmtpAuthOauthbearerOptions {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
        }
    }
}

/// Authenticates with AUTH OAUTHBEARER, on a channel under TLS only.
///
/// `host` and `port` travel as is in the GS2 header and should match the
/// server the stream is connected to.
#[allow(clippy::too_many_arguments)]
pub async fn smtp_auth_oauthbearer<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    username: &str,
    host: &str,
    port: u16,
    token: &SecretString,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthOauthbearerOptions,
) -> Result<(), SmtpAuthOauthbearerError> {
    let mechanism = SaslOauthbearer::new(SaslOauthbearerCreds {
        username: username.to_string(),
        host: host.to_string(),
        port,
        token: token.clone(),
    });

    auth_initial_response(
        io,
        handle,
        OAUTHBEARER,
        mechanism,
        domain,
        opts.initial_request,
        opts.ensure_capabilities,
    )
    .await
}
