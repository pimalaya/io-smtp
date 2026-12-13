//! # AUTH XOAUTH2
//!
//! The pre-standard XOAUTH2 mechanism over AUTH (RFC 4954), inline (SASL-IR)
//! or after an empty challenge. Prefer OAUTHBEARER (RFC 7628) when offered.
//!
//! [`SaslXoauth2`] from io-sasl computes every response: it answers an error
//! challenge with the empty response the protocol asks, and hands the error
//! JSON back once the exchange is over.
//!
//! Refs: <https://developers.google.com/workspace/gmail/imap/xoauth2-protocol>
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
//!     sasl::auth_xoauth2::{SmtpAuthXoauth2Options, smtp_auth_xoauth2},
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
//! let opts = SmtpAuthXoauth2Options::default();
//!
//! let io = Io::<Smtp>::new();
//! let username = "alice@example.org";
//! let coroutine = pin!(smtp_auth_xoauth2(io, Handle(0), username, &token, &domain, &opts));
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
//!                 _ => unreachable!("AUTH XOAUTH2 only reads and writes"),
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
    xoauth2::{SaslXoauth2, SaslXoauth2Creds, SaslXoauth2Error},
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
pub const XOAUTH2: &str = "XOAUTH2";

/// The failure of [`smtp_auth_xoauth2`].
#[derive(Debug)]
pub enum SmtpAuthXoauth2Error {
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
    Mechanism(SaslXoauth2Error),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The capability refresh after success failed.
    Ehlo(SmtpEhloError),
}

impl fmt::Display for SmtpAuthXoauth2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP AUTH XOAUTH2 failed: rejected {code} {message}")
            }
            Self::RejectedWithError { code, message, err } => {
                write!(
                    f,
                    "SMTP AUTH XOAUTH2 failed: rejected {code} {message} ({err})"
                )
            }
            Self::ExpectedContinuationRequest => f.write_str(
                "SMTP AUTH XOAUTH2 failed: server did not send the expected continuation request",
            ),
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => {
                f.write_str("SMTP AUTH XOAUTH2 failed")
            }
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpAuthXoauth2Error {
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

impl From<SmtpAuthChallengeError> for SmtpAuthXoauth2Error {
    fn from(err: SmtpAuthChallengeError) -> Self {
        Self::Challenge(err)
    }
}

impl From<SaslXoauth2Error> for SmtpAuthXoauth2Error {
    fn from(err: SaslXoauth2Error) -> Self {
        Self::Mechanism(err)
    }
}

impl From<SmtpCommandSendError> for SmtpAuthXoauth2Error {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<SmtpEhloError> for SmtpAuthXoauth2Error {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl SmtpAuthFailure<SaslXoauth2> for SmtpAuthXoauth2Error {
    fn rejected(mechanism: &mut SaslXoauth2, code: u16, message: String) -> Self {
        match mechanism.resume(SaslArg::Done) {
            SaslCoroutineState::Complete(Err(SaslXoauth2Error::Rejected(err))) => {
                Self::RejectedWithError { code, message, err }
            }
            _ => Self::Rejected { code, message },
        }
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }
}

/// Options of [`smtp_auth_xoauth2`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthXoauth2Options {
    /// Sends the credentials inline (SASL-IR) rather than after a challenge.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: XOAUTH2 adds no security layer.
    pub ensure_capabilities: bool,
}

impl Default for SmtpAuthXoauth2Options {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
        }
    }
}

/// Authenticates with AUTH XOAUTH2, on a channel under TLS only.
pub async fn smtp_auth_xoauth2<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    username: &str,
    token: &SecretString,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthXoauth2Options,
) -> Result<(), SmtpAuthXoauth2Error> {
    let mechanism = SaslXoauth2::new(SaslXoauth2Creds {
        username: username.to_string(),
        token: token.clone(),
    });

    auth_initial_response(
        io,
        handle,
        XOAUTH2,
        mechanism,
        domain,
        opts.initial_request,
        opts.ensure_capabilities,
    )
    .await
}
