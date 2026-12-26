//! # AUTH PLAIN
//!
//! The PLAIN mechanism (RFC 4616) over AUTH (RFC 4954), its credentials inline
//! (SASL-IR) or answering an empty challenge.
//!
//! [`sasl_plain`] from io-sasl computes every response, the NUL-separated
//! triple and the refusal of a late challenge included: this module frames.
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
//!     sasl::auth_plain::{SmtpAuthPlainOptions, smtp_auth_plain},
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
//! let password = SecretString::from("secret".to_string());
//! let domain = SmtpEhloDomain::try_from("example.com").unwrap();
//! let opts = SmtpAuthPlainOptions::default();
//!
//! let io = Io::<Smtp>::new();
//! let coroutine = smtp_auth_plain(io, Handle(0), None, "alice", &password, &domain, &opts);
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
//!                 _ => unreachable!("AUTH PLAIN only reads and writes"),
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
use io_sasl::rfc4616::plain::{SaslPlainCreds, SaslPlainError, sasl_plain};
use secrecy::SecretString;

use crate::{
    coroutine::SmtpIo,
    rfc4954::{
        auth_data::SmtpAuthChallengeError,
        exchange::{SASL, SmtpAuthFailure, auth_initial_response},
    },
    rfc5321::{ehlo::SmtpEhloError, ehlo_domain::SmtpEhloDomain},
    send::SmtpCommandSendError,
};

/// The mechanism name, as on the wire.
pub const PLAIN: &str = "PLAIN";

/// The failure of [`smtp_auth_plain`].
#[derive(Debug)]
pub enum SmtpAuthPlainError {
    /// The server rejected the authentication.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The server accepted before the expected challenge.
    ExpectedContinuationRequest,
    /// The challenge carried a payload that is not valid base64.
    Challenge(SmtpAuthChallengeError),
    /// The mechanism refused the exchange.
    ///
    /// A challenge arriving after the credentials lands here: only the
    /// mechanism knows how many messages it exchanges.
    Mechanism(SaslPlainError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The capability refresh after success failed.
    Ehlo(SmtpEhloError),
}

impl fmt::Display for SmtpAuthPlainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP AUTH PLAIN failed: rejected {code} {message}")
            }
            Self::ExpectedContinuationRequest => f.write_str(
                "SMTP AUTH PLAIN failed: server did not send the expected continuation request",
            ),
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => {
                f.write_str("SMTP AUTH PLAIN failed")
            }
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpAuthPlainError {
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

impl From<SmtpAuthChallengeError> for SmtpAuthPlainError {
    fn from(err: SmtpAuthChallengeError) -> Self {
        Self::Challenge(err)
    }
}

impl From<SaslPlainError> for SmtpAuthPlainError {
    fn from(err: SaslPlainError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<SmtpCommandSendError> for SmtpAuthPlainError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<SmtpEhloError> for SmtpAuthPlainError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl SmtpAuthFailure<SaslPlainError> for SmtpAuthPlainError {
    fn rejected(_: impl FnOnce() -> Option<SaslPlainError>, code: u16, message: String) -> Self {
        Self::Rejected { code, message }
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }
}

/// Options of [`smtp_auth_plain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthPlainOptions {
    /// Sends the credentials inline (SASL-IR) rather than after a challenge.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: PLAIN adds no security layer.
    pub ensure_capabilities: bool,
}

impl Default for SmtpAuthPlainOptions {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
        }
    }
}

/// Authenticates with AUTH PLAIN.
///
/// `authzid` is the optional authorization identity, `authcid` the
/// authentication one (usually the username).
pub async fn smtp_auth_plain<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    authzid: Option<&str>,
    authcid: &str,
    password: &SecretString,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthPlainOptions,
) -> Result<(), SmtpAuthPlainError> {
    let creds = SaslPlainCreds {
        authzid: authzid.map(ToString::to_string),
        authcid: authcid.to_string(),
        passwd: password.clone(),
    };

    auth_initial_response(
        io,
        handle,
        PLAIN,
        sasl_plain(SASL, creds),
        domain,
        opts.initial_request,
        opts.ensure_capabilities,
    )
    .await
}
