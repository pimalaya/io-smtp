//! # AUTH ANONYMOUS
//!
//! The ANONYMOUS mechanism (RFC 4505) over AUTH (RFC 4954), its trace inline
//! (SASL-IR) or answering an empty challenge, computed by [`sasl_anonymous`].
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
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc5321::ehlo_domain::SmtpEhloDomain,
//!     sasl::auth_anonymous::{SmtpAuthAnonymousOptions, smtp_auth_anonymous},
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
//! let domain = SmtpEhloDomain::try_from("client.example.org").unwrap();
//! let opts = SmtpAuthAnonymousOptions::default();
//!
//! let io = Io::<Smtp>::new();
//! let trace = Some("trace@example.org");
//! let coroutine = pin!(smtp_auth_anonymous(io, Handle(0), trace, &domain, &opts));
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
//!                 _ => unreachable!("AUTH ANONYMOUS only reads and writes"),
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
use io_sasl::rfc4505::anonymous::{SaslAnonymousCreds, SaslAnonymousError, sasl_anonymous};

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
pub const ANONYMOUS: &str = "ANONYMOUS";

/// The failure of [`smtp_auth_anonymous`].
#[derive(Debug)]
pub enum SmtpAuthAnonymousError {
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
    /// A challenge arriving after the trace lands here: only the mechanism
    /// knows how many messages it exchanges.
    Mechanism(SaslAnonymousError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The capability refresh after success failed.
    Ehlo(SmtpEhloError),
}

impl fmt::Display for SmtpAuthAnonymousError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP AUTH ANONYMOUS failed: rejected {code} {message}")
            }
            Self::ExpectedContinuationRequest => f.write_str(
                "SMTP AUTH ANONYMOUS failed: server did not send the expected continuation request",
            ),
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => {
                f.write_str("SMTP AUTH ANONYMOUS failed")
            }
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpAuthAnonymousError {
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

impl From<SmtpAuthChallengeError> for SmtpAuthAnonymousError {
    fn from(err: SmtpAuthChallengeError) -> Self {
        Self::Challenge(err)
    }
}

impl From<SaslAnonymousError> for SmtpAuthAnonymousError {
    fn from(err: SaslAnonymousError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<SmtpCommandSendError> for SmtpAuthAnonymousError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<SmtpEhloError> for SmtpAuthAnonymousError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl SmtpAuthFailure<SaslAnonymousError> for SmtpAuthAnonymousError {
    fn rejected(
        _: impl FnOnce() -> Option<SaslAnonymousError>,
        code: u16,
        message: String,
    ) -> Self {
        Self::Rejected { code, message }
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }
}

/// Options of [`smtp_auth_anonymous`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthAnonymousOptions {
    /// Sends the trace inline (SASL-IR) rather than after a challenge.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: ANONYMOUS adds no security layer.
    pub ensure_capabilities: bool,
}

impl Default for SmtpAuthAnonymousOptions {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
        }
    }
}

/// Authenticates with AUTH ANONYMOUS.
///
/// The optional trace goes in cleartext for the server's logs: never put a
/// credential in it.
pub async fn smtp_auth_anonymous<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    trace: Option<&str>,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthAnonymousOptions,
) -> Result<(), SmtpAuthAnonymousError> {
    let creds = SaslAnonymousCreds {
        message: trace.map(ToString::to_string),
    };

    auth_initial_response(
        io,
        handle,
        ANONYMOUS,
        sasl_anonymous(SASL, creds),
        domain,
        opts.initial_request,
        opts.ensure_capabilities,
    )
    .await
}
