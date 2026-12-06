//! SMTP SASL ANONYMOUS coroutine; supports both the non-IR and
//! SASL-IR (RFC 4954 §4) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the SMTP
//! half of the exchange, the `AUTH ANONYMOUS` command, the 334
//! challenge, the final reply and the capability refresh, and asks
//! [`SaslAnonymous`] what to put in each response.
//!
//! ANONYMOUS: <https://www.rfc-editor.org/rfc/rfc4505>
//! AUTH:      <https://www.rfc-editor.org/rfc/rfc4954>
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
//!     rfc5321::SmtpEhloDomain,
//!     sasl::auth_anonymous::{SmtpAuthAnonymousOptions, smtp_auth_anonymous},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, EHLO consumed)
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
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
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

use io_sasl::rfc4505::anonymous::{SaslAnonymous, SaslAnonymousCreds, SaslAnonymousError};

use crate::{
    coroutine::SmtpIo,
    rfc4954::{
        auth_data::SmtpAuthChallengeError,
        exchange::{SmtpAuthFailure, auth_initial_response},
    },
    rfc5321::{SmtpEhloDomain, ehlo::SmtpEhloError},
    send::SmtpCommandSendError,
};
use io_free::{io::Io, net::Handle};

/// The SASL mechanism name as it appears on the wire.
pub const ANONYMOUS: &str = "ANONYMOUS";

/// Options for [`smtp_auth_anonymous`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthAnonymousOptions {
    /// `true` selects SASL-IR (inline trace); `false` selects the
    /// non-IR challenge-response flow.
    pub initial_request: bool,
    /// Whether to refresh capabilities with an `EHLO` after a successful auth.
    /// Disabled by default because the mechanism does not add a security layer.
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

/// Failure causes during the SMTP AUTH ANONYMOUS exchange.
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
    /// A challenge arriving once ANONYMOUS has sent its trace lands
    /// here rather than in a framing error of this crate's, only the
    /// mechanism knowing how many messages it exchanges.
    Mechanism(SaslAnonymousError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The post-authentication capability refresh failed.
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

/// Authenticates with `AUTH ANONYMOUS` (RFC 4505).
///
/// The optional trace token is sent in cleartext for server-side
/// logging; do not put credentials in it.
pub async fn smtp_auth_anonymous<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    trace: Option<&str>,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthAnonymousOptions,
) -> Result<(), SmtpAuthAnonymousError> {
    let mechanism = SaslAnonymous::new(SaslAnonymousCreds {
        message: trace.map(ToString::to_string),
    });

    auth_initial_response(
        io,
        handle,
        ANONYMOUS,
        mechanism,
        domain,
        opts.initial_request,
        opts.ensure_capabilities,
    )
    .await
}

impl SmtpAuthFailure<SaslAnonymous> for SmtpAuthAnonymousError {
    fn rejected(_: &mut SaslAnonymous, code: u16, message: String) -> Self {
        Self::Rejected { code, message }
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5321::SmtpEhloDomain,
        sasl::auth_anonymous::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    const TRACE: Option<&str> = Some("trace@example.com");
    const IR: &[u8] = b"AUTH ANONYMOUS dHJhY2VAZXhhbXBsZS5jb20=\r\n";

    fn run(
        trace: Option<&str>,
        opts: &SmtpAuthAnonymousOptions,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthAnonymousError> {
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        script(smtp_auth_anonymous(io, HANDLE, trace, &domain, opts), steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let steps = [Write(IR), Read(b"235 OK\r\n")];
        run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: true,
            ensure_capabilities: true,
        };

        let steps = [
            Write(IR),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(TRACE, &opts, &steps).unwrap();
    }

    #[test]
    fn ir_empty_trace_returns_ok() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: true,
            ensure_capabilities: false,
        };

        let steps = [Write(b"AUTH ANONYMOUS =\r\n"), Read(b"235 OK\r\n")];
        run(None, &opts, &steps).unwrap();
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: false,
            ensure_capabilities: false,
        };

        let steps = [
            Write(b"AUTH ANONYMOUS\r\n"),
            Read(b"334 \r\n"),
            Write(b"dHJhY2VAZXhhbXBsZS5jb20=\r\n"),
            Read(b"235 OK\r\n"),
        ];

        run(TRACE, &opts, &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(IR), Read(b"535 anonymous disallowed\r\n")];
        let err = run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap_err();

        let SmtpAuthAnonymousError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthAnonymousError::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "anonymous disallowed");
    }

    /// A challenge, which ANONYMOUS has nothing left to answer once its
    /// trace went inline.
    #[test]
    fn ir_extra_challenge_is_cancelled_with_the_mechanism_error() {
        let steps = [
            Write(IR),
            Read(b"334 \r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap_err();

        let SmtpAuthAnonymousError::Mechanism(SaslAnonymousError::UnexpectedChallenge) = err else {
            panic!("expected SmtpAuthAnonymousError::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(IR), Read(b"")];
        let err = run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthAnonymousError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// Without an initial response, a server accepting before asking for
    /// the trace never saw what it claims to accept.
    #[test]
    fn non_ir_success_before_the_trace_returns_expected_continuation_error() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: false,
            ..Default::default()
        };
        let steps = [Write(b"AUTH ANONYMOUS\r\n"), Read(b"235 OK\r\n")];
        let err = run(TRACE, &opts, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthAnonymousError::ExpectedContinuationRequest),
            "{err:?}"
        );
    }
}
