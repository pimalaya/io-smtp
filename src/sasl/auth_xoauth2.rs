//! SMTP SASL XOAUTH2 coroutine (Google's pre-standard OAuth 2.0
//! mechanism, also accepted by Microsoft Exchange Online); supports
//! both the non-IR and SASL-IR (RFC 4954 §4) flows. Prefer
//! OAUTHBEARER (RFC 7628) on servers that support both.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the SMTP
//! half of the exchange, the `AUTH XOAUTH2` command, the challenges,
//! the final reply and the capability refresh, and asks [`SaslXoauth2`]
//! what to put in each response. The rejection dance is the
//! mechanism's: a challenge carrying the error JSON is answered with
//! the empty response Google documents, and the JSON comes back out
//! when the exchange is declared over.
//!
//! XOAUTH2: <https://developers.google.com/workspace/gmail/imap/xoauth2-protocol>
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
//!     rfc5321::SmtpEhloDomain,
//!     sasl::auth_xoauth2::{SmtpAuthXoauth2Options, smtp_auth_xoauth2},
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
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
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
    rfc5321::{SmtpEhloDomain, ehlo::SmtpEhloError},
    send::SmtpCommandSendError,
};
use io_free::{io::Io, net::Handle};

/// The SASL mechanism name as it appears on the wire.
pub const XOAUTH2: &str = "XOAUTH2";

/// Options for [`smtp_auth_xoauth2`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthXoauth2Options {
    /// `true` selects SASL-IR (inline credentials); `false` selects
    /// the non-IR challenge-response flow.
    pub initial_request: bool,
    /// Whether to refresh capabilities with an `EHLO` after a successful auth.
    /// Disabled by default because the mechanism does not add a security layer.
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

/// Failure causes during the SMTP AUTH XOAUTH2 exchange.
#[derive(Debug)]
pub enum SmtpAuthXoauth2Error {
    /// The server rejected the authentication.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The server rejected the authentication after describing why in
    /// a challenge.
    RejectedWithError {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
        /// The error payload extracted from the challenge.
        err: String,
    },
    /// The server accepted before the expected challenge.
    ExpectedContinuationRequest,
    /// The challenge carried a payload that is not valid base64.
    Challenge(SmtpAuthChallengeError),
    /// The mechanism refused the exchange.
    ///
    /// A rejected token whose exchange the server ended with a success
    /// reply lands here, carrying the JSON it sent, as does a challenge
    /// arriving out of order.
    Mechanism(SaslXoauth2Error),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The post-authentication capability refresh failed.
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

/// Authenticates with `AUTH XOAUTH2`, Google's pre-standard OAuth 2.0
/// mechanism. The channel must be TLS-protected.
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

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5321::SmtpEhloDomain,
        sasl::auth_xoauth2::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    /// `user=alice@example.com^Aauth=Bearer ya29.tokenvalue^A^A`, base64
    /// encoded.
    const IR: &[u8] = b"AUTH XOAUTH2 \
        dXNlcj1hbGljZUBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnRva2VudmFsdWUBAQ==\r\n";

    fn run(opts: &SmtpAuthXoauth2Options, steps: &[Step<'_>]) -> Result<(), SmtpAuthXoauth2Error> {
        let token = SecretString::from("ya29.tokenvalue".to_string());
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        let auth = smtp_auth_xoauth2(io, HANDLE, "alice@example.com", &token, &domain, opts);
        script(auth, steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let steps = [Write(IR), Read(b"235 OK\r\n")];
        run(&SmtpAuthXoauth2Options::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthXoauth2Options {
            initial_request: true,
            ensure_capabilities: true,
        };

        let steps = [
            Write(IR),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(&opts, &steps).unwrap();
    }

    /// The JSON is read and acknowledged by the mechanism, which hands it
    /// back once the server ends the exchange.
    #[test]
    fn error_detail_returns_rejected_with_error() {
        let steps = [
            Write(IR),
            Read(b"334 eyJzdGF0dXMiOiI0MDEifQ==\r\n"),
            Write(b"\r\n"),
            Read(b"535 authentication failed\r\n"),
        ];

        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        let SmtpAuthXoauth2Error::RejectedWithError { code, message, err } = err else {
            panic!("expected SmtpAuthXoauth2Error::RejectedWithError, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "authentication failed");
        assert_eq!(err, r#"{"status":"401"}"#);
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(IR), Read(b"504 mechanism disabled\r\n")];
        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        let SmtpAuthXoauth2Error::Rejected { code, message } = err else {
            panic!("expected SmtpAuthXoauth2Error::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
        assert_eq!(message, "mechanism disabled");
    }

    #[test]
    fn invalid_challenge_is_cancelled_with_the_challenge_error() {
        let steps = [
            Write(IR),
            Read(b"334 not!base64\r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        let SmtpAuthXoauth2Error::Challenge(SmtpAuthChallengeError::Base64) = err else {
            panic!("expected SmtpAuthXoauth2Error::Challenge, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(IR), Read(b"")];
        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthXoauth2Error::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// Without an initial response, a server accepting before asking for
    /// the token never saw what it claims to accept.
    #[test]
    fn non_ir_success_before_the_token_returns_expected_continuation_error() {
        let opts = SmtpAuthXoauth2Options {
            initial_request: false,
            ..Default::default()
        };
        let steps = [Write(b"AUTH XOAUTH2\r\n"), Read(b"235 OK\r\n")];
        let err = run(&opts, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthXoauth2Error::ExpectedContinuationRequest),
            "{err:?}"
        );
    }
}
