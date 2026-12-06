//! SMTP SASL PLAIN coroutine; supports both the non-IR and SASL-IR
//! (RFC 4954 §4) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the SMTP
//! half of the exchange, the `AUTH PLAIN` command, the 334 challenge,
//! the final reply and the capability refresh, and asks [`SaslPlain`]
//! what to put in each response. So the NUL-separated triple, and the
//! refusal of a challenge once it has been sent, are the mechanism's
//! business, and nothing here knows what PLAIN puts on the wire.
//!
//! PLAIN: <https://www.rfc-editor.org/rfc/rfc4616>
//! AUTH:  <https://www.rfc-editor.org/rfc/rfc4954>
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
//!     sasl::auth_plain::{SmtpAuthPlainOptions, smtp_auth_plain},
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
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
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

use io_sasl::rfc4616::plain::{SaslPlain, SaslPlainCreds, SaslPlainError};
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
pub const PLAIN: &str = "PLAIN";

/// Options for [`smtp_auth_plain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthPlainOptions {
    /// `true` selects SASL-IR (inline credentials); `false` selects
    /// the non-IR challenge-response flow.
    pub initial_request: bool,
    /// Whether to refresh capabilities with an `EHLO` after a successful auth.
    /// Disabled by default because the mechanism does not add a security layer.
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

/// Failure causes during the SMTP AUTH PLAIN exchange.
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
    /// A challenge arriving once PLAIN has sent its credentials lands
    /// here rather than in a framing error of this crate's, only the
    /// mechanism knowing how many messages it exchanges.
    Mechanism(SaslPlainError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The post-authentication capability refresh failed.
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

/// Authenticates with `AUTH PLAIN` (RFC 4616).
///
/// `authzid` is the optional authorization identity, `authcid` the
/// authentication identity (typically the username). Depending on
/// `opts.initial_request`, the credentials go inline with the AUTH
/// command (SASL-IR) or answer the server's empty challenge.
pub async fn smtp_auth_plain<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    authzid: Option<&str>,
    authcid: &str,
    password: &SecretString,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthPlainOptions,
) -> Result<(), SmtpAuthPlainError> {
    let mechanism = SaslPlain::new(SaslPlainCreds {
        authzid: authzid.map(ToString::to_string),
        authcid: authcid.to_string(),
        passwd: password.clone(),
    });

    auth_initial_response(
        io,
        handle,
        PLAIN,
        mechanism,
        domain,
        opts.initial_request,
        opts.ensure_capabilities,
    )
    .await
}

impl SmtpAuthFailure<SaslPlain> for SmtpAuthPlainError {
    fn rejected(_: &mut SaslPlain, code: u16, message: String) -> Self {
        Self::Rejected { code, message }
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
        sasl::auth_plain::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    const IR: &[u8] = b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n";
    const NON_IR: &[u8] = b"AUTH PLAIN\r\n";
    const CREDS: &[u8] = b"AGFsaWNlAHNlY3JldA==\r\n";

    const NON_IR_OPTS: SmtpAuthPlainOptions = SmtpAuthPlainOptions {
        initial_request: false,
        ensure_capabilities: false,
    };

    fn domain() -> SmtpEhloDomain<'static> {
        SmtpEhloDomain::try_from("example.com").unwrap()
    }

    fn password() -> SecretString {
        SecretString::from("secret".to_string())
    }

    fn run(
        password: &SecretString,
        opts: &SmtpAuthPlainOptions,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthPlainError> {
        let io = Io::<Smtp>::new();
        let domain = domain();
        let auth = smtp_auth_plain(io, HANDLE, None, "alice", password, &domain, opts);
        script(auth, steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let steps = [Write(IR), Read(b"235 OK\r\n")];
        run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap();
    }

    /// SASLprep maps the soft hyphen U+00AD to nothing.
    #[test]
    fn ir_sends_the_prepared_password() {
        let password = SecretString::from("pa\u{ad}ss".to_string());
        let steps = [
            Write(b"AUTH PLAIN AGFsaWNlAHBhc3M=\r\n"),
            Read(b"235 OK\r\n"),
        ];
        run(&password, &SmtpAuthPlainOptions::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthPlainOptions {
            initial_request: true,
            ensure_capabilities: true,
        };

        let steps = [
            Write(IR),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250-server.example.com\r\n250 AUTH PLAIN\r\n"),
        ];

        run(&password(), &opts, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_credentials_returns_rejected_error() {
        let steps = [Write(IR), Read(b"535 wrong password\r\n")];
        let err = run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap_err();

        let SmtpAuthPlainError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthPlainError::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "wrong password");
    }

    /// A challenge, which PLAIN has nothing left to answer once its
    /// credentials went inline. The refusal is the mechanism's, this
    /// crate having no way to know how many messages a mechanism
    /// exchanges. The last reply is the connection dying under the
    /// cancellation.
    #[test]
    fn ir_extra_challenge_is_cancelled_with_the_mechanism_error() {
        for reply in [b"501 5.7.0 cancelled\r\n".as_slice(), b"235 ok\r\n", b""] {
            let steps = [Write(IR), Read(b"334 \r\n"), Write(b"*\r\n"), Read(reply)];
            let err = run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap_err();

            let SmtpAuthPlainError::Mechanism(SaslPlainError::UnexpectedChallenge) = err else {
                panic!("expected SmtpAuthPlainError::Mechanism, got {err:?}");
            };
        }
    }

    #[test]
    fn non_ir_invalid_challenge_is_cancelled_with_the_challenge_error() {
        let steps = [
            Write(NON_IR),
            Read(b"334 \r\n"),
            Write(CREDS),
            Read(b"334 not!base64\r\n"),
            Write(b"*\r\n"),
            Read(b"501 cancelled\r\n"),
        ];

        let err = run(&password(), &NON_IR_OPTS, &steps).unwrap_err();

        let SmtpAuthPlainError::Challenge(SmtpAuthChallengeError::Base64) = err else {
            panic!("expected SmtpAuthPlainError::Challenge, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(NON_IR),
            Read(b"334 \r\n"),
            Write(CREDS),
            Read(b"235 OK\r\n"),
        ];

        run(&password(), &NON_IR_OPTS, &steps).unwrap();
    }

    /// Nothing was inlined, so a server accepting here never asked for
    /// what it claims to have authenticated.
    #[test]
    fn non_ir_success_before_credentials_returns_expected_continuation_error() {
        let steps = [Write(NON_IR), Read(b"235 OK\r\n")];
        let err = run(&password(), &NON_IR_OPTS, &steps).unwrap_err();

        let SmtpAuthPlainError::ExpectedContinuationRequest = err else {
            panic!("expected SmtpAuthPlainError::ExpectedContinuationRequest, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(IR), Read(b"")];
        let err = run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthPlainError::Send(SmtpCommandSendError::Eof)
        ));
    }
}
