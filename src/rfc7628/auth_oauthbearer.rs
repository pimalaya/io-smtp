//! SMTP SASL OAUTHBEARER coroutine; supports both the non-IR and
//! SASL-IR (RFC 4954 §4) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the SMTP
//! half of the exchange, the `AUTH OAUTHBEARER` command, the
//! challenges, the final reply and the capability refresh, and asks
//! [`SaslOauthbearer`] what to put in each response. The rejection
//! dance is the mechanism's: a challenge carrying the error JSON is
//! answered with the single `%x01` of RFC 7628 section 3.2.3, and the
//! JSON comes back out when the exchange is declared over.
//!
//! OAUTHBEARER: <https://www.rfc-editor.org/rfc/rfc7628>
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
//!     rfc7628::auth_oauthbearer::{SmtpAuthOauthbearerOptions, smtp_auth_oauthbearer},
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
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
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
    rfc5321::{SmtpEhloDomain, ehlo::SmtpEhloError},
    send::SmtpCommandSendError,
};
use io_free::{io::Io, net::Handle};

/// The SASL mechanism name as it appears on the wire.
pub const OAUTHBEARER: &str = "OAUTHBEARER";

/// Options for [`smtp_auth_oauthbearer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthOauthbearerOptions {
    /// `true` selects SASL-IR (inline credentials); `false` selects
    /// the non-IR challenge-response flow.
    pub initial_request: bool,
    /// Whether to refresh capabilities with an `EHLO` after a successful auth.
    /// Disabled by default because the mechanism does not add a security layer.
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

/// Failure causes during the SMTP AUTH OAUTHBEARER exchange.
#[derive(Debug)]
pub enum SmtpAuthOauthbearerError {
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
    Mechanism(SaslOauthbearerError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The post-authentication capability refresh failed.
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

/// Authenticates with `AUTH OAUTHBEARER` (RFC 7628). The channel must be
/// TLS-protected.
///
/// `host` and `port` travel verbatim in the GS2 header and should match
/// the server the stream is connected to.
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

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec::Vec};

    use base64_codec::codec::Base64Codec;
    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5321::SmtpEhloDomain,
        rfc7628::auth_oauthbearer::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    /// The GS2 header, then the host, port and token key-value pairs,
    /// each ended by `%x01`, the whole ended by another.
    const GS2: &str = "n,a=alice@example.com,\
        \x01host=smtp.example.com\x01port=587\x01auth=Bearer ya29.tokenvalue\x01\x01";

    fn ir() -> Vec<u8> {
        let mut line = b"AUTH OAUTHBEARER ".to_vec();
        Base64Codec::default().encode_vec(GS2.as_bytes(), &mut line);
        line.extend_from_slice(b"\r\n");
        line
    }

    fn run(
        opts: &SmtpAuthOauthbearerOptions,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthOauthbearerError> {
        let token = SecretString::from("ya29.tokenvalue".to_string());
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        let username = "alice@example.com";
        let host = "smtp.example.com";
        let auth = smtp_auth_oauthbearer(io, HANDLE, username, host, 587, &token, &domain, opts);
        script(auth, steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let ir = ir();
        let steps = [Write(&ir), Read(b"235 OK\r\n")];
        run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthOauthbearerOptions {
            initial_request: true,
            ensure_capabilities: true,
        };

        let ir = ir();
        let steps = [
            Write(&ir),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(&opts, &steps).unwrap();
    }

    #[test]
    fn ir_sends_the_gs2_header_with_host_and_port() {
        assert!(GS2.starts_with("n,a=alice@example.com,"));
        assert!(GS2.contains("host=smtp.example.com"));
        assert!(GS2.contains("port=587"));

        let ir = ir();
        let steps = [Write(&ir), Read(b"235 OK\r\n")];
        run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap();
    }

    /// The JSON is read and acknowledged by the mechanism, which hands it
    /// back once the server ends the exchange. The acknowledgement is the
    /// single `%x01` of RFC 7628 section 3.2.3, base64 encoded.
    #[test]
    fn error_detail_returns_rejected_with_error() {
        let ir = ir();
        let steps = [
            Write(&ir),
            Read(b"334 eyJzdGF0dXMiOiI0MDEifQ==\r\n"),
            Write(b"AQ==\r\n"),
            Read(b"535 authentication failed\r\n"),
        ];

        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        let SmtpAuthOauthbearerError::RejectedWithError { code, message, err } = err else {
            panic!("expected SmtpAuthOauthbearerError::RejectedWithError, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "authentication failed");
        assert_eq!(err, r#"{"status":"401"}"#);
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let ir = ir();
        let steps = [Write(&ir), Read(b"504 mechanism disabled\r\n")];
        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        let SmtpAuthOauthbearerError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthOauthbearerError::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
        assert_eq!(message, "mechanism disabled");
    }

    #[test]
    fn invalid_challenge_is_cancelled_with_the_challenge_error() {
        let ir = ir();
        let steps = [
            Write(&ir),
            Read(b"334 not!base64\r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        let SmtpAuthOauthbearerError::Challenge(SmtpAuthChallengeError::Base64) = err else {
            panic!("expected SmtpAuthOauthbearerError::Challenge, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let ir = ir();
        let steps = [Write(&ir), Read(b"")];
        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthOauthbearerError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// Without an initial response, a server accepting before asking for
    /// the token never saw what it claims to accept.
    #[test]
    fn non_ir_success_before_the_token_returns_expected_continuation_error() {
        let opts = SmtpAuthOauthbearerOptions {
            initial_request: false,
            ..Default::default()
        };
        let steps = [Write(b"AUTH OAUTHBEARER\r\n"), Read(b"235 OK\r\n")];
        let err = run(&opts, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthOauthbearerError::ExpectedContinuationRequest),
            "{err:?}"
        );
    }
}
