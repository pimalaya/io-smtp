//! # AUTH LOGIN
//!
//! The legacy LOGIN mechanism over AUTH, the server prompting for the username
//! then the password. Prefer [`smtp_auth_plain`] or [`smtp_auth_scram_sha256`].
//!
//! [`sasl_login`] from io-sasl answers each prompt: nothing here knows that the
//! username comes first.
//!
//! Refs: <https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login>
//!
//! [`smtp_auth_plain`]: crate::sasl::auth_plain::smtp_auth_plain
//! [`smtp_auth_scram_sha256`]: crate::rfc7677::auth_scram_sha_256::smtp_auth_scram_sha256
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
//!     sasl::auth_login::{SmtpAuthLoginOptions, smtp_auth_login},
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
//! let domain = SmtpEhloDomain::try_from("client.example.org").unwrap();
//! let opts = SmtpAuthLoginOptions::default();
//!
//! let io = Io::<Smtp>::new();
//! let coroutine = pin!(smtp_auth_login(io, Handle(0), "alice", &password, &domain, &opts));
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
//!                 _ => unreachable!("AUTH LOGIN only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt, pin::pin};

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use io_sasl::{
    exchange::SaslAnswer,
    login::{SaslLoginCreds, SaslLoginError, sasl_login},
};
use log::debug;
use secrecy::SecretString;

use crate::{
    coroutine::SmtpIo,
    rfc4954::{
        auth::{SmtpAuthCommand, SmtpAuthMechanism},
        auth_data::SmtpAuthChallengeError,
        exchange::{
            SASL, auth_cancel, auth_cancel_refused, auth_continue, auth_done, sasl_answer,
            sasl_next, sasl_pump,
        },
    },
    rfc5321::{
        ehlo::SmtpEhloError, ehlo_domain::SmtpEhloDomain, reply_code::SmtpReplyCode,
        response::SmtpResponse,
    },
    send::{SmtpCommandSendError, smtp_command_send},
};

/// The mechanism name, as on the wire.
pub const LOGIN: &str = "LOGIN";

/// The failure of [`smtp_auth_login`].
#[derive(Debug)]
pub enum SmtpAuthLoginError {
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
    /// A prompt arriving once LOGIN has nothing left to say lands here: only
    /// the mechanism knows how many prompts it answers.
    Mechanism(SaslLoginError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The capability refresh after success failed.
    Ehlo(SmtpEhloError),
}

impl fmt::Display for SmtpAuthLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP AUTH LOGIN failed: rejected {code} {message}")
            }
            Self::ExpectedContinuationRequest => f.write_str(
                "SMTP AUTH LOGIN failed: server did not send the expected continuation request",
            ),
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => {
                f.write_str("SMTP AUTH LOGIN failed")
            }
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpAuthLoginError {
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

impl From<SmtpAuthChallengeError> for SmtpAuthLoginError {
    fn from(err: SmtpAuthChallengeError) -> Self {
        Self::Challenge(err)
    }
}

impl From<SaslLoginError> for SmtpAuthLoginError {
    fn from(err: SaslLoginError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<SmtpCommandSendError> for SmtpAuthLoginError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<SmtpEhloError> for SmtpAuthLoginError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

/// Options of [`smtp_auth_login`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SmtpAuthLoginOptions {
    /// Ignored, LOGIN having no SASL-IR: kept for parity with the others.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: LOGIN adds no security layer.
    pub ensure_capabilities: bool,
}

/// Authenticates with AUTH LOGIN.
pub async fn smtp_auth_login<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    login: &str,
    password: &SecretString,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthLoginOptions,
) -> Result<(), SmtpAuthLoginError> {
    let creds = SaslLoginCreds {
        username: login.to_string(),
        password: password.clone(),
    };

    let mechanism = pin!(sasl_login(SASL, creds));
    let mut mechanism = sasl_pump(mechanism);

    let command: Vec<u8> = SmtpAuthCommand {
        mechanism: SmtpAuthMechanism(Cow::Borrowed(LOGIN)),
        initial_response: None,
    }
    .into();

    debug!("send auth login");
    let response = smtp_command_send(io, handle, command).await?;

    if response.code != SmtpReplyCode::AUTH_CONTINUE {
        return Err(rejected_or_missing_challenge(&response));
    }

    let payload = match sasl_next(&mut mechanism, None) {
        Ok(payload) => payload.unwrap_or_default(),
        Err(err) => return Err(auth_cancel(io, handle, err.into()).await),
    };

    debug!("send username");
    let response = auth_continue(io, handle, payload).await?;

    if response.code != SmtpReplyCode::AUTH_CONTINUE {
        return Err(rejected_or_missing_challenge(&response));
    }

    let payload = match sasl_answer::<_, _, SmtpAuthLoginError>(&mut mechanism, &response) {
        Ok(payload) => payload,
        Err(err) => return Err(auth_cancel(io, handle, err).await),
    };

    debug!("send password");
    let response = auth_continue(io, handle, payload).await?;

    if response.code != SmtpReplyCode::AUTH_SUCCESSFUL {
        let prompt = response.code == SmtpReplyCode::AUTH_CONTINUE;
        let code = response.code.code();
        let message = response.message();
        let err = SmtpAuthLoginError::Rejected { code, message };

        if prompt {
            return Err(auth_cancel_refused(io, handle, err).await);
        }

        return Err(err);
    }

    sasl_next(&mut mechanism, Some(SaslAnswer::Done))?;
    auth_done(io, handle, domain, opts.ensure_capabilities).await?;
    Ok(())
}

/// Tells a rejection from a server accepting before its next prompt.
fn rejected_or_missing_challenge(response: &SmtpResponse<'_>) -> SmtpAuthLoginError {
    if response.code.is_success() {
        SmtpAuthLoginError::ExpectedContinuationRequest
    } else {
        SmtpAuthLoginError::Rejected {
            code: response.code.code(),
            message: response.text().to_string(),
        }
    }
}
