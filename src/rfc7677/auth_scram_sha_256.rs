//! # AUTH SCRAM-SHA-256
//!
//! The SCRAM-SHA-256 mechanism (RFC 7677) over AUTH (RFC 4954), its
//! client-first message always inline (SASL-IR).
//!
//! [`sasl_scram_sha_256`] from io-sasl owns RFC 5802: the salted password, the
//! proof, the server messages and the server signature. A server ending the
//! exchange without proving itself is refused, never believed.
//!
//! The client nonce travels with the credentials; left empty, the
//! coroutine draws one from the host's random bytes (io-random's
//! `RandomBytes`) before anything is written.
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
//! use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc5321::ehlo_domain::SmtpEhloDomain,
//!     rfc7677::auth_scram_sha_256::{SmtpAuthScramSha256Options, smtp_auth_scram_sha256},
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
//! // A nonce given is sent as is; an empty one is drawn from the host.
//! let creds = SaslScramCreds {
//!     username: "alice".into(),
//!     password: SecretString::from("secret".to_string()),
//!     nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
//!     channel_binding: SaslGs2ChannelBinding::Unsupported,
//! };
//!
//! let domain = SmtpEhloDomain::try_from("client.example.org").unwrap();
//! let opts = SmtpAuthScramSha256Options::default();
//!
//! let io = Io::<Smtp>::new();
//! let coroutine = pin!(smtp_auth_scram_sha256(io, Handle(0), creds, &domain, &opts));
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
//!                 _ => unreachable!("SCRAM only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt, pin::pin};

use alloc::{borrow::Cow, string::String, vec::Vec};

use base64_codec::codec::Base64Codec;
use io_free::{buffer::Handle, io::Io};
use io_random::{RandomAsk, RandomError};
use io_sasl::{
    exchange::SaslAnswer,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    rfc7677::scram_sha_256::sasl_scram_sha_256,
};
use log::debug;
use secrecy::SecretBox;

use crate::{
    coroutine::SmtpAuthenticateIo,
    rfc4954::{
        auth::{SmtpAuthCommand, SmtpAuthMechanism},
        auth_data::SmtpAuthChallengeError,
        exchange::{
            SASL, auth_cancel, auth_continue, auth_done, sasl_answer, sasl_next, sasl_pump,
        },
    },
    rfc5321::{ehlo::SmtpEhloError, ehlo_domain::SmtpEhloDomain, reply_code::SmtpReplyCode},
    send::{SmtpCommandSendError, smtp_command_send},
};

/// The mechanism name, as on the wire.
pub const SCRAM_SHA_256: &str = "SCRAM-SHA-256";

/// The random bytes a client nonce left empty is drawn from: 144 bits,
/// 24 characters once in base64.
const NONCE_LEN: usize = 18;

/// The failure of [`smtp_auth_scram_sha256`].
#[derive(Debug)]
pub enum SmtpAuthScramSha256Error {
    /// The server rejected the authentication.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The challenge carried a payload that is not valid base64.
    Challenge(SmtpAuthChallengeError),
    /// The mechanism refused the exchange.
    ///
    /// Everything RFC 5802 defines lands here: a server message that does not
    /// parse, a nonce not extending the client one, a signature that does not
    /// verify, an exchange ended before the server proved itself.
    Mechanism(SaslScramError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The capability refresh after success failed.
    Ehlo(SmtpEhloError),
    /// The client nonce left empty could not be drawn: the host's random
    /// bytes failed, before anything was written.
    Random(RandomError),
}

impl fmt::Display for SmtpAuthScramSha256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(
                    f,
                    "SMTP AUTH SCRAM-SHA-256 failed: rejected {code} {message}"
                )
            }
            Self::Challenge(_) | Self::Mechanism(_) | Self::Send(_) => {
                f.write_str("SMTP AUTH SCRAM-SHA-256 failed")
            }
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
            Self::Random(_) => {
                f.write_str("SMTP AUTH SCRAM-SHA-256 failed: client nonce not drawn")
            }
        }
    }
}

impl Error for SmtpAuthScramSha256Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Challenge(err) => Some(err),
            Self::Mechanism(err) => Some(err),
            Self::Send(err) => Some(err),
            Self::Ehlo(err) => err.source(),
            Self::Random(err) => Some(err),
            _ => None,
        }
    }
}

impl From<RandomError> for SmtpAuthScramSha256Error {
    fn from(err: RandomError) -> Self {
        Self::Random(err)
    }
}

impl From<SmtpAuthChallengeError> for SmtpAuthScramSha256Error {
    fn from(err: SmtpAuthChallengeError) -> Self {
        Self::Challenge(err)
    }
}

impl From<SaslScramError> for SmtpAuthScramSha256Error {
    fn from(err: SaslScramError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<SmtpCommandSendError> for SmtpAuthScramSha256Error {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<SmtpEhloError> for SmtpAuthScramSha256Error {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

/// Options of [`smtp_auth_scram_sha256`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthScramSha256Options {
    /// Ignored, SCRAM always inlining its first message: kept for parity.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: SCRAM adds no security layer.
    pub ensure_capabilities: bool,
    /// The iteration counts accepted, checked before deriving any key.
    pub scram: SaslScramOptions,
}

impl Default for SmtpAuthScramSha256Options {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
            scram: SaslScramOptions::default(),
        }
    }
}

/// Authenticates with AUTH SCRAM-SHA-256.
///
/// The credentials carry the client nonce, which RFC 5802 wants
/// unpredictable. One left empty is drawn before any write: 18 random bytes
/// asked of the host, in base64, a failure being `Random`. One given is
/// sent untouched. A server-final-message may come in the success reply,
/// behind its enhanced status code (RFC 4954 §4): it goes to the mechanism
/// too.
pub async fn smtp_auth_scram_sha256<V: SmtpAuthenticateIo>(
    io: Io<V>,
    handle: Handle,
    mut creds: SaslScramCreds,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthScramSha256Options,
) -> Result<(), SmtpAuthScramSha256Error> {
    type E = SmtpAuthScramSha256Error;

    if creds.nonce.is_empty() {
        let random = io.random_bytes(NONCE_LEN).await?;
        Base64Codec::default().encode_vec(&random, &mut creds.nonce);
    }

    let mechanism = pin!(sasl_scram_sha_256(SASL, creds, opts.scram.clone()));
    let mut mechanism = sasl_pump(mechanism);
    let payload = sasl_next(&mut mechanism, None)?.unwrap_or_default();

    let command: Vec<u8> = SmtpAuthCommand {
        mechanism: SmtpAuthMechanism(Cow::Borrowed(SCRAM_SHA_256)),
        initial_response: Some(SecretBox::new(payload.into_boxed_slice())),
    }
    .into();

    debug!("send client-first");
    let mut response = smtp_command_send(io, handle, command).await?;

    if response.code != SmtpReplyCode::AUTH_CONTINUE {
        if response.code == SmtpReplyCode::AUTH_SUCCESSFUL {
            sasl_next(&mut mechanism, Some(SaslAnswer::Done))?;
        }

        let code = response.code.code();
        let message = response.message();
        return Err(E::Rejected { code, message });
    }

    loop {
        if response.code == SmtpReplyCode::AUTH_CONTINUE {
            let payload = match sasl_answer::<_, _, E>(&mut mechanism, &response) {
                Ok(payload) => payload,
                Err(err) => return Err(auth_cancel(io, handle, err).await),
            };

            debug!("send client-final");
            response = auth_continue(io, handle, payload).await?;
            continue;
        }

        if response.code == SmtpReplyCode::AUTH_SUCCESSFUL {
            let text = strip_enhanced_status(&response.text().0).trim();
            let mut server_final = Vec::new();

            if !text.contains(char::is_whitespace)
                && Base64Codec::default().decode_vec(text.as_bytes(), &mut server_final)
                && (server_final.starts_with(b"v=") || server_final.starts_with(b"e="))
            {
                sasl_next(&mut mechanism, Some(SaslAnswer::Input(server_final)))?;
            }

            sasl_next(&mut mechanism, Some(SaslAnswer::Done))?;
            auth_done(io, handle, domain, opts.ensure_capabilities).await?;
            return Ok(());
        }

        let code = response.code.code();
        let message = response.message();
        return Err(E::Rejected { code, message });
    }
}

/// Strips the enhanced status code (RFC 3463) heading a reply text.
fn strip_enhanced_status(text: &str) -> &str {
    let bytes = text.as_bytes();

    if bytes.len() >= 7
        && bytes[0].is_ascii_digit()
        && bytes[1] == b'.'
        && let Some(second_dot) = bytes[2..].iter().position(|&b| b == b'.')
    {
        let second_dot = second_dot + 2;
        if let Some(space) = bytes[second_dot + 1..].iter().position(|&b| b == b' ') {
            let space = second_dot + 1 + space;
            return &text[space + 1..];
        }
    }

    text
}

#[cfg(test)]
mod tests {
    use crate::rfc7677::auth_scram_sha_256::{SmtpAuthScramSha256Options, strip_enhanced_status};

    #[test]
    fn enhanced_status_code_is_stripped() {
        assert_eq!(strip_enhanced_status("2.7.0 dj1wYXlsb2Fk"), "dj1wYXlsb2Fk");
        assert_eq!(strip_enhanced_status("dj1wYXlsb2Fk"), "dj1wYXlsb2Fk");
    }

    #[test]
    fn capabilities_are_not_refreshed_by_default() {
        assert!(!SmtpAuthScramSha256Options::default().ensure_capabilities);
    }
}
