//! SMTP SASL SCRAM-SHA-256 coroutine. Always sends the
//! client-first-message SASL-IR (RFC 4954 §4); verifies the
//! server's final signature before returning `Ok`.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the SMTP
//! half of the exchange, the `AUTH SCRAM-SHA-256` command, the
//! challenges, the final reply and the capability refresh, and asks
//! [`SaslScramSha256`] what to put in each response. RFC 5802 belongs
//! to the mechanism entirely: the salted password, the client proof,
//! the parsing of the server messages and the verification of the
//! server signature.
//!
//! A server ending the exchange without proving itself is refused
//! rather than believed, whether it skips the server-final-message or
//! sends one that does not verify.
//!
//! SCRAM:         <https://www.rfc-editor.org/rfc/rfc5802>
//! SCRAM-SHA-256: <https://www.rfc-editor.org/rfc/rfc7677>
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, EHLO consumed)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! // NOTE: a real client draws its nonce from a cryptographic source.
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
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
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

use core::{error::Error, fmt};

use alloc::{borrow::Cow, string::String, vec::Vec};

use base64_codec::codec::Base64Codec;
use io_sasl::{
    coroutine::SaslArg,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    rfc7677::scram_sha_256::SaslScramSha256,
};
use log::debug;
use secrecy::SecretBox;

use crate::{
    coroutine::SmtpIo,
    rfc4954::{
        auth::{SmtpAuthCommand, SmtpAuthMechanism},
        auth_data::SmtpAuthChallengeError,
        exchange::{auth_cancel, auth_continue, auth_done, sasl_answer, sasl_resume},
    },
    rfc5321::{ehlo::SmtpEhloError, ehlo_domain::SmtpEhloDomain, reply_code::SmtpReplyCode},
    send::{SmtpCommandSendError, smtp_command_send_owned},
};
use io_free::{io::Io, net::Handle};

/// The SASL mechanism name as it appears on the wire.
pub const SCRAM_SHA_256: &str = "SCRAM-SHA-256";

/// Options for [`smtp_auth_scram_sha256`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthScramSha256Options {
    /// Ignored (SCRAM always sends client-first SASL-IR); kept for
    /// option surface parity with the other SASL coroutines.
    pub initial_request: bool,
    /// Whether to refresh capabilities with an `EHLO` after a successful auth.
    /// Disabled by default because the mechanism does not add a security layer.
    pub ensure_capabilities: bool,
    /// The bounds of the iteration count the server may announce,
    /// outside which the exchange fails before any key is derived.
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

/// Failure causes during the SMTP AUTH SCRAM-SHA-256 exchange.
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
    /// Everything RFC 5802 defines lands here: a server message that
    /// does not parse, a nonce that does not extend the client one, a
    /// signature that does not verify, and an exchange the server ended
    /// before proving itself.
    Mechanism(SaslScramError),
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
    /// The post-authentication capability refresh failed.
    Ehlo(SmtpEhloError),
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
            _ => None,
        }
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

/// Authenticates with `AUTH SCRAM-SHA-256` (RFC 7677).
///
/// The credentials carry the client nonce, so the coroutine stays free
/// of randomness. A server may put its server-final-message in the
/// success reply instead of a last challenge, behind its enhanced status
/// code (RFC 4954 §4): what decodes there goes to the mechanism, and a
/// success it cannot verify is refused.
pub async fn smtp_auth_scram_sha256<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    creds: SaslScramCreds,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthScramSha256Options,
) -> Result<(), SmtpAuthScramSha256Error> {
    type E = SmtpAuthScramSha256Error;

    let mut mechanism = SaslScramSha256::new(creds, opts.scram.clone());
    let payload = sasl_resume::<_, E>(&mut mechanism, SaslArg::None)?.unwrap_or_default();

    let command: Vec<u8> = SmtpAuthCommand {
        mechanism: SmtpAuthMechanism(Cow::Borrowed(SCRAM_SHA_256)),
        initial_response: Some(SecretBox::new(payload.into_boxed_slice())),
    }
    .into();

    debug!("send client-first");
    let mut response = smtp_command_send_owned(io, handle, command).await?;

    if response.code != SmtpReplyCode::AUTH_CONTINUE {
        if response.code == SmtpReplyCode::AUTH_SUCCESSFUL {
            sasl_resume::<_, E>(&mut mechanism, SaslArg::Done)?;
        }

        let code = response.code.code();
        let message = response.message();
        return Err(E::Rejected { code, message });
    }

    loop {
        if response.code == SmtpReplyCode::AUTH_CONTINUE {
            let payload = match sasl_answer::<_, E>(&mut mechanism, &response) {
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
                sasl_resume::<_, E>(&mut mechanism, SaslArg::Input(&server_final))?;
            }

            sasl_resume::<_, E>(&mut mechanism, SaslArg::Done)?;
            auth_done(io, handle, domain, opts.ensure_capabilities).await?;
            return Ok(());
        }

        let code = response.code.code();
        let message = response.message();
        return Err(E::Rejected { code, message });
    }
}

/// Strips the enhanced status code (RFC 3463) a reply may carry before
/// its text, so that what follows can be read as a SASL message.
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
    use crate::rfc7677::auth_scram_sha_256::strip_enhanced_status;

    #[test]
    fn enhanced_status_code_is_stripped() {
        assert_eq!(strip_enhanced_status("2.7.0 dj1wYXlsb2Fk"), "dj1wYXlsb2Fk");
        assert_eq!(strip_enhanced_status("dj1wYXlsb2Fk"), "dj1wYXlsb2Fk");
    }
}
