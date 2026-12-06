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
//!     rfc5321::SmtpEhloDomain,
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
    rfc5321::{SmtpEhloDomain, SmtpReplyCode, ehlo::SmtpEhloError},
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
    use alloc::{format, string::ToString, vec, vec::Vec};

    use base64_codec::codec::Base64Codec;
    use hmac::{Hmac, KeyInit, Mac};
    use io_sasl::rfc5801::SaslGs2ChannelBinding;
    use secrecy::SecretString;
    use sha2::{Digest, Sha256};

    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5321::SmtpEhloDomain,
        rfc7677::auth_scram_sha_256::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    type HmacSha256 = Hmac<Sha256>;

    const NONCE: &[u8] = b"fyko+d2lbbFgONRv9qkxdawL";
    const CLIENT_FIRST: &str = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL";
    const SALT_B64: &str = "QSXCR+Q6sek8bf92";
    const ITERATIONS: u32 = 4096;

    /// The messages of an exchange the server completes, on the wire.
    struct Exchange {
        auth: Vec<u8>,
        challenge: Vec<u8>,
        client_final: Vec<u8>,
        server_final: String,
    }

    impl Exchange {
        fn new() -> Self {
            let server_first = server_first(CLIENT_FIRST);
            let client_final = client_final(CLIENT_FIRST, &server_first);
            let server_final = server_final(CLIENT_FIRST, &server_first, &client_final);

            Self {
                auth: auth_line(),
                challenge: format!("334 {}\r\n", encode(&server_first)).into_bytes(),
                client_final: format!("{}\r\n", encode(&client_final)).into_bytes(),
                server_final,
            }
        }

        /// The steps up to the client-final-message.
        fn steps(&self) -> Vec<Step<'_>> {
            let mut steps = vec![Write(&self.auth)];
            steps.extend(read(&self.challenge));
            steps.push(Write(&self.client_final));
            steps
        }
    }

    fn run(
        opts: &SmtpAuthScramSha256Options,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthScramSha256Error> {
        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: NONCE.to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        script(
            smtp_auth_scram_sha256(io, HANDLE, creds, &domain, opts),
            steps,
        )
    }

    #[test]
    fn capabilities_are_not_refreshed_by_default() {
        assert!(!SmtpAuthScramSha256Options::default().ensure_capabilities);
    }

    /// The server proves itself in a last challenge, which the client
    /// answers with an empty response before the success reply, whose
    /// text decodes as base64 or not.
    #[test]
    fn success_with_server_final_in_a_challenge_returns_ok() {
        let replies: [&[u8]; 3] = [
            b"235 2.7.0 Authentication successful\r\n",
            b"235 2.7.0 Accepted\r\n",
            b"235 Ok\r\n",
        ];

        for reply in replies {
            let ex = Exchange::new();
            let challenge = format!("334 {}\r\n", encode(&ex.server_final));

            let mut steps = ex.steps();
            steps.extend(read(challenge.as_bytes()));
            steps.push(Write(b"\r\n"));
            steps.push(Read(reply));

            run(&SmtpAuthScramSha256Options::default(), &steps).unwrap();
        }
    }

    /// RFC 4954 section 4 also lets the server prove itself in the
    /// success reply, behind its enhanced status code.
    #[test]
    fn success_with_server_final_in_the_success_reply_returns_ok() {
        let ex = Exchange::new();
        let reply = format!("235 2.7.0 {}\r\n", encode(&ex.server_final));

        let mut steps = ex.steps();
        steps.extend(read(reply.as_bytes()));

        run(&SmtpAuthScramSha256Options::default(), &steps).unwrap();
    }

    /// A success reply arriving in place of the server-final-message ends
    /// the exchange with the server signature unchecked, which the
    /// mechanism refuses. This crate used to report it as a success.
    #[test]
    fn success_without_server_final_returns_mechanism_error() {
        let ex = Exchange::new();
        let mut steps = ex.steps();
        steps.push(Read(b"235 2.7.0 Authentication successful\r\n"));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureNotVerified) = err
        else {
            panic!("expected SmtpAuthScramSha256Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn forged_server_signature_returns_mechanism_error() {
        let ex = Exchange::new();
        let forged = format!("v={}", encode("not the signature"));
        let reply = format!("235 2.7.0 {}\r\n", encode(&forged));

        let mut steps = ex.steps();
        steps.extend(read(reply.as_bytes()));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureMismatch) = err
        else {
            panic!("expected SmtpAuthScramSha256Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn rejected_without_continuation_returns_rejected() {
        let auth = auth_line();
        let steps = [Write(&auth), Read(b"504 mechanism disabled\r\n")];
        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Rejected { code, .. } = err else {
            panic!("expected SmtpAuthScramSha256Error::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
    }

    /// The last reply is the connection dying under the cancellation.
    #[test]
    fn invalid_server_first_is_cancelled_with_the_mechanism_error() {
        for reply in [b"501 5.7.0 cancelled\r\n".as_slice(), b""] {
            let auth = auth_line();
            let steps = [
                Write(&auth),
                Read(b"334 Zm9v\r\n"),
                Write(b"*\r\n"),
                Read(reply),
            ];

            let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();
            assert!(matches!(err, SmtpAuthScramSha256Error::Mechanism(_)));
        }
    }

    /// Deriving for a count of [`u32::MAX`] would take hours.
    #[test]
    fn iteration_count_above_the_ceiling_is_cancelled_without_deriving() {
        let opts = SmtpAuthScramSha256Options {
            scram: SaslScramOptions {
                min_iterations: None,
                max_iterations: Some(100_000),
            },
            ..Default::default()
        };

        let client_nonce = CLIENT_FIRST.rsplit_once("r=").expect("r=").1;
        let count = u32::MAX;
        let server_first = format!("r={client_nonce}ServerExtra,s={SALT_B64},i={count}");
        let challenge = format!("334 {}\r\n", encode(&server_first));
        let auth = auth_line();

        let mut steps = vec![Write(&auth)];
        steps.extend(read(challenge.as_bytes()));
        steps.push(Write(b"*\r\n"));
        steps.push(Read(b"501 5.7.0 cancelled\r\n"));

        let err = run(&opts, &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::IterationCountTooHigh {
            count: u32::MAX,
            max: 100_000,
        }) = err
        else {
            panic!("expected IterationCountTooHigh, got {err:?}");
        };
    }

    #[test]
    fn forged_server_final_in_a_challenge_is_cancelled() {
        let ex = Exchange::new();
        let forged = format!("v={}", encode("not the signature"));
        let challenge = format!("334 {}\r\n", encode(&forged));

        let mut steps = ex.steps();
        steps.extend(read(challenge.as_bytes()));
        steps.push(Write(b"*\r\n"));
        steps.push(Read(b"501 5.7.0 cancelled\r\n"));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureMismatch) = err
        else {
            panic!("expected SmtpAuthScramSha256Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn final_rejection_returns_rejected() {
        let ex = Exchange::new();
        let mut steps = ex.steps();
        steps.push(Read(b"535 authentication failed\r\n"));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Rejected { code, .. } = err else {
            panic!("expected SmtpAuthScramSha256Error::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
    }

    #[test]
    fn eof_returns_eof_error() {
        let auth = auth_line();
        let steps = [Write(&auth), Read(b"")];
        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthScramSha256Error::Send(SmtpCommandSendError::Eof)
        ));
    }

    #[test]
    fn enhanced_status_code_is_stripped() {
        assert_eq!(strip_enhanced_status("2.7.0 dj1wYXlsb2Fk"), "dj1wYXlsb2Fk");
        assert_eq!(strip_enhanced_status("dj1wYXlsb2Fk"), "dj1wYXlsb2Fk");
    }

    /// Splits a reply in reads the scripted host's buffer can hold.
    fn read(bytes: &[u8]) -> impl Iterator<Item = Step<'_>> {
        bytes.chunks(64).map(Read)
    }

    /// The AUTH command carrying the client-first-message.
    fn auth_line() -> Vec<u8> {
        format!("AUTH SCRAM-SHA-256 {}\r\n", encode(CLIENT_FIRST)).into_bytes()
    }

    fn server_first(client_first: &str) -> String {
        let client_nonce = client_first
            .rsplit_once("r=")
            .expect("client-first has r=")
            .1;

        format!("r={client_nonce}ServerExtra,s={SALT_B64},i={ITERATIONS}")
    }

    /// ClientProof = ClientKey XOR HMAC(H(ClientKey), AuthMessage), where
    /// ClientKey = HMAC(SaltedPassword, "Client Key").
    fn client_final(client_first: &str, server_first: &str) -> String {
        let nonce = server_first
            .strip_prefix("r=")
            .and_then(|rest| rest.split(',').next())
            .expect("server-first has r=");
        let client_final_without_proof = format!("c=biws,r={nonce}");
        let auth_message = auth_message(client_first, server_first, &client_final_without_proof);

        let client_key = hmac(&salted_password(), b"Client Key");
        let stored_key = Sha256::digest(&client_key);
        let client_signature = hmac(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(&client_signature)
            .map(|(key, sig)| key ^ sig)
            .collect();

        format!("{client_final_without_proof},p={}", encode(proof))
    }

    /// ServerSignature = HMAC(ServerKey, AuthMessage), where ServerKey =
    /// HMAC(SaltedPassword, "Server Key").
    fn server_final(client_first: &str, server_first: &str, client_final: &str) -> String {
        let client_final_without_proof = client_final
            .rsplit_once(",p=")
            .expect("client-final has p=")
            .0;
        let auth_message = auth_message(client_first, server_first, client_final_without_proof);

        let server_key = hmac(&salted_password(), b"Server Key");
        let server_signature = hmac(&server_key, auth_message.as_bytes());

        format!("v={}", encode(server_signature))
    }

    fn auth_message(
        client_first: &str,
        server_first: &str,
        client_final_without_proof: &str,
    ) -> String {
        let client_first_bare = client_first.strip_prefix("n,,").expect("gs2 header");
        format!("{client_first_bare},{server_first},{client_final_without_proof}")
    }

    /// SaltedPassword = PBKDF2(SHA-256, password, salt, iterations).
    fn salted_password() -> [u8; 32] {
        let salt = decode(SALT_B64);
        let mut salted_password = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"pencil", &salt, ITERATIONS, &mut salted_password);
        salted_password
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(key).expect("any key length");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    fn encode(bytes: impl AsRef<[u8]>) -> String {
        let mut encoded = Vec::new();
        Base64Codec::default().encode_vec(bytes.as_ref(), &mut encoded);
        String::from_utf8(encoded).expect("ascii base64")
    }

    fn decode(text: &str) -> Vec<u8> {
        let mut decoded = Vec::new();
        assert!(Base64Codec::default().decode_vec(text.as_bytes(), &mut decoded));
        decoded
    }

    /// A server answering the client-first message with 235 proved
    /// nothing: the mechanism refuses it as unverified, not as a plain
    /// rejection.
    #[test]
    fn success_to_the_client_first_returns_mechanism_error() {
        let ex = Exchange::new();
        let steps = [
            Write(&ex.auth),
            Read(b"235 2.7.0 Authentication successful\r\n"),
        ];

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();
        assert!(
            matches!(
                err,
                SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureNotVerified)
            ),
            "{err:?}"
        );
    }
}
