//! # SASL
//!
//! The SASL mechanism of the backend, its secret resolved through an
//! io-pim secret source when a session opens, and forgotten once the
//! server refused it.

use alloc::string::String;
#[cfg(feature = "scram")]
use alloc::vec::Vec;

#[cfg(feature = "scram")]
use base64_codec::codec::Base64Codec;
use io_free::{io::Io, random::RandomIo};
use io_pim::{error::PimError, secret::PimSecret};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramError;
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
#[cfg(feature = "scram")]
use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;
use crate::{
    rfc7628::auth_oauthbearer::SmtpAuthOauthbearerError,
    sasl::{
        auth_login::SmtpAuthLoginError, auth_plain::SmtpAuthPlainError,
        auth_xoauth2::SmtpAuthXoauth2Error,
    },
    session::{error::SmtpSessionOpenError, transport::SmtpSessionTransport},
};

/// A SASL mechanism and its credentials, the secret unresolved.
#[derive(Clone, Debug)]
pub enum SmtpPimSasl<S> {
    /// ANONYMOUS, with its trace message.
    Anonymous(Option<String>),
    /// LOGIN.
    Login {
        /// The username.
        username: String,
        /// The password.
        password: S,
    },
    /// PLAIN.
    Plain {
        /// The authorization identity, if other than `authcid`.
        authzid: Option<String>,
        /// The authentication identity.
        authcid: String,
        /// The password.
        passwd: S,
    },
    /// OAUTHBEARER.
    Oauthbearer {
        /// The username.
        username: String,
        /// The bearer token.
        token: S,
    },
    /// XOAUTH2.
    Xoauth2 {
        /// The username.
        username: String,
        /// The bearer token.
        token: S,
    },
    /// SCRAM-SHA-256, its client nonce made of 18 random bytes asked of
    /// the host at each session.
    #[cfg(feature = "scram")]
    ScramSha256 {
        /// The username.
        username: String,
        /// The password.
        password: S,
    },
}

/// Resolves the credentials of `sasl`, the OAUTHBEARER header naming the
/// host and port of `transport`, the SCRAM nonce asked of the host.
///
/// A secret that cannot be resolved is a refusal; random bytes the host
/// cannot give are a failure, met before the password is asked.
pub(crate) async fn smtp_pim_sasl<S: PimSecret<V>, V: RandomIo>(
    io: Io<V>,
    transport: &SmtpSessionTransport,
    sasl: &SmtpPimSasl<S>,
) -> Result<Sasl, PimError> {
    Ok(match sasl {
        SmtpPimSasl::Anonymous(message) => Sasl::Anonymous(SaslAnonymousCreds {
            message: message.clone(),
        }),
        SmtpPimSasl::Login { username, password } => Sasl::Login(SaslLoginCreds {
            username: username.clone(),
            password: password.get(io).await.map_err(PimError::refused)?,
        }),
        SmtpPimSasl::Plain {
            authzid,
            authcid,
            passwd,
        } => Sasl::Plain(SaslPlainCreds {
            authzid: authzid.clone(),
            authcid: authcid.clone(),
            passwd: passwd.get(io).await.map_err(PimError::refused)?,
        }),
        SmtpPimSasl::Oauthbearer { username, token } => {
            let (host, port) = match transport {
                SmtpSessionTransport::Tcp { host, port }
                | SmtpSessionTransport::Tls { host, port } => (host.clone(), *port),
                SmtpSessionTransport::Unix(path) => (path.clone(), 0),
            };

            Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: username.clone(),
                host,
                port,
                token: token.get(io).await.map_err(PimError::refused)?,
            })
        }
        SmtpPimSasl::Xoauth2 { username, token } => Sasl::Xoauth2(SaslXoauth2Creds {
            username: username.clone(),
            token: token.get(io).await.map_err(PimError::refused)?,
        }),
        #[cfg(feature = "scram")]
        SmtpPimSasl::ScramSha256 { username, password } => {
            let random = io.random_bytes(18).await.map_err(PimError::failed)?;
            let mut nonce = Vec::with_capacity(24);
            Base64Codec::default().encode_vec(&random, &mut nonce);

            Sasl::ScramSha256(SaslScramCreds {
                username: username.clone(),
                password: password.get(io).await.map_err(PimError::refused)?,
                nonce,
                channel_binding: SaslGs2ChannelBinding::Unsupported,
            })
        }
    })
}

/// Forgets the secret of `sasl`, once the server refused it.
pub(crate) fn smtp_pim_sasl_forget<S: PimSecret<V>, V>(sasl: &SmtpPimSasl<S>) {
    match sasl {
        SmtpPimSasl::Anonymous(_) => {}
        SmtpPimSasl::Login { password, .. } => password.forget(),
        SmtpPimSasl::Plain { passwd, .. } => passwd.forget(),
        SmtpPimSasl::Oauthbearer { token, .. } | SmtpPimSasl::Xoauth2 { token, .. } => {
            token.forget()
        }
        #[cfg(feature = "scram")]
        SmtpPimSasl::ScramSha256 { password, .. } => password.forget(),
    }
}

/// Whether the server refused the credentials of a session: its AUTH
/// exchange ended on a refusal reply, or on a SCRAM server-final-message
/// reporting `invalid-proof` or `unknown-user` (RFC 5802 §7).
///
/// Any other failure of the exchange (the network, a reply that does not
/// parse, a challenge, the mechanism) says nothing of the secret.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc5802#section-7>
pub(crate) fn smtp_pim_auth_refused(err: &SmtpSessionOpenError) -> bool {
    use SmtpSessionOpenError as Session;

    match err {
        Session::AuthLogin(err) => match err {
            SmtpAuthLoginError::Rejected { .. } => true,
            SmtpAuthLoginError::ExpectedContinuationRequest
            | SmtpAuthLoginError::Challenge(_)
            | SmtpAuthLoginError::Mechanism(_)
            | SmtpAuthLoginError::Send(_)
            | SmtpAuthLoginError::Ehlo(_) => false,
        },
        Session::AuthPlain(err) => match err {
            SmtpAuthPlainError::Rejected { .. } => true,
            SmtpAuthPlainError::ExpectedContinuationRequest
            | SmtpAuthPlainError::Challenge(_)
            | SmtpAuthPlainError::Mechanism(_)
            | SmtpAuthPlainError::Send(_)
            | SmtpAuthPlainError::Ehlo(_) => false,
        },
        Session::AuthOauthbearer(err) => match err {
            SmtpAuthOauthbearerError::Rejected { .. }
            | SmtpAuthOauthbearerError::RejectedWithError { .. } => true,
            SmtpAuthOauthbearerError::ExpectedContinuationRequest
            | SmtpAuthOauthbearerError::Challenge(_)
            | SmtpAuthOauthbearerError::Mechanism(_)
            | SmtpAuthOauthbearerError::Send(_)
            | SmtpAuthOauthbearerError::Ehlo(_) => false,
        },
        Session::AuthXoauth2(err) => match err {
            SmtpAuthXoauth2Error::Rejected { .. }
            | SmtpAuthXoauth2Error::RejectedWithError { .. } => true,
            SmtpAuthXoauth2Error::ExpectedContinuationRequest
            | SmtpAuthXoauth2Error::Challenge(_)
            | SmtpAuthXoauth2Error::Mechanism(_)
            | SmtpAuthXoauth2Error::Send(_)
            | SmtpAuthXoauth2Error::Ehlo(_) => false,
        },
        #[cfg(feature = "scram")]
        Session::AuthScramSha256(err) => match err {
            SmtpAuthScramSha256Error::Rejected { .. } => true,
            SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerError(error)) => {
                matches!(error.as_str(), "invalid-proof" | "unknown-user")
            }
            SmtpAuthScramSha256Error::Mechanism(_)
            | SmtpAuthScramSha256Error::Challenge(_)
            | SmtpAuthScramSha256Error::Send(_)
            | SmtpAuthScramSha256Error::Ehlo(_) => false,
        },
        Session::StartTlsOverTls
        | Session::StartTlsOverUnix
        | Session::StartTlsInjection
        | Session::UnsupportedMechanism(_)
        | Session::Net(_)
        | Session::Greeting(_)
        | Session::Ehlo(_)
        | Session::StartTls(_)
        | Session::AuthAnonymous(_) => false,
        #[cfg(feature = "url")]
        Session::UrlMissingHost(_) | Session::UrlUnsupportedScheme(..) => false,
    }
}

#[cfg(all(test, feature = "scram"))]
mod tests {
    use core::pin::pin;

    use alloc::{string::String, vec::Vec};

    use io_free::{
        buffer::ReadBufferNone,
        io::Io,
        pump::{Pump, PumpState},
        random::RandomBytes,
        vocab,
    };
    use io_pim::secret::raw::PimSecretRaw;
    use io_sasl::mechanism::Sasl;

    use crate::{
        pim::sasl::{SmtpPimSasl, smtp_pim_sasl},
        session::transport::SmtpSessionTransport,
    };

    vocab! {
        Random, RandomYield, RandomOutput {
            Bytes(RandomBytes),
        }
    }

    /// The client nonce made of `random`, the bytes the host draws.
    fn nonce(random: [u8; 18]) -> Vec<u8> {
        let transport = SmtpSessionTransport::Unix(String::from("/dev/null"));
        let sasl = SmtpPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: PimSecretRaw("s3cret".into()),
        };

        let resolve = pin!(smtp_pim_sasl(Io::<Random>::new(), &transport, &sasl));
        let mut pump = Pump::<Random, _, _>::new(resolve, ReadBufferNone::default());

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: RandomYield::Bytes(_),
                    answer,
                } => answer.reply(RandomOutput::Bytes(Ok(random.to_vec()))),
                PumpState::Complete(output) => break output,
            }
        };

        let Ok(Sasl::ScramSha256(creds)) = output else {
            panic!("expected SCRAM credentials");
        };

        creds.nonce
    }

    /// RFC 5802 section 5.1: a nonce is a sequence of printable
    /// characters, none of them a comma.
    #[test]
    fn a_scram_nonce_is_printable_without_a_comma() {
        for random in [[0x00; 18], [0xfb; 18], [0xff; 18]] {
            let nonce = nonce(random);

            assert_eq!(nonce.len(), 24, "{nonce:?}");
            assert!(
                nonce.iter().all(|b| b.is_ascii_graphic() && *b != b','),
                "{nonce:?}"
            );
        }
    }
}
