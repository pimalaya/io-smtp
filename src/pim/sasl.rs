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
use io_free::io::Io;
use io_pim::{error::PimError, secret::PimSecret};
#[cfg(feature = "scram")]
use io_random::RandomAsk;
use io_random::RandomIo;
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
    /// SCRAM-SHA-256, its nonce of 18 random bytes asked of the host each time.
    #[cfg(feature = "scram")]
    ScramSha256 {
        /// The username.
        username: String,
        /// The password.
        password: S,
    },
}

/// Resolves the credentials of `sasl`, asking the host for a SCRAM nonce.
///
/// The OAUTHBEARER header names the host and port of `transport`. An
/// unresolved secret is a refusal; missing random bytes are a failure, met
/// before the password is asked.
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

/// Whether the server refused the credentials of a session.
///
/// A refusal reply, or a SCRAM `invalid-proof` or `unknown-user` (RFC 5802
/// §7); any other failure says nothing of the secret.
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
            | SmtpAuthScramSha256Error::Ehlo(_)
            | SmtpAuthScramSha256Error::Random(_) => false,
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

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::{string::String, sync::Arc, vec, vec::Vec};

    use io_free::{
        buffer::ReadBufferNone,
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::NetError;
    use io_pim::{
        error::PimError,
        secret::{
            command::PimSecretCommand,
            memo::{PimSecretMemo, PimSecretMemoCommand},
        },
    };
    use io_process::ProcessExec;
    use io_random::{RandomBytes, RandomError};
    use io_sasl::mechanism::Sasl;
    #[cfg(feature = "scram")]
    use io_sasl::rfc5802::SaslScramError;
    use secrecy::SecretString;

    #[cfg(feature = "scram")]
    use crate::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;
    use crate::{
        pim::sasl::{SmtpPimSasl, smtp_pim_auth_refused, smtp_pim_sasl},
        sasl::auth_plain::SmtpAuthPlainError,
        send::SmtpCommandSendError,
        session::{error::SmtpSessionOpenError, transport::SmtpSessionTransport},
    };

    vocab! {
        Host, HostYield, HostOutput {
            Random(RandomBytes),
            Exec(ProcessExec),
        }
    }

    /// The program printing the password.
    fn pass() -> Vec<String> {
        vec![String::from("pass"), String::from("smtp")]
    }

    /// The password printed by [`pass`], kept in `memo`.
    fn password(memo: &Arc<PimSecretMemo>) -> PimSecretMemoCommand {
        PimSecretMemoCommand {
            memo: memo.clone(),
            command: PimSecretCommand { argv: pass() },
        }
    }

    /// A memo already holding the password.
    fn remembered() -> Arc<PimSecretMemo> {
        let memo = Arc::new(PimSecretMemo::default());
        memo.insert(pass(), SecretString::from("s3cret"));
        memo
    }

    /// Resolves `sasl`, each request of random bytes answered `random`.
    ///
    /// Returns the credentials and the lengths of random bytes asked; the
    /// password program never runs.
    fn resolve(
        sasl: &SmtpPimSasl<PimSecretMemoCommand>,
        random: Result<Vec<u8>, RandomError>,
    ) -> (Result<Sasl, PimError>, Vec<usize>) {
        let transport = SmtpSessionTransport::Unix(String::from("/dev/null"));
        let resolve = pin!(smtp_pim_sasl(Io::<Host>::new(), &transport, sasl));
        let mut pump = Pump::<Host, _, _>::new(resolve, ReadBufferNone::default());
        let mut asked = Vec::new();

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: HostYield::Random(len),
                    answer,
                } => {
                    asked.push(len);
                    answer.reply(HostOutput::Random(random.clone()));
                }
                PumpState::Yielded {
                    request: HostYield::Exec(_),
                    ..
                } => panic!("the password program ran"),
                PumpState::Complete(output) => break output,
            }
        };

        (output, asked)
    }

    /// PLAIN credentials ask the host no random bytes.
    #[test]
    fn plain_credentials_ask_no_random_bytes() {
        let memo = remembered();
        let sasl = SmtpPimSasl::Plain {
            authzid: None,
            authcid: String::from("alice"),
            passwd: password(&memo),
        };

        let (output, asked) = resolve(&sasl, Ok(Vec::new()));

        assert!(matches!(output, Ok(Sasl::Plain(_))), "{output:?}");
        assert!(asked.is_empty(), "{asked:?}");
    }

    /// The client nonce is the 18 bytes the host drew, in base64.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_nonce_is_the_random_bytes_of_the_host() {
        let memo = remembered();
        let sasl = SmtpPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: password(&memo),
        };

        let (output, asked) = resolve(&sasl, Ok((0..18).collect()));

        let Ok(Sasl::ScramSha256(creds)) = output else {
            panic!("expected SCRAM credentials, got {output:?}");
        };
        assert_eq!(creds.nonce, b"AAECAwQFBgcICQoLDA0ODxAR");
        assert_eq!(asked, [18]);
    }

    /// RFC 5802 §5.1: printable characters, no comma.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_nonce_is_printable_without_a_comma() {
        let memo = remembered();
        let sasl = SmtpPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: password(&memo),
        };

        for random in [[0x00; 18], [0xfb; 18], [0xff; 18]] {
            let (output, _) = resolve(&sasl, Ok(random.to_vec()));

            let Ok(Sasl::ScramSha256(creds)) = output else {
                panic!("expected SCRAM credentials, got {output:?}");
            };
            let nonce = creds.nonce;

            assert_eq!(nonce.len(), 24, "{nonce:?}");
            assert!(
                nonce.iter().all(|b| b.is_ascii_graphic() && *b != b','),
                "{nonce:?}"
            );
        }
    }

    /// A host without random bytes fails the SCRAM credentials before the
    /// password is asked, and the password a memo holds is kept.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_nonce_the_host_cannot_draw_asks_no_password() {
        let memo = Arc::new(PimSecretMemo::default());
        let sasl = SmtpPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: password(&memo),
        };

        let (output, asked) = resolve(&sasl, Err(RandomError::Unavailable));

        let Err(PimError::Failed(err)) = output else {
            panic!("expected a failure, got {output:?}");
        };
        assert!(matches!(
            err.downcast_ref::<RandomError>(),
            Some(RandomError::Unavailable)
        ));
        assert_eq!(asked, [18]);

        let memo = remembered();
        let sasl = SmtpPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: password(&memo),
        };

        let (output, _) = resolve(&sasl, Err(RandomError::Unavailable));

        assert!(matches!(output, Err(PimError::Failed(_))), "{output:?}");
        assert!(memo.get(&pass()).is_some());
    }

    /// A refusal reply refuses the credentials.
    #[test]
    fn a_refused_authentication_refuses_the_credentials() {
        let refused = SmtpAuthPlainError::Rejected {
            code: 535,
            message: String::from("5.7.8 credentials invalid"),
        };

        assert!(smtp_pim_auth_refused(&SmtpSessionOpenError::AuthPlain(
            refused
        )));
    }

    /// An authentication the stream cut, by its end or a read timing out,
    /// says nothing of the credentials.
    #[test]
    fn an_authentication_cut_says_nothing_of_the_credentials() {
        let cuts = [
            SmtpCommandSendError::Eof,
            SmtpCommandSendError::Net(NetError::TimedOut),
        ];

        for cut in cuts {
            let err = SmtpSessionOpenError::AuthPlain(SmtpAuthPlainError::Send(cut));
            assert!(!smtp_pim_auth_refused(&err), "{err:?}");
        }
    }

    /// `invalid-proof` and `unknown-user` (RFC 5802 §7) refuse the
    /// credentials, another SCRAM error says nothing of them.
    #[cfg(feature = "scram")]
    #[test]
    fn only_a_scram_error_naming_the_credentials_refuses_them() {
        let reported = |error: &str| {
            let error = SaslScramError::ServerError(String::from(error));
            let error = SmtpAuthScramSha256Error::Mechanism(error);
            smtp_pim_auth_refused(&SmtpSessionOpenError::AuthScramSha256(error))
        };

        assert!(reported("invalid-proof"));
        assert!(reported("unknown-user"));
        assert!(!reported("other-error"));
        assert!(!reported("no-resources"));
    }
}
