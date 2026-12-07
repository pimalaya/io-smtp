//! # io-pim backend
//!
//! SMTP as an io-pim backend, serving `mail.submit`: [`SmtpPimBackend`]
//! holds its configuration, the session it keeps between submissions
//! and the token of the application's vocabulary, and resolves its
//! credentials through an io-pim secret source when it opens a session.
//!
//! It runs [`smtp_session_connect`], [`smtp_session_start`] and
//! [`smtp_message_send`] over the application's vocabulary, which holds
//! the network requests, the random bytes of a SCRAM nonce and what the
//! secret source asks.

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

#[cfg(feature = "scram")]
use base64_codec::codec::Base64Codec;
use io_free::{
    io::Io,
    net::{Handle, NetClose},
    random::RandomIo,
    vocab::{Vocab, Yields},
};
use io_pim::{
    error::PimError,
    mail::submit::{PimMailSubmitOutput, PimMailSubmitParams},
    pim_impl,
    secret::PimSecret,
};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramError;
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
#[cfg(feature = "scram")]
use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};
use log::debug;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;
use crate::{
    coroutine::SmtpSessionIo,
    message::{SmtpMessageSendOptions, smtp_message_send},
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::smtp_quit,
        rset::smtp_rset,
        syntax_error::SmtpSyntaxError,
    },
    rfc7628::auth_oauthbearer::SmtpAuthOauthbearerError,
    sasl::{
        auth_login::SmtpAuthLoginError, auth_plain::SmtpAuthPlainError,
        auth_xoauth2::SmtpAuthXoauth2Error,
    },
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, smtp_session_connect,
        smtp_session_start, transport::SmtpSessionTransport,
    },
};

/// What the backend asks of the application's vocabulary: opening a
/// session, closing its stream, and the random bytes of a SCRAM nonce.
pub trait SmtpPimVocab: SmtpSessionIo + Yields<NetClose> + RandomIo {}

impl<V: SmtpSessionIo + Yields<NetClose> + RandomIo> SmtpPimVocab for V {}

/// An SMTP server as an io-pim backend, over the vocabulary `V`, its
/// credentials resolved through the secret source `S`.
pub struct SmtpPimBackend<S, V> {
    /// How to reach and authenticate to the server.
    pub config: SmtpPimConfig<S>,
    session: Option<SmtpPimSession>,
    io: Io<V>,
}

/// How to reach and authenticate to an SMTP server.
#[derive(Clone, Debug)]
pub struct SmtpPimConfig<S> {
    /// Where the server listens.
    pub transport: SmtpSessionTransport,
    /// The domain the client greets with.
    pub domain: SmtpEhloDomain<'static>,
    /// The STARTTLS and ALPN options of the session.
    pub session: SmtpSessionOpenOptions,
    /// How to authenticate, if at all; a unix socket never does.
    pub sasl: Option<SmtpPimSasl<S>>,
}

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

/// An open, authenticated SMTP session.
#[derive(Clone, Debug)]
struct SmtpPimSession {
    handle: Handle,
}

impl<S, V: Vocab> SmtpPimBackend<S, V> {
    /// A backend opening its session when it first submits.
    pub fn new(config: SmtpPimConfig<S>) -> Self {
        Self {
            config,
            session: None,
            io: Io::new(),
        }
    }
}

pim_impl! {
    impl[S, V] for SmtpPimBackend<S, V> where [S: PimSecret<V>, V: SmtpPimVocab] {
        mail_submit => smtp_pim_submit,
    }
    close => smtp_pim_close
}

/// Submits a message: refuses an envelope address SMTP cannot carry
/// before any I/O, then sends it on the session the backend keeps, or on
/// one it opens.
///
/// A failed send closes the session: the next submission opens another.
async fn smtp_pim_submit<S: PimSecret<V>, V: SmtpPimVocab>(
    backend: &mut SmtpPimBackend<S, V>,
    params: &PimMailSubmitParams<'_>,
) -> Result<PimMailSubmitOutput, PimError> {
    let from = SmtpReversePath::SmtpMailbox(smtp_pim_mailbox(&params.from)?);
    let mut to = Vec::with_capacity(params.rcpts.len());
    for rcpt in &params.rcpts {
        to.push(SmtpForwardPath::from(smtp_pim_mailbox(rcpt)?));
    }

    let io = backend.io;
    let session = backend.session().await?;
    let opts = SmtpMessageSendOptions::default();

    debug!("send message");
    let sent = smtp_message_send(io, session.handle, &from, &to, params.message, &opts).await;

    if let Err(err) = sent {
        let _ = io.close(session.handle).await;
        return Err(PimError::failed(err));
    }

    backend.session = Some(session);
    Ok(PimMailSubmitOutput::default())
}

/// Ends the session the backend keeps, if any.
async fn smtp_pim_close<S: PimSecret<V>, V: SmtpPimVocab>(backend: &mut SmtpPimBackend<S, V>) {
    let Some(session) = backend.session.take() else {
        return;
    };

    debug!("close session");
    let _ = smtp_quit(backend.io, session.handle).await;
    let _ = backend.io.close(session.handle).await;
}

impl<S: PimSecret<V>, V: SmtpPimVocab> SmtpPimBackend<S, V> {
    /// Takes the kept session if it still answers `RSET`, else opens one.
    ///
    /// A kept session failing its `RSET` is closed and reopened: nothing
    /// was handed over on it yet.
    async fn session(&mut self) -> Result<SmtpPimSession, PimError> {
        let io = self.io;

        if let Some(session) = self.session.take() {
            match smtp_rset(io, session.handle).await {
                Ok(()) => return Ok(session),
                Err(_) => {
                    debug!("reopen session failing its rset");
                    let _ = io.close(session.handle).await;
                }
            }
        }

        let config = &self.config;
        let sasl = match (&config.transport, &config.sasl) {
            (SmtpSessionTransport::Unix(_), _) | (_, None) => None,
            (transport, Some(sasl)) => Some(smtp_pim_sasl(io, transport, sasl).await?),
        };

        let handle = smtp_session_connect(io, &config.transport, &config.session)
            .await
            .map_err(PimError::failed)?;

        let started = smtp_session_start(
            io,
            handle,
            &config.transport,
            &config.domain,
            sasl,
            &config.session,
        )
        .await;

        if let Err(err) = started {
            let _ = io.close(handle).await;

            if smtp_pim_auth_refused(&err)
                && let Some(sasl) = &config.sasl
            {
                debug!("forget the secret the server refused");
                smtp_pim_sasl_forget(sasl);
            }

            return Err(PimError::failed(err));
        }

        Ok(SmtpPimSession { handle })
    }
}

fn smtp_pim_mailbox(address: &str) -> Result<SmtpMailbox<'_>, PimError> {
    SmtpMailbox::try_from(address).map_err(|err| {
        PimError::refused(SmtpPimAddressError {
            address: String::from(address),
            err,
        })
    })
}

/// Resolves the credentials of `sasl`, the OAUTHBEARER header naming the
/// host and port of `transport`, the SCRAM nonce asked of the host.
///
/// A secret that cannot be resolved is a refusal; random bytes the host
/// cannot give are a failure, met before the password is asked.
async fn smtp_pim_sasl<S: PimSecret<V>, V: RandomIo>(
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
fn smtp_pim_sasl_forget<S: PimSecret<V>, V>(sasl: &SmtpPimSasl<S>) {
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
fn smtp_pim_auth_refused(err: &SmtpSessionOpenError) -> bool {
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

/// An envelope address SMTP cannot carry.
#[derive(Debug)]
pub struct SmtpPimAddressError {
    /// The address as given.
    pub address: String,
    /// Why it cannot be carried.
    pub err: SmtpSyntaxError,
}

impl fmt::Display for SmtpPimAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let address = self.address.escape_debug();
        write!(f, "Invalid email address `{address}` in envelope")
    }
}

impl Error for SmtpPimAddressError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.err)
    }
}

impl<S, V> fmt::Debug for SmtpPimBackend<S, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpPimBackend")
            .field("transport", &self.config.transport)
            .field("session", &self.session.is_some())
            .finish_non_exhaustive()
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
        pim::{SmtpPimSasl, smtp_pim_sasl},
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
