//! # io-pim backend
//!
//! SMTP as an io-pim backend serving `mail.submit`. [`SmtpPimBackend`] keeps
//! its session between submissions and resolves its credentials through an
//! io-pim secret source when it opens one.
//!
//! [`sasl`] holds the credentials, [`submit`] sends, the private session module
//! opens and closes. The vocabulary carries every request: the network, the
//! SCRAM nonce and what the secret source asks.

pub mod sasl;
mod session;
pub mod submit;

use core::fmt;

use io_free::{
    io::Io,
    vocab::{Vocab, Yields},
};
use io_net::NetClose;
use io_pim::{pim_impl, secret::PimSecret};
use io_random::RandomIo;

use crate::{
    coroutine::SmtpSessionIo,
    pim::{
        sasl::SmtpPimSasl,
        session::{SmtpPimSession, smtp_pim_close},
        submit::smtp_pim_submit,
    },
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
};

/// What the backend asks: a session, its close, the bytes of a SCRAM nonce.
pub trait SmtpPimVocab: SmtpSessionIo + Yields<NetClose> + RandomIo {}

impl<V: SmtpSessionIo + Yields<NetClose> + RandomIo> SmtpPimVocab for V {}

/// An SMTP server as an io-pim backend, its secrets resolved through `S`.
pub struct SmtpPimBackend<S, V> {
    /// How to reach and authenticate to the server.
    pub config: SmtpPimConfig<S>,
    session: Option<SmtpPimSession>,
    io: Io<V>,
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

impl<S, V> fmt::Debug for SmtpPimBackend<S, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpPimBackend")
            .field("transport", &self.config.transport)
            .field("session", &self.session.is_some())
            .finish_non_exhaustive()
    }
}

pim_impl! {
    impl[S, V] for SmtpPimBackend<S, V> where [S: PimSecret<V>, V: SmtpPimVocab] {
        mail_submit => smtp_pim_submit,
    }
    close => smtp_pim_close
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

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use io_pim::{capability::MAIL_SUBMIT, pim::Pim, secret::raw::PimSecretRaw};

    use crate::{
        coroutine::Smtp,
        pim::{SmtpPimBackend, SmtpPimConfig},
        rfc5321::ehlo_domain::SmtpEhloDomain,
        session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
    };

    /// The backend submits mail and serves nothing else.
    #[test]
    fn the_backend_states_submission_only() {
        let backend = SmtpPimBackend::<PimSecretRaw, Smtp>::new(SmtpPimConfig {
            transport: SmtpSessionTransport::Unix(String::from("/run/smtp.sock")),
            domain: SmtpEhloDomain::try_from("localhost").unwrap(),
            session: SmtpSessionOpenOptions::default(),
            sasl: None,
        });

        assert_eq!(backend.capabilities(), [MAIL_SUBMIT]);
    }
}
