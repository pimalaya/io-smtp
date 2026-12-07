//! # io-pim backend
//!
//! SMTP as an io-pim backend, serving `mail.submit`: [`SmtpPimBackend`]
//! holds its configuration, the session it keeps between submissions
//! and the token of the application's vocabulary, and resolves its
//! credentials through an io-pim secret source when it opens a session.
//!
//! [`sasl`] holds the credentials, [`submit`] sends with
//! [`smtp_message_send`] on the session [`smtp_session_connect`] and
//! [`smtp_session_start`] open. The vocabulary carries every request:
//! the network, the SCRAM nonce and what the secret source asks.
//!
//! [`smtp_message_send`]: crate::message::smtp_message_send
//! [`smtp_session_connect`]: crate::session::smtp_session_connect
//! [`smtp_session_start`]: crate::session::smtp_session_start

pub mod sasl;
mod session;
pub mod submit;

use core::fmt;

use io_free::{
    io::Io,
    net::NetClose,
    random::RandomIo,
    vocab::{Vocab, Yields},
};
use io_pim::{pim_impl, secret::PimSecret};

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
