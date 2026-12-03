//! The SMTP side of the coroutine core: the vocabulary the SMTP
//! coroutines run over, and the capabilities they ask of any other.
//!
//! The core itself (requests, vocabularies, driver, pump, buffers,
//! layers) lives in [pimalaya-coroutine](pimalaya_coroutine). Every
//! coroutine of this crate is an `async fn` bounded by [`SmtpIo`] or
//! [`SmtpSessionIo`], so it runs over any vocabulary holding the network
//! requests it asks: [`Smtp`] for a host speaking SMTP only, or an
//! application's own vocabulary declared with
//! [`vocab!`](pimalaya_coroutine::vocab!).
//!
//! [`SmtpCoroutineState`] is the state of the server session, still a
//! hand-written state machine.

#[cfg(all(test, feature = "client"))]
pub(crate) mod script;

use pimalaya_coroutine::{
    net::{NetConnect, NetRead, NetTlsUpgrade, NetWrite},
    vocab,
    vocab::Yields,
};

/// State yielded by a hand-written coroutine step (the server session).
#[derive(Debug)]
pub enum SmtpCoroutineState<Y, R> {
    /// Intermediate yield; the caller reacts and resumes.
    Yielded(Y),
    /// Terminal yield; by convention `R = Result<Output, Error>`.
    Complete(R),
}

/// What every SMTP command consumes.
pub trait SmtpIo: Yields<NetRead> + Yields<NetWrite> {}

impl<V: Yields<NetRead> + Yields<NetWrite>> SmtpIo for V {}

/// What opening an SMTP session consumes.
pub trait SmtpSessionIo: SmtpIo + Yields<NetConnect> + Yields<NetTlsUpgrade> {}

impl<V: SmtpIo + Yields<NetConnect> + Yields<NetTlsUpgrade>> SmtpSessionIo for V {}

vocab! {
    Smtp, SmtpYield, SmtpReply {
        Read(NetRead),
        Write(NetWrite),
        Connect(NetConnect),
        TlsUpgrade(NetTlsUpgrade),
    }
}
