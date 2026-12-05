//! The SMTP side of the coroutine core: the vocabulary the SMTP
//! coroutines run over, and the capabilities they ask of any other.
//!
//! The core itself (requests, vocabularies, driver, pump, buffers,
//! layers) lives in [io-free](io_free). Every
//! coroutine of this crate is an `async fn` bounded by [`SmtpIo`] or
//! [`SmtpSessionIo`], so it runs over any vocabulary holding the network
//! requests it asks: [`Smtp`] for a host speaking SMTP only, or an
//! application's own vocabulary declared with
//! [`vocab!`](io_free::vocab!).
//!
//! Each vocabulary they run over compiles a copy of them, in the crate
//! picking it: driving SMTP over [`Smtp`] (as the blocking client does) and
//! over an application vocabulary in one binary nearly doubles its SMTP
//! code. Such a binary keeps the session on [`Smtp`], inside a layer
//! forwarding every request into its own vocabulary, for a fraction of
//! that cost:
//!
//! ```
//! use core::{future::Future, pin::Pin};
//!
//! use io_smtp::coroutine::Smtp;
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{NetClose, NetConnect, NetRead, NetTlsUpgrade, NetWrite},
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Connect(NetConnect),
//!         TlsUpgrade(NetTlsUpgrade),
//!         Close(NetClose),
//!     }
//! }
//!
//! /// Runs an SMTP coroutine over [`Smtp`], under the host of `App`, over a
//! /// buffer lent for the stream's life.
//! async fn smtp_over_app<F>(
//!     io: Io<App>,
//!     smtp: Pin<&mut F>,
//!     buffer: &mut ReadBuffer,
//! ) -> F::Output
//! where
//!     F: Future,
//! {
//!     let mut pump = Pump::<Smtp, _, _>::new(smtp, buffer);
//!
//!     let output = loop {
//!         match pump.resume() {
//!             PumpState::Yielded { request: ask, answer } => {
//!                 ask.forward(io, answer).await;
//!             }
//!             PumpState::Complete(output) => break output,
//!         }
//!     };
//!
//!     output
//! }
//! # fn main() {}
//! ```
//!
//! With no [`Smtp`] elsewhere in the binary, running over the application
//! vocabulary directly is cheaper: the layer adds its own pump and copies
//! each read into its buffer.
//!
//! [`SmtpCoroutineState`] is the state of the server session, still a
//! hand-written state machine.

#[cfg(all(test, feature = "client"))]
pub(crate) mod script;

use io_free::{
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
    Smtp, SmtpYield, SmtpOutput {
        Read(NetRead),
        Write(NetWrite),
        Connect(NetConnect),
        TlsUpgrade(NetTlsUpgrade),
    }
}
