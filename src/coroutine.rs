//! # SMTP vocabulary
//!
//! The vocabulary the SMTP coroutines run over, and what they ask of any
//! other; the core (vocabularies, pump) lives in [io-free](io_free), the
//! requests in [io-net](io_net) and [io-random](io_random).
//!
//! Every coroutine is an `async fn` bounded by [`SmtpIo`],
//! [`SmtpAuthenticateIo`] or [`SmtpSessionIo`], so it runs over [`Smtp`] or
//! an application's own [`vocab!`](io_free::vocab!) or `app!` catalogue.
//! [`Smtp`] embeds io-net's whole network group, which a net module serves
//! in one arm, and io-random's [`RandomBytes`], which authenticating asks for
//! a SCRAM client nonce left empty.
//!
//! Each vocabulary compiles its own copy of the coroutines: a binary running
//! SMTP over both [`Smtp`] and its own vocabulary nearly doubles its SMTP
//! code. It keeps the session on [`Smtp`] instead, in a layer forwarding each
//! request to its own vocabulary:
//!
//! ```
//! # #[cfg(feature = "client")]
//! # mod example {
//! use core::{future::Future, pin::Pin};
//!
//! use io_smtp::coroutine::{Smtp, SmtpYield};
//! use io_free::{
//!     buffer::ReadBuffer,
//!     forward::Forward,
//!     io::Io,
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_net::net_group;
//! use io_random::RandomBytes;
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Net(group net_group),
//!         Random(RandomBytes),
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
//!             PumpState::Yielded {
//!                 request: SmtpYield::Net(ask),
//!                 answer,
//!             } => {
//!                 ask.forward(io, answer).await;
//!             }
//!             PumpState::Yielded {
//!                 request: SmtpYield::Random(len),
//!                 answer,
//!             } => {
//!                 RandomBytes::forward(io, len, answer).await;
//!             }
//!             PumpState::Complete(output) => break output,
//!         }
//!     };
//!
//!     output
//! }
//! # }
//! # fn main() {}
//! ```
//!
//! Without [`Smtp`] elsewhere, the application vocabulary alone is cheaper:
//! the layer adds a pump and copies each read into its buffer.

use io_free::{vocab, vocab::Yields};
use io_net::{NetRead, NetWrite, connect::NetConnect, net_group, tls::NetTlsUpgrade};
use io_random::{RandomBytes, RandomIo};

/// What every SMTP command consumes.
pub trait SmtpIo: Yields<NetRead> + Yields<NetWrite> {}

impl<V: Yields<NetRead> + Yields<NetWrite>> SmtpIo for V {}

/// What authenticating consumes: a command's, plus random bytes for a SCRAM
/// client nonce left empty, whatever the features.
pub trait SmtpAuthenticateIo: SmtpIo + RandomIo {}

impl<V: SmtpIo + RandomIo> SmtpAuthenticateIo for V {}

/// What opening an SMTP session consumes: authenticating's, plus the
/// connection and its TLS upgrade.
pub trait SmtpSessionIo: SmtpAuthenticateIo + Yields<NetConnect> + Yields<NetTlsUpgrade> {}

impl<V: SmtpAuthenticateIo + Yields<NetConnect> + Yields<NetTlsUpgrade>> SmtpSessionIo for V {}

vocab! {
    Smtp, SmtpYield, SmtpOutput {
        Net(group net_group),
        Random(RandomBytes),
    }
}
