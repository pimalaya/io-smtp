//! # SMTP vocabulary
//!
//! The vocabulary the SMTP coroutines run over, and what they ask of any
//! other; the core (requests, vocabularies, pump) lives in [io-free](io_free).
//!
//! Every coroutine is an `async fn` bounded by [`SmtpIo`] or
//! [`SmtpSessionIo`], so it runs over [`Smtp`] or an application's own
//! [`vocab!`](io_free::vocab!). [`Smtp`] embeds io-free's whole network
//! group, which pimalaya-stream's `NetHost::answer` answers in one arm.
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
//!     io::Io,
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Net(group io_free::net_group),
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

use io_free::{
    net::{NetRead, NetWrite, connect::NetConnect, tls::NetTlsUpgrade},
    vocab,
    vocab::Yields,
};

/// What every SMTP command consumes.
pub trait SmtpIo: Yields<NetRead> + Yields<NetWrite> {}

impl<V: Yields<NetRead> + Yields<NetWrite>> SmtpIo for V {}

/// What opening an SMTP session consumes.
pub trait SmtpSessionIo: SmtpIo + Yields<NetConnect> + Yields<NetTlsUpgrade> {}

impl<V: SmtpIo + Yields<NetConnect> + Yields<NetTlsUpgrade>> SmtpSessionIo for V {}

vocab! {
    Smtp, SmtpYield, SmtpOutput {
        Net(group io_free::net_group),
    }
}
