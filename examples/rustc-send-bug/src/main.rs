//! The rustc bug keeping primitives from being lowered.
//!
//! A coroutine reads a reply. The bytes live in the host's buffer: the
//! host lends a view of them, `&'r [u8]`, only for the instant it hands
//! the reply back, then reuses the buffer for the next read. The
//! coroutine cannot keep that view across an `.await`, so it hands the
//! host a closure instead: the closure looks at the borrowed bytes and
//! returns an owned result. That is the `then` argument of `ask`.
//!
//! The future `ask` returns is the associated type `V::Asked<'a, F, T>`:
//! each vocabulary picks it, a leaf future when the host answers the
//! request, a whole coroutine when the vocabulary lowers it. `F` is the
//! closure.
//!
//! By default `read_reply` passes a closure borrowing `limit`. The
//! future is `Send` (a `&usize` always is), but stable rustc fails to
//! prove it through `V::Asked` (rust-lang/rust#110338):
//!
//! ```sh
//! cargo run
//! ```
//!
//! With the closure capturing a copy of `limit`, rustc proves it:
//!
//! ```sh
//! cargo run --features value-capture
//! ```
//!
//! The nightly flag `-Zhigher-ranked-assumptions` proves the default:
//!
//! ```sh
//! RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Zhigher-ranked-assumptions cargo run
//! ```

#![allow(dead_code)]

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// A request kind: what is asked, what comes back.
trait Request {
    type Ask<'a>;
    type Reply<'a>;
}

/// Reads from a stream; the reply is a view into the host's buffer.
enum Read {}

impl Request for Read {
    type Ask<'a> = u32;
    type Reply<'a> = &'a [u8];
}

/// The leaf future of a request the host answers. Never polled here:
/// only its `Send` matters.
struct Ask<'a, Q: Request, F>(Option<Q::Ask<'a>>, Option<F>);

impl<'a, Q, F, T> Future for Ask<'a, Q, F>
where
    Q: Request,
    F: for<'r> FnOnce(Q::Reply<'r>) -> T,
{
    type Output = T;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<T> {
        unimplemented!()
    }
}

/// How a vocabulary answers `Q`; `Asked` is the future it returns.
trait Handles<Q: Request> {
    type Asked<'a, F, T>: Future<Output = T> + 'a
    where
        F: for<'r> FnOnce(Q::Reply<'r>) -> T + Send + 'a,
        T: Send + 'a;

    fn ask<'a, F, T>(ask: Q::Ask<'a>, then: F) -> Self::Asked<'a, F, T>
    where
        F: for<'r> FnOnce(Q::Reply<'r>) -> T + Send + 'a,
        T: Send + 'a;
}

/// An application whose host answers reads.
struct App;

impl Handles<Read> for App {
    type Asked<'a, F, T>
        = Ask<'a, Read, F>
    where
        F: for<'r> FnOnce(&'r [u8]) -> T + Send + 'a,
        T: Send + 'a;

    fn ask<'a, F, T>(handle: u32, then: F) -> Self::Asked<'a, F, T>
    where
        F: for<'r> FnOnce(&'r [u8]) -> T + Send + 'a,
        T: Send + 'a,
    {
        Ask(Some(handle), Some(then))
    }
}

/// Reads a reply of at most `limit` bytes; the closure borrows `limit`.
#[cfg(not(feature = "value-capture"))]
async fn read_reply<V: Handles<Read>>(limit: &usize) -> usize {
    V::ask(0, move |view| view.len().min(*limit)).await
}

/// Reads a reply of at most `limit` bytes; the closure copies `limit`.
#[cfg(feature = "value-capture")]
async fn read_reply<V: Handles<Read>>(limit: &usize) -> usize {
    let limit = *limit;
    V::ask(0, move |view| view.len().min(limit)).await
}

async fn noop<V: Handles<Read>>() -> usize {
    read_reply::<V>(&512).await
}

/// A client whose commands must be spawnable on a multi-thread runtime,
/// as io-smtp's `SmtpClientAsync`.
trait Client: Send {
    fn run<F: Future + Send>(&mut self, coroutine: F) -> impl Future<Output = F::Output> + Send;

    fn noop(&mut self) -> impl Future<Output = usize> + Send {
        async move { self.run(noop::<App>()).await }
    }
}

fn main() {
    println!("built: the command future was proven Send");
}
