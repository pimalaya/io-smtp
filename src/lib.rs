#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-smtp
//!
//! I/O-free SMTP client coroutines and SMTP/LMTP server session:
//! every client exchange is an `async fn` asking its host for reads and
//! writes instead of performing I/O itself, so the caller owns the
//! socket and pumps the coroutine, with no async runtime (see the std
//! feature for a ready-made std-blocking client pump).
//!
//! ## Features
//!
//! The wire-format types (reply codes, enhanced status codes, paths,
//! addresses, parameters, capabilities) compile in every build. The
//! `client` feature (default) adds the client coroutines and the client
//! traits, `server` the server side ([`server`]), `std` (default) the
//! std-blocking client on top of `client`, answering the coroutines with
//! pimalaya-stream's `NetHost`, and `scram` (default) the SCRAM-SHA-256
//! mechanism.
//!
//! The crate declares no TLS feature: the application picks the provider
//! (`rustls-ring`, `rustls-aws` or `native-tls`) on its own
//! pimalaya-stream dependency, and feature unification hands it to the
//! std client. Without one, a TLS connect or upgrade fails.
//!
//! ## The coroutine contract
//!
//! Every client coroutine is an `async fn` taking a vocabulary token
//! ([`io_free::io::Io`]) and a stream handle
//! ([`io_free::net::Handle`]). Each request it awaits (read, write,
//! connect, TLS upgrade) suspends it until its host answers. A host
//! drives any coroutine with a [`io_free::pump::Pump`]: it receives
//! each request, performs it with its own streams (std, tokio, anything
//! else) and answers it. Reads land in the host's buffers, bounded by a
//! limit the host sets, and the coroutine parses them in place. Each
//! module ships a runnable example of the pump loop, and
//! [`client::SmtpClientStd`] implements it once for blocking std
//! streams.
//!
//! Most coroutines delegate their wire exchange to
//! [`send::smtp_command_send`], which writes one command, then reads and
//! parses its reply; they only interpret the reply code. The greeting
//! coroutine only reads, nothing being written first.
//!
//! ## Layout: one folder per RFC
//!
//! The source tree mirrors the SMTP specification landscape, one
//! module per RFC. [`rfc5321`] hosts the SMTP core: the coroutines
//! for the greeting, the EHLO and HELO handshakes, the mail
//! transaction (MAIL FROM, RCPT TO, DATA with dot-stuffing), NOOP,
//! RSET, QUIT and a raw passthrough, next to the shared wire-format
//! types, one module each (reply codes, responses, paths, domains,
//! parameters). The extensions follow: [`rfc1870`] (message size
//! declaration), [`rfc3207`] (STARTTLS), [`rfc3461`] (delivery status
//! notifications), [`rfc3463`] (enhanced status codes) and [`rfc4954`]
//! (the AUTH command and its continuation data).
//!
//! Authentication mechanisms split in two. [`rfc7628`] (OAUTHBEARER)
//! and [`rfc7677`] (SCRAM-SHA-256, behind the scram feature) specify
//! cryptographic or transport behaviour beyond plain SASL framing, so
//! they live under their own RFC module. [`sasl`] hosts the
//! mechanisms with no such glue: PLAIN, LOGIN, ANONYMOUS and XOAUTH2.
//!
//! Code spanning the RFC modules lives at the crate root:
//! [`coroutine`] defines the requests, the vocabularies, the pump and
//! the layers, [`send`] the base send-one-command coroutine, [`message`]
//! the composite whole-message send coroutine, [`session`] the
//! composite session-opening coroutine, the private utils module the shared
//! byte-escaping and parser helpers, and [`client`] the client traits
//! exposing one method per coroutine and the optional std-blocking client
//! (std feature) adding an end-to-end connect covering transport,
//! STARTTLS and SASL.
//!
//! ## Opening a session
//!
//! [`session`] provides [`session::smtp_session_open`], the composite coroutine
//! covering everything between an address and an authenticated session:
//! transport selection, the greeting, the EHLO exchange, the optional
//! STARTTLS upgrade with a second EHLO over TLS, and the SASL exchange.
//! It asks for transport requests (connect this socket, upgrade that one)
//! alongside the usual reads and writes, so a caller on any runtime
//! answers them with its own sockets and inherits the ordering. The std
//! client runs it through its own pump, each request answered by the
//! matching `NetHost` method.
//!
//! ## Serving
//!
//! [`server`] holds the other side: a command parser, a reply writer
//! and `SmtpServerSession`, one state machine for SMTP submission and
//! LMTP. It is fed the bytes the caller reads and yields the bytes to
//! write next to the decisions only the caller can take (credentials,
//! sender, recipients, message, TLS upgrade), authenticating through
//! the server side of io-sasl.
//!
//! ## Conventions
//!
//! The crate is unconditionally no_std; alloc is always required,
//! std only under the std feature. Public items carry the bare
//! Smtp domain prefix (SMTP is not versioned). Errors are written by
//! hand and read "SMTP operation failed: detail"; one wrapping another
//! error prints its own level only and returns that error as its source.
//! A command with no failure of its own fails with
//! [`send::SmtpCommandError`], which names it; the others declare their
//! own error. The client error forwards the error of each command,
//! transparent.
//! RFC wire tokens (mechanism names, capability keywords) keep their
//! exact spelling.

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
pub mod coroutine;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod message;
#[cfg(feature = "pim")]
#[cfg_attr(docsrs, doc(cfg(feature = "pim")))]
pub mod pim;
pub mod rfc1870;
pub mod rfc3207;
pub mod rfc3461;
pub mod rfc3463;
pub mod rfc4954;
pub mod rfc5321;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc7628;
#[cfg(all(feature = "client", feature = "scram"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "client", feature = "scram"))))]
pub mod rfc7677;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod sasl;
#[cfg(any(feature = "client", feature = "server"))]
mod scan;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod send;
#[cfg(feature = "server")]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub mod server;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod session;
pub(crate) mod utils;
