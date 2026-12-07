#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-smtp
//!
//! I/O-free SMTP: client coroutines, an SMTP and LMTP server session, and an
//! io-pim backend. Nothing here opens a socket: each exchange asks its host
//! for reads and writes, so the caller owns the streams and needs no runtime.
//!
//! ## Features
//!
//! The wire-format types (reply codes, enhanced status codes, paths,
//! parameters, capabilities) build in every configuration. `client` (default)
//! adds the client coroutines and traits, `server` the server side, `pim` the
//! io-pim backend, `scram` (default) the SCRAM-SHA-256 mechanism.
//!
//! `url` reads a transport from a URL. `connect` adds the connect options every
//! runtime shares (pimalaya-stream's TLS and proxy options, std but no
//! runtime), `std` (default) the blocking client on pimalaya-stream's
//! `NetHost`.
//!
//! There is no TLS feature: the application enables the provider on its own
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and feature
//! unification hands it to the std client. Without one, TLS fails.
//!
//! ## The coroutine contract
//!
//! A client coroutine is an `async fn` taking a vocabulary token
//! ([`io_free::io::Io`]) and a stream handle ([`io_free::net::Handle`]). Each
//! request it awaits suspends it till its host answers, through a
//! [`io_free::pump::Pump`]; reads land in the host's bounded buffers.
//!
//! Most coroutines send through [`send::smtp_command_send`], one command and
//! its reply, and only read the reply code. Each coroutine module compiles an
//! example of the pump loop, which [`client::std::SmtpClientStd`] runs once
//! for blocking streams.
//!
//! ## Layout
//!
//! One module per RFC. [`rfc5321`] is the SMTP core: the greeting, EHLO,
//! HELO, MAIL, RCPT, DATA, NOOP, RSET, QUIT and raw coroutines, beside the
//! wire-format types, one module per type (no `types` catch-all, no `utils`:
//! a helper lives beside its user).
//!
//! The extensions follow: [`rfc1870`] (SIZE), [`rfc3207`] (STARTTLS),
//! [`rfc3461`] (DSN), [`rfc3463`] (enhanced status codes), [`rfc4954`] (AUTH).
//! [`rfc7628`] (OAUTHBEARER) and [`rfc7677`] (SCRAM-SHA-256) carry more than
//! SASL framing; [`sasl`] holds PLAIN, LOGIN, ANONYMOUS and XOAUTH2.
//!
//! The crate root holds what spans RFCs: [`coroutine`] (the SMTP vocabulary),
//! [`send`] (one command), [`message`] (one whole message) and [`session`]
//! (opening a session, with its error and transport table as submodules).
//!
//! [`client`] holds the client traits; its error, the connect options
//! (`connect`) and the std client (`std`) are submodules, so a tokio or smol
//! client only adds its own pump. [`pim`] holds the backend; its session,
//! credentials and submission are submodules.
//!
//! ## Opening a session
//!
//! [`session::smtp_session_open`] covers everything between an address and an
//! authenticated session: transport, greeting, EHLO, STARTTLS and a second
//! EHLO, then SASL. It asks for connects and TLS upgrades beside reads and
//! writes, so any runtime answers them with its own sockets.
//!
//! ## Serving
//!
//! [`server`] holds the other side: a command parser, a reply writer, and
//! `SmtpServerSession`, an SMTP or LMTP session on io-free asking its host for
//! the stream and for what only the host decides (credentials, sender,
//! recipients, message). AUTH runs on io-sasl's server side.
//!
//! ## Conventions
//!
//! no_std with alloc, std only behind `std`. Public items carry the bare
//! `Smtp` prefix (SMTP has no version), RFC tokens keep their wire spelling.
//! The behaviour rules live in cairn/spec/, the history in cairn/log/.
//!
//! Errors are written by hand and read "SMTP operation failed: detail"; one
//! wrapping another prints its own level and returns the other as its source.
//! A command with no failure of its own fails with [`send::SmtpCommandError`],
//! which names it. The client error forwards each command error as is.

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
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
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod send;
#[cfg(feature = "server")]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub mod server;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod session;
