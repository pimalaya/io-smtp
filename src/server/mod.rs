//! # I/O-free SMTP and LMTP server side
//!
//! Three layers, each usable on its own:
//!
//! - [`command`] parses one command line into a
//!   [`command::SmtpServerCommand`];
//! - [`reply`] writes a [`reply::SmtpServerReply`], multiline and with
//!   an optional enhanced status code;
//! - [`session`] holds [`session::SmtpServerSession`], whose `serve` runs
//!   a whole SMTP submission or LMTP session as an io-free coroutine,
//!   asking its host for reads, writes, the TLS upgrade and the decisions
//!   (credentials, sender, recipients, message).
//!
//! Authentication runs through the server side of io-sasl (PLAIN and
//! LOGIN), the host checking the credentials. The crate stays no_std:
//! no socket, no TLS, no storage.

pub mod command;
pub mod reply;
pub mod session;
