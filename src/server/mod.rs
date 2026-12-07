//! # SMTP and LMTP server
//!
//! The server side, in three layers usable on their own: [`command`] parses a
//! command line, [`reply`] writes a reply, and [`session`] runs a whole SMTP
//! or LMTP session as an io-free coroutine.
//!
//! AUTH runs on io-sasl's server side (PLAIN, LOGIN), the host checking the
//! credentials. No socket, no TLS, no storage: the crate stays no_std.

pub mod command;
pub mod reply;
pub mod session;
