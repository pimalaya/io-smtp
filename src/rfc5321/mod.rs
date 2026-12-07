//! # RFC 5321: Simple Mail Transfer Protocol
//!
//! Each coroutine module runs one exchange: a command and its reply, or
//! the server greeting. A command taking arguments has a type serialising
//! it to wire bytes; a bare one is written as a literal.
//!
//! The wire-format types shared by several commands each get their own
//! module: reply codes, responses, paths, mailboxes, domains, parameters.

pub mod address_literal;
pub mod atom;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod data;
pub mod domain;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod ehlo;
pub mod ehlo_domain;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod greeting;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod helo;
pub mod local_part;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod mail;
pub mod mailbox;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod noop;
pub mod parameter;
pub mod path;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod quit;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod raw;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rcpt;
pub mod reply_code;
pub mod response;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rset;
pub mod string;
pub mod syntax_error;
pub mod text;
pub mod vec1;
