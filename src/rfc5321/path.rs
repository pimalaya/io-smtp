//! # SMTP paths (RFC 5321 §4.1.1.2 and §4.1.1.3)
//!
//! The mailboxes declared by MAIL FROM (the reverse path, possibly null)
//! and by RCPT TO (the forward path).

use core::fmt;

use bounded_static_derive::ToStatic;

use crate::rfc5321::mailbox::SmtpMailbox;

/// The reverse path for MAIL FROM (can be null <>).
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic, Default)]
pub enum SmtpReversePath<'a> {
    /// Null reverse path (<>)
    #[default]
    Null,
    /// A mailbox address
    SmtpMailbox(SmtpMailbox<'a>),
}

impl fmt::Display for SmtpReversePath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            SmtpReversePath::Null => write!(f, "<>"),
            SmtpReversePath::SmtpMailbox(mailbox) => write!(f, "<{mailbox}>"),
        }
    }
}

impl<'a> From<SmtpMailbox<'a>> for SmtpReversePath<'a> {
    fn from(mailbox: SmtpMailbox<'a>) -> Self {
        SmtpReversePath::SmtpMailbox(mailbox)
    }
}

/// The forward path for RCPT TO.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpForwardPath<'a>(pub SmtpMailbox<'a>);

impl fmt::Display for SmtpForwardPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "<{}>", self.0)
    }
}

impl<'a> From<SmtpMailbox<'a>> for SmtpForwardPath<'a> {
    fn from(mailbox: SmtpMailbox<'a>) -> Self {
        SmtpForwardPath(mailbox)
    }
}
