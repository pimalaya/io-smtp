//! # SMTP domain (RFC 5321 §4.1.2)
//!
//! The dotted hostname production used by greetings, hello commands
//! and mailbox addresses.

use core::fmt;

use alloc::borrow::Cow;

use bounded_static_derive::ToStatic;

use crate::rfc5321::syntax_error::SmtpSyntaxError;

/// A domain name (hostname).
#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd, Hash, ToStatic)]
pub struct SmtpDomain<'a>(Cow<'a, str>);

/// Validates a domain the client sends, where non-ASCII characters
/// count as Let-dig (RFC 6531 §3.3).
impl<'a> TryFrom<&'a str> for SmtpDomain<'a> {
    type Error = SmtpSyntaxError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        let let_dig = |b: &u8| b.is_ascii_alphanumeric() || !b.is_ascii();

        let sub_domain = |label: &str| {
            let bytes = label.as_bytes();

            bytes.first().is_some_and(let_dig)
                && bytes.last().is_some_and(let_dig)
                && bytes.iter().all(|b| let_dig(b) || *b == b'-')
        };

        if s.split('.').all(sub_domain) {
            Ok(Self(Cow::Borrowed(s)))
        } else {
            Err(SmtpSyntaxError::Domain)
        }
    }
}

impl fmt::Display for SmtpDomain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<'a> From<SmtpDomain<'a>> for Cow<'a, str> {
    fn from(domain: SmtpDomain<'a>) -> Self {
        domain.0
    }
}

impl AsRef<str> for SmtpDomain<'_> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}
