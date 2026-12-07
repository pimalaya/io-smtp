//! # SMTP mailbox (RFC 5321 §4.1.2)
//!
//! A full email address: a local part, an at sign and a domain or
//! address literal.

use core::fmt;

use bounded_static_derive::ToStatic;

use crate::rfc5321::{
    ehlo_domain::SmtpEhloDomain, local_part::SmtpLocalPart, syntax_error::SmtpSyntaxError,
};

/// A full email address: local-part@domain.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpMailbox<'a> {
    /// The local part (before @)
    pub local_part: SmtpLocalPart<'a>,
    /// The domain (after @)
    pub domain: SmtpEhloDomain<'a>,
}

/// Parses an address in wire form, such as `alice@example.org`.
impl<'a> TryFrom<&'a str> for SmtpMailbox<'a> {
    type Error = SmtpSyntaxError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        let Some((local_part, rest)) = SmtpLocalPart::split(s) else {
            return Err(SmtpSyntaxError::LocalPart);
        };

        let Some(domain) = rest.strip_prefix('@') else {
            return Err(if rest.is_empty() {
                SmtpSyntaxError::Mailbox
            } else {
                SmtpSyntaxError::LocalPart
            });
        };

        let domain = domain.try_into()?;

        Ok(Self { local_part, domain })
    }
}

impl fmt::Display for SmtpMailbox<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}@{}", self.local_part, self.domain)
    }
}
