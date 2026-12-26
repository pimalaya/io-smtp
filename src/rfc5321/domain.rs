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

/// Validates a domain, non-ASCII bytes counting as Let-dig (RFC 6531 §3.3).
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

#[cfg(test)]
mod tests {
    use crate::rfc5321::{domain::SmtpDomain, syntax_error::SmtpSyntaxError};

    #[test]
    fn domain_parse_simple() {
        let d = SmtpDomain::try_from("example.com").unwrap();
        assert_eq!(d.as_ref(), "example.com");
    }

    #[test]
    fn domain_parse_subdomain() {
        let d = SmtpDomain::try_from("smtp.mail.example.com").unwrap();
        assert_eq!(d.as_ref(), "smtp.mail.example.com");
    }

    #[test]
    fn domain_parse_with_hyphen() {
        let d = SmtpDomain::try_from("smtp-relay.example.com").unwrap();
        assert_eq!(d.as_ref(), "smtp-relay.example.com");
    }

    #[test]
    fn domain_parse_reject_empty() {
        assert_eq!(SmtpDomain::try_from(""), Err(SmtpSyntaxError::Domain));
    }

    /// Non-ASCII characters count as Let-dig (RFC 6531 §3.3).
    #[test]
    fn domain_parse_non_ascii() {
        let d = SmtpDomain::try_from("bücher.example").unwrap();
        assert_eq!(d.as_ref(), "bücher.example");
    }

    #[test]
    fn domain_is_accepted() {
        for s in [
            "x",
            "example.com",
            "smtp-relay.example.com",
            "1.2",
            "bücher.example",
        ] {
            assert_eq!(SmtpDomain::try_from(s).unwrap().as_ref(), s);
        }
    }

    #[test]
    fn other_strings_are_refused() {
        let cases = [
            "",
            ".",
            "example.com.",
            ".example.com",
            "a..b",
            "-a.example",
            "a-.example",
            "a_b.example",
            "a b",
            "a>b",
            "[192.0.2.1]",
            "a\r\nb",
            "a\nb",
            "a\0b",
        ];

        for s in cases {
            let err = SmtpDomain::try_from(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::Domain, "{s:?}");
        }
    }

    #[test]
    fn rcpt_to_domain_crlf() {
        let err = SmtpDomain::try_from("x>\r\nRCPT TO:<eve@evil.example").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::Domain);
    }

    #[test]
    fn helo_domain_crlf() {
        let err = SmtpDomain::try_from("x\r\nMAIL FROM:<>").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::Domain);
    }
}
