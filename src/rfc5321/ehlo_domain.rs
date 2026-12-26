//! # SMTP EHLO domain (RFC 5321 §4.1.1.1)
//!
//! The client identity sent in EHLO and HELO commands: either a
//! domain name or an address literal.

use core::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use bounded_static_derive::ToStatic;

use crate::rfc5321::{
    address_literal::SmtpAddressLiteral, domain::SmtpDomain, syntax_error::SmtpSyntaxError,
};

/// The client identity in EHLO and HELO.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub enum SmtpEhloDomain<'a> {
    /// A domain name
    SmtpDomain(SmtpDomain<'a>),
    /// An address literal (IPv4, IPv6, or general)
    SmtpAddressLiteral(SmtpAddressLiteral<'a>),
}

/// Parses an address literal when bracketed, a domain otherwise.
impl<'a> TryFrom<&'a str> for SmtpEhloDomain<'a> {
    type Error = SmtpSyntaxError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        if s.starts_with('[') {
            s.try_into().map(Self::SmtpAddressLiteral)
        } else {
            s.try_into().map(Self::SmtpDomain)
        }
    }
}

impl fmt::Display for SmtpEhloDomain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::SmtpDomain(domain) => write!(f, "{domain}"),
            Self::SmtpAddressLiteral(addr) => write!(f, "{addr}"),
        }
    }
}

impl<'a> From<SmtpDomain<'a>> for SmtpEhloDomain<'a> {
    fn from(domain: SmtpDomain<'a>) -> Self {
        Self::SmtpDomain(domain)
    }
}

impl<'a> From<SmtpAddressLiteral<'a>> for SmtpEhloDomain<'a> {
    fn from(addr: SmtpAddressLiteral<'a>) -> Self {
        Self::SmtpAddressLiteral(addr)
    }
}

impl From<Ipv4Addr> for SmtpEhloDomain<'_> {
    fn from(v4: Ipv4Addr) -> Self {
        Self::SmtpAddressLiteral(v4.into())
    }
}

impl From<Ipv6Addr> for SmtpEhloDomain<'_> {
    fn from(v6: Ipv6Addr) -> Self {
        Self::SmtpAddressLiteral(v6.into())
    }
}

#[cfg(test)]
mod tests {
    use core::net::{Ipv4Addr, Ipv6Addr};

    use alloc::string::{String, ToString};

    use bounded_static::{IntoBoundedStatic, ToBoundedStatic};

    use crate::rfc5321::{
        address_literal::{SmtpAddressLiteral, SmtpGeneralAddressLiteral},
        domain::SmtpDomain,
        ehlo_domain::SmtpEhloDomain,
        syntax_error::SmtpSyntaxError,
    };

    /// An address prints as the EHLO literal of RFC 5321 §4.1.3.
    ///
    /// The argument outlives the address it came from.
    #[test]
    fn ehlo_arguments_from_addresses_print_as_literals() {
        let v4 = SmtpEhloDomain::from(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(v4.to_string(), "[192.0.2.1]");
        let v6 = SmtpEhloDomain::from("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6.to_string(), "[IPv6:2001:db8::1]");
        let named = SmtpEhloDomain::from(SmtpDomain::try_from("client.example").unwrap());
        assert_eq!(named.to_string(), "client.example");

        let owned = {
            let source = String::from("[x-tag:opaque]");
            let literal = SmtpAddressLiteral::try_from(source.as_str()).unwrap();
            assert_eq!(literal.to_static(), literal.clone().into_static());
            SmtpEhloDomain::from(literal.into_static())
        };
        assert_eq!(owned.to_string(), "[x-tag:opaque]");

        for literal in ["[192.0.2.1]", "[IPv6:2001:db8::1]"] {
            let parsed = SmtpAddressLiteral::try_from(literal).unwrap();
            assert_eq!(parsed.to_static().to_string(), literal);
            assert_eq!(parsed.into_static().to_string(), literal);
        }
    }

    #[test]
    fn ehlo_address_literal_crlf() {
        let err = SmtpGeneralAddressLiteral::new("tag", "x]\r\nMAIL FROM:<>").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::AddressLiteral);

        let err = SmtpEhloDomain::try_from("[tag:x]\r\nMAIL FROM:<>]").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::AddressLiteral);
    }
}
