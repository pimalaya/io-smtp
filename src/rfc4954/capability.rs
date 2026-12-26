//! # AUTH capability
//!
//! The AUTH EHLO capability (RFC 4954 §4), the SASL mechanisms the server
//! offers.

use core::{error::Error, fmt};

use alloc::vec::Vec;

use io_sasl::mechanism::SaslMechanism;

/// The EHLO keyword of SMTP authentication.
pub const AUTH: &str = "AUTH";

/// The failure of [`SmtpAuthCapability::parse`].
#[derive(Debug)]
pub struct SmtpAuthCapabilityError;

impl fmt::Display for SmtpAuthCapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid AUTH capability string")
    }
}

impl Error for SmtpAuthCapabilityError {}

/// The SASL mechanisms offered, borrowed from the AUTH capability line.
///
/// ```
/// use io_sasl::mechanism::SaslMechanism;
/// use io_smtp::rfc4954::capability::SmtpAuthCapability;
///
/// let cap = SmtpAuthCapability::parse("AUTH LOGIN plain CRAM-MD5").unwrap();
///
/// assert!(cap.has("PLAIN"));
/// assert!(cap.has("CRAM-MD5"));
///
/// let available = cap.available_mechanisms();
/// assert_eq!(available, [SaslMechanism::Plain, SaslMechanism::Login]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpAuthCapability<'a>(Vec<&'a str>);

impl<'a> SmtpAuthCapability<'a> {
    /// Parses an AUTH capability line, such as `"AUTH PLAIN LOGIN"`.
    pub fn parse(s: &'a str) -> Result<Self, SmtpAuthCapabilityError> {
        let mut parts = s.split_ascii_whitespace();

        match parts.next() {
            Some(kw) if kw.eq_ignore_ascii_case(AUTH) => {}
            _ => return Err(SmtpAuthCapabilityError),
        }

        Ok(SmtpAuthCapability(parts.collect()))
    }

    /// Whether the mechanism is offered, compared case-insensitively.
    pub fn has(&self, mechanism: &str) -> bool {
        self.0.iter().any(|m| m.eq_ignore_ascii_case(mechanism))
    }

    /// The mechanism names offered.
    pub fn mechanisms(&self) -> impl Iterator<Item = &str> {
        self.0.iter().copied()
    }

    /// The offered mechanisms this build frames, by preference, LOGIN last.
    pub fn available_mechanisms(&self) -> Vec<SaslMechanism> {
        let preferred = [
            #[cfg(feature = "scram")]
            SaslMechanism::ScramSha256,
            SaslMechanism::Plain,
            SaslMechanism::OAuthBearer,
            SaslMechanism::XOAuth2,
            SaslMechanism::Anonymous,
            SaslMechanism::Login,
        ];

        preferred
            .into_iter()
            .filter(|mechanism| self.has(mechanism.as_str()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::rfc4954::capability::*;
    use io_sasl::mechanism::SaslMechanism;

    #[test]
    fn available_mechanisms_are_ordered_and_framed_only() {
        let line = "AUTH LOGIN xoauth2 CRAM-MD5 PLAIN SCRAM-SHA-256 OAUTHBEARER GSSAPI";
        let cap = SmtpAuthCapability::parse(line).unwrap();

        let expected = vec![
            #[cfg(feature = "scram")]
            SaslMechanism::ScramSha256,
            SaslMechanism::Plain,
            SaslMechanism::OAuthBearer,
            SaslMechanism::XOAuth2,
            SaslMechanism::Login,
        ];

        assert_eq!(cap.available_mechanisms(), expected);
        assert_eq!(cap.mechanisms().count(), 7);
    }

    #[test]
    fn an_empty_auth_line_offers_nothing() {
        let cap = SmtpAuthCapability::parse("AUTH").unwrap();
        assert!(cap.available_mechanisms().is_empty());
    }

    #[test]
    fn another_capability_line_is_refused() {
        assert!(SmtpAuthCapability::parse("SIZE 1000").is_err());
        assert!(SmtpAuthCapability::parse("").is_err());
    }
}
