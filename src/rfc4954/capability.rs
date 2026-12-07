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
