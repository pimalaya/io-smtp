//! # SIZE capability
//!
//! The SIZE EHLO capability (RFC 1870), the largest message the server
//! accepts.

use core::{error::Error, fmt, num::ParseIntError};

use alloc::{
    borrow::{Cow, ToOwned},
    string::String,
};

/// The EHLO keyword of message size declaration.
pub const SIZE: &str = "SIZE";

/// The failure of [`SmtpSizeCapability::parse`].
#[derive(Debug)]
pub enum SmtpSizeCapabilityError {
    /// The capability line does not start with the SIZE keyword.
    InvalidKey(Cow<'static, str>),
    /// The SIZE value is not a valid integer.
    InvalidValue(ParseIntError, String),
}

impl fmt::Display for SmtpSizeCapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(key) => write!(f, "Invalid capability: expected SIZE, got {key}"),
            Self::InvalidValue(_, value) => write!(f, "Invalid capability SIZE value `{value}`"),
        }
    }
}

impl Error for SmtpSizeCapabilityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidValue(err, _) => Some(err),
            _ => None,
        }
    }
}

/// The largest message the server accepts, in octets.
///
/// `0` means no declared limit (RFC 1870 §5).
///
/// ```
/// use io_smtp::rfc1870::size::SmtpSizeCapability;
///
/// let cap = SmtpSizeCapability::parse("SIZE 52428800").unwrap();
/// assert_eq!(cap.0, 52428800);
///
/// let cap = SmtpSizeCapability::parse("SIZE").unwrap();
/// assert_eq!(cap.0, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmtpSizeCapability(pub u64);

impl SmtpSizeCapability {
    /// Parses a SIZE capability line, `"SIZE 52428800"` or a bare `"SIZE"`.
    pub fn parse(s: &str) -> Result<Self, SmtpSizeCapabilityError> {
        let mut parts = s.split_ascii_whitespace();

        match parts.next() {
            Some(key) if key.eq_ignore_ascii_case(SIZE) => {}
            Some(key) => return Err(SmtpSizeCapabilityError::InvalidKey(key.to_owned().into())),
            None => return Err(SmtpSizeCapabilityError::InvalidKey("nothing".into())),
        }

        let size = parts.next().unwrap_or("0");

        match size.parse::<u64>() {
            Ok(size) => Ok(Self(size)),
            Err(err) => {
                let size = size.to_owned();
                Err(SmtpSizeCapabilityError::InvalidValue(err, size))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::rfc1870::size::{SmtpSizeCapability, SmtpSizeCapabilityError};

    /// The SIZE capability: its limit, none when bare or zero, an error otherwise.
    #[test]
    fn size_capability_reads_the_server_limit() {
        assert_eq!(
            SmtpSizeCapability::parse("SIZE 52428800").unwrap().0,
            52428800
        );
        assert_eq!(SmtpSizeCapability::parse("size").unwrap().0, 0);
        assert!(matches!(
            SmtpSizeCapability::parse("AUTH PLAIN"),
            Err(SmtpSizeCapabilityError::InvalidKey(key)) if key == "AUTH"
        ));
        assert!(matches!(
            SmtpSizeCapability::parse(""),
            Err(SmtpSizeCapabilityError::InvalidKey(_))
        ));
        assert!(matches!(
            SmtpSizeCapability::parse("SIZE -1"),
            Err(SmtpSizeCapabilityError::InvalidValue(_, value)) if value == "-1"
        ));
    }
}
