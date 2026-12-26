//! # AUTH continuation data
//!
//! The base64 lines of an AUTH exchange (RFC 4954 §4): the client's data
//! lines and the server's challenges.

use core::{error::Error, fmt};

use alloc::{boxed::Box, vec::Vec};

use base64_codec::codec::Base64Codec;
use secrecy::{ExposeSecret, SecretBox};

/// The failure of [`SmtpAuthData::parse`].
#[derive(Debug)]
pub enum SmtpAuthDataError {
    /// The input carries no terminating CRLF yet.
    Incomplete,
    /// A byte outside the base64 alphabet, or data after the padding.
    Base64,
}

impl fmt::Display for SmtpAuthDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("Parse SMTP auth data error: incomplete input"),
            Self::Base64 => f.write_str("Parse SMTP auth data error: invalid base64"),
        }
    }
}

impl Error for SmtpAuthDataError {}

/// The failure of [`parse_challenge`].
#[derive(Clone, Debug)]
pub enum SmtpAuthChallengeError {
    /// A byte outside the base64 alphabet, or data after the padding.
    Base64,
}

impl fmt::Display for SmtpAuthChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base64 => f.write_str("Parse SMTP auth challenge error: invalid base64"),
        }
    }
}

impl Error for SmtpAuthChallengeError {}

/// A client line of an AUTH exchange, holding the raw bytes, not the base64.
#[derive(Debug)]
pub enum SmtpAuthData {
    /// The next response of the mechanism.
    Continue(SecretBox<[u8]>),
    /// Cancels the exchange, a single `*` on the wire.
    Cancel,
}

impl SmtpAuthData {
    /// Builds a [`SmtpAuthData::Continue`].
    pub fn r#continue(data: impl Into<Box<[u8]>>) -> Self {
        Self::Continue(SecretBox::new(data.into()))
    }

    /// Whether `buf` holds a whole line.
    pub fn is_complete(buf: &[u8]) -> bool {
        buf.ends_with(b"\r\n")
    }

    /// Parses a line, its CRLF included.
    pub fn parse(input: &[u8]) -> Result<SmtpAuthData, SmtpAuthDataError> {
        if !input.ends_with(b"\r\n") {
            return Err(SmtpAuthDataError::Incomplete);
        }

        let line = &input[..input.len() - 2];
        if line == b"*" {
            return Ok(SmtpAuthData::Cancel);
        }

        let mut decoded = Vec::new();

        if !Base64Codec::default().decode_vec(line, &mut decoded) {
            return Err(SmtpAuthDataError::Base64);
        }

        Ok(SmtpAuthData::r#continue(decoded.into_boxed_slice()))
    }
}

impl From<SmtpAuthData> for Vec<u8> {
    fn from(data: SmtpAuthData) -> Vec<u8> {
        let mut buf = Vec::new();

        match data {
            SmtpAuthData::Continue(secret) => {
                Base64Codec::default().encode_vec(secret.expose_secret(), &mut buf);
            }
            SmtpAuthData::Cancel => buf.push(b'*'),
        }

        buf.extend_from_slice(b"\r\n");
        buf
    }
}

/// Decodes the payload of a 334 challenge, or of a final 235 (RFC 4954 §4).
///
/// Empty when the mechanism expects no message. Decodes leniently: missing
/// padding, non-zero trailing bits and blanks pass.
pub fn parse_challenge(text: &str) -> Result<Vec<u8>, SmtpAuthChallengeError> {
    let mut decoded = Vec::new();

    match Base64Codec::default().decode_vec(text.as_bytes(), &mut decoded) {
        true => Ok(decoded),
        false => Err(SmtpAuthChallengeError::Base64),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::rfc4954::auth_data::*;
    use secrecy::ExposeSecret;

    #[test]
    fn challenge_decodes_leniently() {
        assert_eq!(parse_challenge("").unwrap(), b"");
        assert_eq!(parse_challenge("VXNlcm5hbWU6").unwrap(), b"Username:");
        assert_eq!(parse_challenge(" VXNlcm5hbWU ").unwrap(), b"Username");

        assert!(matches!(
            parse_challenge("dTo=dTpw"),
            Err(SmtpAuthChallengeError::Base64)
        ));
    }

    #[test]
    fn data_round_trips() {
        let bytes: Vec<u8> = SmtpAuthData::r#continue(*b"\0alice\0secret").into();
        assert_eq!(bytes, b"AGFsaWNlAHNlY3JldA==\r\n");

        let SmtpAuthData::Continue(data) = SmtpAuthData::parse(&bytes).unwrap() else {
            panic!("expected SmtpAuthData::Continue");
        };
        assert_eq!(data.expose_secret(), b"\0alice\0secret");

        let cancel: Vec<u8> = SmtpAuthData::Cancel.into();
        assert!(matches!(
            SmtpAuthData::parse(&cancel),
            Ok(SmtpAuthData::Cancel)
        ));
    }

    #[test]
    fn data_without_its_line_end_or_not_base64_is_refused() {
        assert!(!SmtpAuthData::is_complete(b"AGFs"));
        assert!(SmtpAuthData::is_complete(b"AGFs\r\n"));
        assert!(matches!(
            SmtpAuthData::parse(b"AGFs"),
            Err(SmtpAuthDataError::Incomplete)
        ));
        assert!(matches!(
            SmtpAuthData::parse(b"!!\r\n"),
            Err(SmtpAuthDataError::Base64)
        ));
    }
}
