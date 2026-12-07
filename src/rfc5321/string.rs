//! # SMTP string (RFC 5321 §4.1.2)
//!
//! The atom or quoted string a command such as NOOP takes as its
//! argument.

use core::fmt;

use alloc::borrow::Cow;

use bounded_static_derive::ToStatic;

use crate::rfc5321::{local_part::SmtpLocalPart, syntax_error::SmtpSyntaxError};

/// A string argument, in wire form.
///
/// ```abnf
/// String         = Atom / Quoted-string
/// ```
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-4.1.2>
#[derive(Clone, Debug, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpString<'a>(Cow<'a, str>);

impl<'a> TryFrom<&'a str> for SmtpString<'a> {
    type Error = SmtpSyntaxError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        // NOTE: a String is a local part whose Dot-string has no dot
        let dotted = !s.starts_with('"') && s.contains('.');

        match SmtpLocalPart::split(s) {
            Some((_, "")) if !dotted => Ok(Self(Cow::Borrowed(s))),
            _ => Err(SmtpSyntaxError::String),
        }
    }
}

impl fmt::Display for SmtpString<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for SmtpString<'_> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}
