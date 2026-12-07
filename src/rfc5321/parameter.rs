//! # ESMTP parameter (RFC 5321 §4.1.2)
//!
//! The keyword and optional value pair appended to MAIL FROM and
//! RCPT TO commands by SMTP extensions.

use core::fmt;

use alloc::borrow::Cow;

use bounded_static_derive::ToStatic;

use crate::rfc5321::syntax_error::SmtpSyntaxError;

/// An ESMTP parameter (keyword[=value]).
///
/// ```abnf
/// esmtp-param    = esmtp-keyword ["=" esmtp-value]
/// esmtp-keyword  = (ALPHA / DIGIT) *(ALPHA / DIGIT / "-")
/// esmtp-value    = 1*(%d33-60 / %d62-126)
/// ```
///
/// Non-ASCII characters count as esmtp-value (RFC 6531 §3.3).
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-4.1.2>
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpParameter<'a> {
    pub(crate) keyword: Cow<'a, str>,
    pub(crate) value: Option<Cow<'a, str>>,
}

impl<'a> SmtpParameter<'a> {
    /// Builds the parameter from its keyword and its optional value.
    pub fn new(keyword: &'a str, value: Option<&'a str>) -> Result<Self, SmtpSyntaxError> {
        let esmtp_keyword = keyword
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && keyword.bytes().next().is_some_and(|b| b != b'-');

        if !esmtp_keyword {
            return Err(SmtpSyntaxError::ParameterKeyword);
        }

        let esmtp_value = |b: u8| matches!(b, b'!'..=b'<' | b'>'..=b'~' | 0x80..=0xff);

        if value.is_some_and(|v| v.is_empty() || !v.bytes().all(esmtp_value)) {
            return Err(SmtpSyntaxError::ParameterValue);
        }

        Ok(Self {
            keyword: Cow::Borrowed(keyword),
            value: value.map(Cow::Borrowed),
        })
    }

    /// The parameter keyword.
    pub fn keyword(&self) -> &str {
        &self.keyword
    }

    /// The optional parameter value.
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }
}

impl fmt::Display for SmtpParameter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.value {
            Some(value) => write!(f, "{}={}", self.keyword, value),
            None => write!(f, "{}", self.keyword),
        }
    }
}
