//! # SMTP text string (RFC 5321 §4.2)
//!
//! The human-readable text following the reply code on a response
//! line.

use core::fmt;

use alloc::borrow::Cow;
#[cfg(feature = "client")]
use alloc::borrow::ToOwned;

use bounded_static_derive::ToStatic;

use crate::rfc5321::syntax_error::SmtpSyntaxError;

/// A human-readable text string used in SMTP responses.
///
/// ```abnf
/// textstring     = 1*(%d09 / %d32-126)
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpText<'a>(pub(crate) Cow<'a, str>);

/// Validates a text string, non-ASCII characters included since any text
/// must be acceptable (RFC 5321 §4.2): no line break, so it cannot smuggle
/// a second reply line.
impl<'a> TryFrom<&'a str> for SmtpText<'a> {
    type Error = SmtpSyntaxError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        let text = |b: u8| matches!(b, 0x09 | 0x20..=0x7e | 0x80..=0xff);

        if !s.is_empty() && s.bytes().all(text) {
            Ok(Self(Cow::Borrowed(s)))
        } else {
            Err(SmtpSyntaxError::Text)
        }
    }
}

#[cfg(feature = "client")]
impl<'a> SmtpText<'a> {
    /// Splits the first line of a greeting or of an EHLO response
    /// into the name the server gives itself and the text after it.
    pub(crate) fn split_identity(self) -> (Self, Option<Self>) {
        let (identity, text) = match self.0 {
            Cow::Borrowed(line) => match line.split_once(' ') {
                Some((identity, text)) => (Cow::Borrowed(identity), Cow::Borrowed(text)),
                None => return (Self(Cow::Borrowed(line)), None),
            },
            Cow::Owned(line) => match line.split_once(' ') {
                Some((identity, text)) => {
                    (Cow::Owned(identity.to_owned()), Cow::Owned(text.to_owned()))
                }
                None => return (Self(Cow::Owned(line)), None),
            },
        };

        let text = Some(Self(text)).filter(|text| !text.0.is_empty());
        (Self(identity), text)
    }
}

impl fmt::Display for SmtpText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0.as_ref())
    }
}

impl<'a> From<SmtpText<'a>> for Cow<'a, str> {
    fn from(text: SmtpText<'a>) -> Self {
        text.0
    }
}

impl AsRef<str> for SmtpText<'_> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}
