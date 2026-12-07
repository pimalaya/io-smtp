//! # SMTP atom (RFC 5321 §4.1.2)
//!
//! The bare unquoted string production used by local parts and ESMTP
//! parameter keywords.

use core::{fmt, ops::Deref};

use alloc::borrow::Cow;

use bounded_static_derive::ToStatic;

use crate::rfc5321::syntax_error::SmtpSyntaxError;

/// An SMTP atom.
///
/// ```abnf
/// Atom           = 1*atext
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd, Hash, ToStatic)]
pub struct SmtpAtom<'a>(pub(crate) Cow<'a, str>);

/// Validates an atom: one or more ASCII atext (RFC 5322 §3.2.3).
impl<'a> TryFrom<&'a str> for SmtpAtom<'a> {
    type Error = SmtpSyntaxError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        let atext = |b: &u8| match b {
            b if b.is_ascii_alphanumeric() => true,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' => true,
            b'+' | b'-' | b'/' | b'=' | b'?' | b'^' | b'_' => true,
            b'`' | b'{' | b'|' | b'}' | b'~' => true,
            _ => false,
        };

        if !s.is_empty() && s.bytes().all(|b| atext(&b)) {
            Ok(Self(Cow::Borrowed(s)))
        } else {
            Err(SmtpSyntaxError::Atom)
        }
    }
}

impl fmt::Display for SmtpAtom<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<'a> Deref for SmtpAtom<'a> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}
