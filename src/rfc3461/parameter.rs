//! # DSN parameters
//!
//! The DSN parameters of MAIL FROM (`RET`, `ENVID`) and RCPT TO (`NOTIFY`,
//! `ORCPT`), values xtext-encoded.
//!
//! # Example
//!
//! The parameters of MAIL FROM and RCPT TO, as `smtp_mail`, `smtp_rcpt` and
//! the options of `smtp_message_send` take them:
//!
//! ```
//! use io_smtp::{
//!     rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet},
//!     rfc5321::parameter::SmtpParameter,
//! };
//!
//! let ret = SmtpDsnRet::Hdrs.into_parameter();
//! let envid = SmtpParameter::envid("abc 123").unwrap();
//! assert_eq!(ret.to_string(), "RET=HDRS");
//! assert_eq!(envid.to_string(), "ENVID=abc+20123");
//!
//! let notify = SmtpDsnNotify::SUCCESS | SmtpDsnNotify::FAILURE;
//! let notify = notify.into_parameter();
//! assert_eq!(notify.to_string(), "NOTIFY=SUCCESS,FAILURE");
//! ```

use core::ops::BitOr;

use alloc::{borrow::Cow, string::String, vec::Vec};

use crate::rfc5321::{parameter::SmtpParameter, syntax_error::SmtpSyntaxError};

/// How much of the message a DSN returns, the `RET` parameter of MAIL FROM.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc3461#section-4.3>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpDsnRet {
    /// The whole message.
    Full,
    /// Its headers only.
    Hdrs,
}

impl SmtpDsnRet {
    /// The `RET=FULL` or `RET=HDRS` parameter.
    pub fn into_parameter(self) -> SmtpParameter<'static> {
        let value = match self {
            Self::Full => "FULL",
            Self::Hdrs => "HDRS",
        };
        SmtpParameter {
            keyword: Cow::Borrowed("RET"),
            value: Some(Cow::Borrowed(value)),
        }
    }
}

/// The conditions of a DSN, the `NOTIFY` parameter of RCPT TO.
///
/// Flags combine (`SUCCESS | FAILURE`), but `NEVER` stands alone.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc3461#section-4.1>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmtpDsnNotify(u8);

impl SmtpDsnNotify {
    /// No DSN for this recipient.
    pub const NEVER: Self = Self(0);
    /// A DSN on delivery.
    pub const SUCCESS: Self = Self(1);
    /// A DSN on failure.
    pub const FAILURE: Self = Self(2);
    /// A DSN on delay.
    pub const DELAY: Self = Self(4);

    /// Combines two flags.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether this is `NEVER`.
    pub const fn is_never(self) -> bool {
        self.0 == 0
    }

    /// Whether every condition of `other` is set; `NEVER` is never contained.
    pub const fn contains(self, other: Self) -> bool {
        other.0 != 0 && self.0 & other.0 == other.0
    }

    /// The `NOTIFY=...` parameter.
    pub fn into_parameter(self) -> SmtpParameter<'static> {
        let value = if self.0 == 0 {
            Cow::Borrowed("NEVER")
        } else {
            let mut parts: Vec<&str> = Vec::new();
            if self.0 & 1 != 0 {
                parts.push("SUCCESS");
            }
            if self.0 & 2 != 0 {
                parts.push("FAILURE");
            }
            if self.0 & 4 != 0 {
                parts.push("DELAY");
            }
            Cow::Owned(parts.join(","))
        };
        SmtpParameter {
            keyword: Cow::Borrowed("NOTIFY"),
            value: Some(value),
        }
    }
}

impl BitOr for SmtpDsnNotify {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// The DSN parameters, given as is and sent xtext-encoded.
///
/// A value holds printable US-ASCII only, at least one character.
impl SmtpParameter<'static> {
    /// The `ENVID` parameter of MAIL FROM, an opaque id the DSN carries back.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc3461#section-4.4>
    pub fn envid(id: impl AsRef<str>) -> Result<SmtpParameter<'static>, SmtpSyntaxError> {
        let mut value = String::new();
        xtext(id.as_ref(), &mut value)?;

        Ok(SmtpParameter {
            keyword: Cow::Borrowed("ENVID"),
            value: Some(Cow::Owned(value)),
        })
    }

    /// The `ORCPT=rfc822;<address>` parameter of RCPT TO.
    ///
    /// The recipient before any aliasing or forwarding.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc3461#section-4.2>
    pub fn orcpt_rfc822(
        address: impl AsRef<str>,
    ) -> Result<SmtpParameter<'static>, SmtpSyntaxError> {
        let mut value = String::from("rfc822;");
        xtext(address.as_ref(), &mut value)?;

        Ok(SmtpParameter {
            keyword: Cow::Borrowed("ORCPT"),
            value: Some(Cow::Owned(value)),
        })
    }
}

/// Decodes an `ENVID` or `ORCPT` value, [`None`] if neither xtext nor UTF-8,
/// or holding a control character, which would start a line of its own in
/// the notification or the header the value is written to.
#[cfg(any(feature = "server", test))]
pub(crate) fn xtext_decode(s: &str) -> Option<String> {
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };

    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                let hi = hex(*bytes.get(i + 1)?)?;
                let lo = hex(*bytes.get(i + 2)?)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'=' => return None,
            b @ b'!'..=b'~' => {
                out.push(b);
                i += 1;
            }
            _ => return None,
        }
    }

    let decoded = String::from_utf8(out).ok()?;
    (!decoded.contains(char::is_control)).then_some(decoded)
}

/// Appends the xtext encoding of a printable US-ASCII string.
///
/// ```abnf
/// xtext = *( xchar / hexchar )
/// xchar = any ASCII CHAR between "!" (33) and "~" (126) inclusive,
///         except for "+" and "=".
/// hexchar = "+" 2(%x30-39 / %x41-46)
/// ```
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc3461#section-4>
fn xtext(s: &str, out: &mut String) -> Result<(), SmtpSyntaxError> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    if s.is_empty() {
        return Err(SmtpSyntaxError::ParameterValue);
    }

    for b in s.bytes() {
        match b {
            b' ' | b'+' | b'=' => {
                out.push('+');
                out.push(HEX[usize::from(b >> 4)] as char);
                out.push(HEX[usize::from(b & 0xf)] as char);
            }
            b'!'..=b'~' => out.push(b as char),
            _ => return Err(SmtpSyntaxError::ParameterValue),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::{
        rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet, xtext_decode},
        rfc5321::{parameter::SmtpParameter, syntax_error::SmtpSyntaxError},
    };

    /// DSN parameters print as RFC 3461 spells them.
    #[test]
    fn dsn_parameters_print_as_rfc3461_spells_them() {
        assert_eq!(SmtpDsnRet::Full.into_parameter().to_string(), "RET=FULL");
        assert_eq!(
            SmtpDsnNotify::NEVER.into_parameter().to_string(),
            "NOTIFY=NEVER"
        );
        let all = SmtpDsnNotify::DELAY.or(SmtpDsnNotify::SUCCESS);
        assert_eq!(
            all.or(SmtpDsnNotify::FAILURE).into_parameter().to_string(),
            "NOTIFY=SUCCESS,FAILURE,DELAY"
        );
        assert!(all.contains(SmtpDsnNotify::DELAY) && !all.contains(SmtpDsnNotify::FAILURE));
    }

    #[test]
    fn envid_is_xtext_encoded() {
        let cases = [
            ("abc123", "ENVID=abc123"),
            ("a b", "ENVID=a+20b"),
            ("a+b=c", "ENVID=a+2Bb+3Dc"),
        ];

        for (id, wire) in cases {
            assert_eq!(SmtpParameter::envid(id).unwrap().to_string(), wire);
        }
    }

    #[test]
    fn orcpt_is_xtext_encoded() {
        let parameter = SmtpParameter::orcpt_rfc822("a+b@example.org").unwrap();
        assert_eq!(parameter.to_string(), "ORCPT=rfc822;a+2Bb@example.org");
    }

    #[test]
    fn xtext_is_decoded() {
        assert_eq!(xtext_decode("a+2Bb+3Dc+20d").as_deref(), Some("a+b=c d"));
        assert_eq!(xtext_decode("QQ314159").as_deref(), Some("QQ314159"));

        for s in ["a+0D+0ABcc:+20b@x", "a+0Ab", "a+00", "a+7F", "a+C2+85"] {
            assert_eq!(xtext_decode(s), None, "{s:?}");
        }

        for s in ["a+2", "a+2b", "a=b", "a b", "+C3+28"] {
            assert_eq!(xtext_decode(s), None, "{s:?}");
        }
    }

    #[test]
    fn unprintable_value_is_refused() {
        for s in ["", "a\rb", "a\nb", "a\0b", "a\tb", "a\x7fb", "é"] {
            let err = SmtpParameter::envid(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::ParameterValue, "{s:?}");

            let err = SmtpParameter::orcpt_rfc822(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::ParameterValue, "{s:?}");
        }
    }
}
