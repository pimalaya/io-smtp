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

/// Decodes an `ENVID` or `ORCPT` value, [`None`] if neither xtext nor UTF-8.
pub fn xtext_decode(s: &str) -> Option<String> {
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

    String::from_utf8(out).ok()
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
