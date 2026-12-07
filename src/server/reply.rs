//! Server-side reply writer (RFC 5321 section 4.2, RFC 3463).
//!
//! A reply is a code, an optional enhanced status code and one or more
//! text lines, written as `250-first`, `250-second`, `250 last`. The
//! enhanced code prefixes the text of every line.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::fmt::Write;

use crate::{
    rfc3463::enhanced_status_code::SmtpEnhancedStatusCode, rfc5321::reply_code::SmtpReplyCode,
};

/// A reply a server sends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerReply {
    /// The reply code.
    pub code: SmtpReplyCode,
    /// The enhanced status code, written only when the session
    /// advertises ENHANCEDSTATUSCODES.
    pub enhanced: Option<SmtpEnhancedStatusCode>,
    /// The text lines, at least one being written.
    pub lines: Vec<String>,
}

impl SmtpServerReply {
    /// Builds a one-line reply.
    pub fn new(
        code: SmtpReplyCode,
        enhanced: Option<SmtpEnhancedStatusCode>,
        text: impl ToString,
    ) -> Self {
        Self {
            code,
            enhanced,
            lines: vec![text.to_string()],
        }
    }

    /// Builds a reply from a numeric code, an optional enhanced code as
    /// `(class, subject, detail)` and a text, `None` when either code is
    /// out of range.
    pub fn from_codes(
        code: u16,
        enhanced: Option<(u8, u16, u16)>,
        text: impl ToString,
    ) -> Option<Self> {
        let code = smtp_reply_code(code)?;
        let enhanced = match enhanced {
            Some((class, subject, detail)) => {
                Some(SmtpEnhancedStatusCode::new(class, subject, detail)?)
            }
            None => None,
        };

        Some(Self::new(code, enhanced, text))
    }

    /// Appends a text line.
    #[must_use]
    pub fn with_line(mut self, text: impl ToString) -> Self {
        self.lines.push(text.to_string());
        self
    }

    /// Whether the code is a positive completion (2xx).
    pub fn is_positive(&self) -> bool {
        self.code.is_positive_completion()
    }

    /// Appends the wire form to `out`, with or without the enhanced
    /// status code. CR and LF inside a text line become spaces.
    pub fn encode(&self, enhanced: bool, out: &mut Vec<u8>) {
        let empty = [String::new()];
        let lines = if self.lines.is_empty() {
            &empty[..]
        } else {
            &self.lines[..]
        };

        let mut buf = String::new();

        for (i, line) in lines.iter().enumerate() {
            let sep = if i + 1 == lines.len() { ' ' } else { '-' };
            let _ = write!(buf, "{}{sep}", self.code.code());

            if enhanced && let Some(status) = self.enhanced {
                let _ = write!(buf, "{status}");

                if !line.is_empty() {
                    buf.push(' ');
                }
            }

            buf.extend(line.chars().map(|c| match c {
                '\r' | '\n' => ' ',
                c => c,
            }));

            if buf.ends_with(' ') && line.is_empty() {
                buf.pop();
            }

            buf.push_str("\r\n");
        }

        out.extend_from_slice(buf.as_bytes());
    }

    /// Returns the wire form, with or without the enhanced status code.
    pub fn to_bytes(&self, enhanced: bool) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(enhanced, &mut out);
        out
    }
}

/// Builds a reply code from its numeric form.
pub fn smtp_reply_code(code: u16) -> Option<SmtpReplyCode> {
    if !(200..600).contains(&code) {
        return None;
    }

    Some(SmtpReplyCode {
        class: (code / 100) as u8,
        subject: (code / 10 % 10) as u8,
        detail: (code % 10) as u8,
    })
}
