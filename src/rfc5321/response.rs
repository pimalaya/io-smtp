//! # SMTP response (RFC 5321 §4.2)
//!
//! A complete reply, one code and one or more text lines, as parsed
//! from the wire.

use core::{error::Error, fmt};

use alloc::{format, string::String, vec::Vec};

use bounded_static_derive::ToStatic;

use crate::rfc5321::{reply_code::SmtpReplyCode, text::SmtpText, vec1::SmtpVec1};

/// Why bytes are not an SMTP response: the first byte off the grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmtpResponseParseError {
    /// Where that byte sits in the input.
    pub offset: usize,
    /// What the grammar takes there.
    pub expected: SmtpResponseExpected,
    /// The byte found there, none at the end of the input.
    pub found: Option<u8>,
}

impl fmt::Display for SmtpResponseParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let expected = match self.expected {
            SmtpResponseExpected::ReplyCode => "a reply code digit",
            SmtpResponseExpected::Separator => "'-', ' ' or CRLF",
            SmtpResponseExpected::Text => "a text byte or CRLF",
            SmtpResponseExpected::Crlf => "LF after CR",
            SmtpResponseExpected::End => "end of input",
        };

        let found = match self.found {
            Some(byte) => format!("\"{}\"", escape_byte_string([byte])),
            None => String::from("end of input"),
        };

        let offset = self.offset;
        write!(f, "Parse SMTP response error: expected {expected} ")?;
        write!(f, "at byte {offset}, found {found}")
    }
}

impl Error for SmtpResponseParseError {}

/// What the response grammar takes where parsing stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpResponseExpected {
    /// A digit of the reply code, the first one 2 to 5.
    ReplyCode,
    /// The hyphen continuing the reply, the space or CRLF ending it.
    Separator,
    /// A text byte (HT, 0x20 to 0x7E, 0x80 and up) or the CRLF ending
    /// the line.
    Text,
    /// The LF completing a CRLF.
    Crlf,
    /// Nothing past the last line.
    End,
}

/// A complete SMTP response (possibly multi-line).
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpResponse<'a> {
    /// The 3-digit reply code
    pub code: SmtpReplyCode,
    /// One or more response lines
    pub lines: SmtpVec1<SmtpText<'a>>,
}

impl SmtpResponse<'_> {
    /// Returns true if `buf` contains a complete SMTP response.
    ///
    /// A response is complete when the last CRLF-terminated line has
    /// `ddd SP` (not `ddd -`), or is the code alone, which clients must
    /// accept (RFC 5321 §4.2.1).
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-4.2.1>
    pub fn is_complete(buf: &[u8]) -> bool {
        if !buf.ends_with(b"\r\n") {
            return false;
        }

        let body = &buf[..buf.len() - 2];
        let line_start = body
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|p| p + 1)
            .unwrap_or(0);

        let last_line = &body[line_start..];
        last_line.len() == 3 || last_line.get(3) == Some(&b' ')
    }

    /// Parses a response from raw bytes, consuming the whole input.
    ///
    /// ```abnf
    /// Replies     = *( Reply-code "-" [ textstring ] CRLF ) Final-Reply
    /// Final-Reply = Reply-code [ SP [ textstring ] ] CRLF
    /// Reply-code  = %x32-35 %x30-39 %x30-39
    /// ```
    ///
    /// Text bytes from 0x80 are taken too, decoded as UTF-8 with
    /// replacement characters (RFC 5321 §4.2). The code is the last line's.
    pub fn parse<'a>(buf: &'a [u8]) -> Result<SmtpResponse<'a>, SmtpResponseParseError> {
        let fail = |offset: usize, expected| SmtpResponseParseError {
            offset,
            expected,
            found: buf.get(offset).copied(),
        };

        let mut lines = Vec::new();
        let mut at = 0;

        loop {
            let mut digits = [0; 3];

            for (i, digit) in digits.iter_mut().enumerate() {
                let first = if i == 0 { b'2' } else { b'0' };
                let last = if i == 0 { b'5' } else { b'9' };

                match buf.get(at + i) {
                    Some(byte) if (first..=last).contains(byte) => *digit = byte - b'0',
                    _ => return Err(fail(at + i, SmtpResponseExpected::ReplyCode)),
                }
            }

            at += 3;

            let last = match buf.get(at) {
                Some(b'-') => {
                    at += 1;
                    false
                }
                Some(b' ') => {
                    at += 1;
                    true
                }
                Some(b'\r') => true,
                _ => return Err(fail(at, SmtpResponseExpected::Separator)),
            };

            let is_text = |b: &u8| matches!(*b, 0x09 | 0x20..=0x7e | 0x80..=0xff);
            let len = buf[at..].iter().position(|b| !is_text(b));
            let text = &buf[at..at + len.unwrap_or(buf.len() - at)];
            at += text.len();

            if buf.get(at) != Some(&b'\r') {
                return Err(fail(at, SmtpResponseExpected::Text));
            }

            if buf.get(at + 1) != Some(&b'\n') {
                return Err(fail(at + 1, SmtpResponseExpected::Crlf));
            }

            at += 2;
            lines.push(SmtpText(String::from_utf8_lossy(text)));

            if last {
                if at < buf.len() {
                    return Err(fail(at, SmtpResponseExpected::End));
                }

                let [class, subject, detail] = digits;
                let code = SmtpReplyCode {
                    class,
                    subject,
                    detail,
                };

                let lines = SmtpVec1::unvalidated(lines);
                return Ok(SmtpResponse::new_multiline(code, lines));
            }
        }
    }

    /// Creates a new single-line response.
    pub fn new<'a>(code: SmtpReplyCode, text: SmtpText<'a>) -> SmtpResponse<'a> {
        SmtpResponse {
            code,
            lines: SmtpVec1::from(text),
        }
    }

    /// Creates a new multi-line response.
    pub fn new_multiline<'a>(
        code: SmtpReplyCode,
        lines: SmtpVec1<SmtpText<'a>>,
    ) -> SmtpResponse<'a> {
        SmtpResponse { code, lines }
    }

    /// Returns true if this is a success response.
    pub fn is_success(&self) -> bool {
        self.code.is_success()
    }

    /// Returns true if this is an error response.
    pub fn is_error(&self) -> bool {
        self.code.is_error()
    }

    /// Returns the first (or only) line of text.
    pub fn text(&self) -> &SmtpText<'_> {
        &self.lines.as_ref()[0]
    }

    /// Returns every line of text, joined by a space.
    pub fn message(&self) -> String {
        let lines = self.lines.as_ref().iter().map(AsRef::as_ref);
        let lines: Vec<&str> = lines.filter(|line| !line.is_empty()).collect();
        lines.join(" ")
    }
}

/// Converts bytes into a ready-to-be-printed form: one line of printable
/// ASCII, so a peer's bytes can neither split nor forge a log line.
pub(crate) fn escape_byte_string(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();

    bytes
        .iter()
        .map(|byte| match byte {
            0x00..=0x08 => format!("\\x{byte:02x}"),
            0x09 => String::from("\\t"),
            0x0A => String::from("\\n"),
            0x0B => format!("\\x{byte:02x}"),
            0x0C => format!("\\x{byte:02x}"),
            0x0D => String::from("\\r"),
            0x0e..=0x1f => format!("\\x{byte:02x}"),
            0x20..=0x21 => format!("{}", *byte as char),
            0x22 => String::from("\\\""),
            0x23..=0x5B => format!("{}", *byte as char),
            0x5C => String::from("\\\\"),
            0x5D..=0x7E => format!("{}", *byte as char),
            0x7f => format!("\\x{byte:02x}"),
            0x80..=0xff => format!("\\x{byte:02x}"),
        })
        .collect::<Vec<String>>()
        .join("")
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::rfc5321::response::escape_byte_string;

    /// Logged peer bytes never carry a raw control or non-ASCII byte, so a
    /// trace line cannot be split or forged by the peer.
    #[test]
    fn escaped_bytes_print_as_one_line_of_ascii() {
        let every: Vec<u8> = (0..=255).collect();
        let escaped = escape_byte_string(&every);
        assert!(escaped.bytes().all(|b| b.is_ascii_graphic() || b == b' '));

        let escaped = escape_byte_string(b"250 ok\r\n\t\"\\\x00\x0b\x7f\xff");
        assert_eq!(escaped, r#"250 ok\r\n\t\"\\\x00\x0b\x7f\xff"#);
    }
}
