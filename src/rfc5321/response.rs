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
    /// A text byte (HT, 0x20 to 0x7E, 0x80 and up) or the line's CRLF.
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
    /// Returns true if `buf` holds a complete response.
    ///
    /// Its last CRLF line is `ddd SP`, or the code alone, which clients must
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
    /// Text bytes from 0x80 pass, decoded as lossy UTF-8 (RFC 5321 §4.2). The
    /// code is the last line's.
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

/// Bytes as one line of printable ASCII: a peer cannot split or forge a log.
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
    use alloc::{string::ToString, vec::Vec};

    use crate::rfc5321::{
        reply_code::SmtpReplyCode,
        response::{
            SmtpResponse, SmtpResponseExpected, SmtpResponseParseError, escape_byte_string,
        },
    };

    /// A peer cannot split or forge a trace line.
    #[test]
    fn escaped_bytes_print_as_one_line_of_ascii() {
        let every: Vec<u8> = (0..=255).collect();
        let escaped = escape_byte_string(&every);
        assert!(escaped.bytes().all(|b| b.is_ascii_graphic() || b == b' '));

        let escaped = escape_byte_string(b"250 ok\r\n\t\"\\\x00\x0b\x7f\xff");
        assert_eq!(escaped, r#"250 ok\r\n\t\"\\\x00\x0b\x7f\xff"#);
    }

    #[test]
    fn response_is_complete_single_line() {
        assert!(SmtpResponse::is_complete(b"250 Ok\r\n"));
        assert!(!SmtpResponse::is_complete(b"250 Ok"));
        assert!(!SmtpResponse::is_complete(b"250 Ok\n"));
    }

    #[test]
    fn response_is_complete_multiline() {
        assert!(!SmtpResponse::is_complete(b"250-Ok\r\n"));
        assert!(SmtpResponse::is_complete(b"250-Ok\r\n250 Done\r\n"));
    }

    #[test]
    fn response_parse_single_line() {
        let r = SmtpResponse::parse(b"250 Ok\r\n").unwrap();
        assert_eq!(r.code, SmtpReplyCode::OK);
        assert_eq!(r.text().as_ref(), "Ok");
    }

    #[test]
    fn response_parse_single_line_no_text() {
        let r = SmtpResponse::parse(b"250 \r\n").unwrap();
        assert_eq!(r.code, SmtpReplyCode::OK);
    }

    /// The code alone, without its space, is a whole reply (RFC 5321 §4.2.1).
    #[test]
    fn response_bare_code() {
        for buf in [b"250\r\n".as_slice(), b"250-First line\r\n250\r\n"] {
            assert!(SmtpResponse::is_complete(buf));

            let r = SmtpResponse::parse(buf).unwrap();
            assert_eq!(r.code, SmtpReplyCode::OK);
            assert_eq!(r.lines.as_ref().last().unwrap().as_ref(), "");
        }

        assert!(!SmtpResponse::is_complete(b"250-First line\r\n250"));
    }

    /// Any text must be acceptable (RFC 5321 4.2), UTF-8 included.
    #[test]
    fn response_parse_non_ascii_text() {
        let r = SmtpResponse::parse("550 5.7.1 Größe überschritten\r\n".as_bytes()).unwrap();
        assert_eq!(r.code.code(), 550);
        assert_eq!(r.text().as_ref(), "5.7.1 Größe überschritten");

        let r = SmtpResponse::parse(b"550 caf\xe9\r\n").unwrap();
        assert_eq!(r.text().as_ref(), "caf\u{fffd}");
    }

    #[test]
    fn response_parse_multiline() {
        let buf = b"250-First line\r\n250-Second line\r\n250 Final line\r\n";
        let r = SmtpResponse::parse(buf).unwrap();
        assert_eq!(r.code, SmtpReplyCode::OK);
        assert_eq!(r.text().as_ref(), "First line");
        assert_eq!(r.lines.as_ref().len(), 3);
    }

    #[test]
    fn response_parse_auth_continue() {
        let r = SmtpResponse::parse(b"334 dXNlcm5hbWU6\r\n").unwrap();
        assert_eq!(r.code, SmtpReplyCode::AUTH_CONTINUE);
        assert_eq!(r.text().as_ref(), "dXNlcm5hbWU6");
    }

    #[test]
    fn response_parse_enhanced_status_code() {
        let r = SmtpResponse::parse(b"250 2.0.0 Ok: queued\r\n").unwrap();
        assert_eq!(r.code, SmtpReplyCode::OK);
        assert_eq!(r.text().as_ref(), "2.0.0 Ok: queued");
    }

    #[test]
    fn response_parse_auth_rejected() {
        let r = SmtpResponse::parse(b"535 5.7.8 Authentication credentials invalid\r\n").unwrap();
        assert!(r.code.is_permanent_negative());
        assert_eq!(r.code.code(), 535);
    }

    /// A reply takes its last line's code, and every text whole.
    ///
    /// A tab and the bytes from 0x80 are kept too.
    #[test]
    fn response_parse_takes_the_last_code_and_every_text() {
        let r = SmtpResponse::parse(b"599-x\r\n500\r\n").unwrap();
        assert_eq!(r.code.code(), 500);

        let r = SmtpResponse::parse(b"220-a\tb\xc3\xa9\r\n220-\r\n220 c\r\n").unwrap();
        let lines: Vec<&str> = r.lines.as_ref().iter().map(AsRef::as_ref).collect();
        assert_eq!(lines, ["a\tb\u{e9}", "", "c"]);

        let r = SmtpResponse::parse(b"250-~\r\n250 \x80\xff\r\n").unwrap();
        assert_eq!(r.message(), "~ \u{fffd}\u{fffd}");
    }

    /// Where a malformed reply breaks, and what the grammar takes there.
    fn parse_error(buf: &[u8]) -> (usize, SmtpResponseExpected, Option<u8>) {
        let err = SmtpResponse::parse(buf).unwrap_err();
        (err.offset, err.expected, err.found)
    }

    /// A reply code is three digits, the first one 2 to 5, on every line.
    #[test]
    fn response_parse_error_names_the_reply_code() {
        use SmtpResponseExpected::ReplyCode;

        assert_eq!(parse_error(b""), (0, ReplyCode, None));
        assert_eq!(parse_error(b"150 ok\r\n"), (0, ReplyCode, Some(b'1')));
        assert_eq!(parse_error(b"2x0 ok\r\n"), (1, ReplyCode, Some(b'x')));
        assert_eq!(parse_error(b"25 ok\r\n"), (2, ReplyCode, Some(b' ')));
        assert_eq!(
            parse_error(b"999 not a reply code\r\n"),
            (0, ReplyCode, Some(b'9'))
        );
        assert_eq!(parse_error(b"250-a\r\n"), (7, ReplyCode, None));
        assert_eq!(
            parse_error(b"250-a\r\n25x b\r\n"),
            (9, ReplyCode, Some(b'x'))
        );
    }

    /// A hyphen continues a reply, a space or CRLF ends it.
    #[test]
    fn response_parse_error_names_the_separator() {
        use SmtpResponseExpected::Separator;

        assert_eq!(parse_error(b"250"), (3, Separator, None));
        assert_eq!(parse_error(b"250x\r\n"), (3, Separator, Some(b'x')));
        assert_eq!(parse_error(b"250\t\r\n"), (3, Separator, Some(b'\t')));
        assert_eq!(parse_error(b"250-a\r\n250\n"), (10, Separator, Some(b'\n')));
    }

    /// Text holds HT, 0x20 to 0x7E and bytes from 0x80, up to its CRLF.
    #[test]
    fn response_parse_error_names_the_text() {
        use SmtpResponseExpected::Text;

        assert_eq!(parse_error(b"250 a\x00b\r\n"), (5, Text, Some(0)));
        assert_eq!(parse_error(b"250 ok\n"), (6, Text, Some(b'\n')));
        assert_eq!(parse_error(b"250 ok\x7f\r\n"), (6, Text, Some(0x7f)));
        assert_eq!(parse_error(b"250 ok"), (6, Text, None));
        assert_eq!(
            parse_error(b"250-a\nb\r\n250 c\r\n"),
            (5, Text, Some(b'\n'))
        );
    }

    /// A CR is the start of the CRLF ending the line, never text.
    #[test]
    fn response_parse_error_names_the_crlf() {
        use SmtpResponseExpected::Crlf;

        assert_eq!(parse_error(b"250 ok\r"), (7, Crlf, None));
        assert_eq!(parse_error(b"250 ok\rx\r\n"), (7, Crlf, Some(b'x')));
        assert_eq!(parse_error(b"250\r\r\n"), (4, Crlf, Some(b'\r')));
    }

    /// Nothing follows the last line, not even another reply.
    #[test]
    fn response_parse_error_names_trailing_bytes() {
        use SmtpResponseExpected::End;

        assert_eq!(parse_error(b"250 ok\r\nx"), (8, End, Some(b'x')));
        assert_eq!(parse_error(b"250 a\r\n250 b\r\n"), (7, End, Some(b'2')));
        assert_eq!(parse_error(b"250\r\n\r\n"), (5, End, Some(b'\r')));
    }

    /// The error says what the grammar takes, where, and what came instead.
    ///
    /// The peer's bytes come escaped, so they cannot break the printed line.
    #[test]
    fn response_parse_error_wording() {
        let wording = |buf: &[u8]| SmtpResponse::parse(buf).unwrap_err().to_string();

        assert_eq!(
            wording(b"2x0 ok\r\n"),
            "Parse SMTP response error: expected a reply code digit at byte 1, found \"x\""
        );
        assert_eq!(
            wording(b"250x\r\n"),
            "Parse SMTP response error: expected '-', ' ' or CRLF at byte 3, found \"x\""
        );
        assert_eq!(
            wording(b"250 ok\n"),
            "Parse SMTP response error: expected a text byte or CRLF at byte 6, found \"\\n\""
        );
        assert_eq!(
            wording(b"250 ok\r"),
            "Parse SMTP response error: expected LF after CR at byte 7, found end of input"
        );
        assert_eq!(
            wording(b"250 ok\r\n\xff"),
            "Parse SMTP response error: expected end of input at byte 8, found \"\\xff\""
        );
    }

    /// One byte away from a reply, the parser reads it or points at the input.
    ///
    /// Each byte replaced by every value, every value inserted before each byte
    /// and at the end, each truncation: the error names a byte, or the end.
    #[test]
    fn response_parse_error_points_at_the_input() {
        let replies: [&[u8]; 6] = [
            b"250 2.0.0 Ok\r\n",
            b"354\r\n",
            b"421 \r\n",
            b"220-a\tb\xc3\xa9\r\n220-\r\n220 c\r\n",
            b"599-x\r\n500\r\n",
            b"250-~\r\n250 \x80\xff\r\n",
        ];

        let check = |input: &[u8]| {
            let Err(err) = SmtpResponse::parse(input) else {
                assert!(SmtpResponse::is_complete(input), "{}", input.escape_ascii());
                return;
            };

            let SmtpResponseParseError { offset, found, .. } = err;
            assert!(offset <= input.len(), "{}", input.escape_ascii());
            assert_eq!(found, input.get(offset).copied());
        };

        for reply in replies {
            assert!(SmtpResponse::parse(reply).is_ok());

            for at in 0..=reply.len() {
                check(&reply[..at]);

                for byte in 0..=u8::MAX {
                    let mut input = Vec::from(reply);
                    input.insert(at, byte);
                    check(&input);

                    if at < reply.len() {
                        let mut input = Vec::from(reply);
                        input[at] = byte;
                        check(&input);
                    }
                }
            }
        }
    }
}
