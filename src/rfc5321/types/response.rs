//! SMTP response (RFC 5321 §4.2).
//!
//! A complete reply, one code and one or more text lines, as parsed
//! from the wire.

use alloc::{string::String, vec::Vec};

use bounded_static_derive::ToStatic;
use chumsky::prelude::*;

use crate::rfc5321::types::{reply_code::SmtpReplyCode, text::SmtpText, vec1::SmtpVec1};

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

    /// Parses a response from raw bytes.
    ///
    /// A well-formed response is read by hand, the parser combinators
    /// costing more than the rest of a command. Any other input goes to
    /// the parser combinators, whose errors tell what is wrong.
    pub fn parse<'a>(buf: &'a [u8]) -> Result<SmtpResponse<'a>, Vec<Rich<'a, u8>>> {
        if let Some(response) = parse_well_formed(buf) {
            return Ok(response);
        }

        parsers::response().parse(buf).into_result()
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

/// Reads the response `buf` holds, `None` when [`parsers::response`]
/// would refuse it.
///
/// It takes the same grammar, code and text bytes as the parser and builds
/// the same response: the code of the last line, and one text per line,
/// empty when absent.
fn parse_well_formed(buf: &[u8]) -> Option<SmtpResponse<'_>> {
    let mut lines = Vec::new();
    let mut rest = buf;

    loop {
        let [
            class @ b'2'..=b'5',
            subject @ b'0'..=b'9',
            detail @ b'0'..=b'9',
            after @ ..,
        ] = rest
        else {
            return None;
        };

        let (last, after) = match after {
            [b'-', after @ ..] => (false, after),
            [b' ', after @ ..] => (true, after),
            [b'\r', ..] => (true, after),
            _ => return None,
        };

        let is_text = |b: &u8| matches!(*b, 0x09 | 0x20..=0x7e | 0x80..=0xff);
        let len = after.iter().position(|b| !is_text(b));
        let (text, after) = after.split_at(len.unwrap_or(after.len()));
        rest = after.strip_prefix(b"\r\n")?;
        lines.push(SmtpText(String::from_utf8_lossy(text)));

        if last {
            if !rest.is_empty() {
                return None;
            }

            let code = SmtpReplyCode {
                class: class - b'0',
                subject: subject - b'0',
                detail: detail - b'0',
            };

            let lines = SmtpVec1::unvalidated(lines);
            return Some(SmtpResponse::new_multiline(code, lines));
        }
    }
}

pub(crate) mod parsers {
    //! Chumsky parser for the SMTP response.

    use alloc::{borrow::Cow, vec::Vec};

    use chumsky::prelude::*;

    use crate::{
        rfc5321::types::{
            reply_code::parsers::reply_code as reply_code_parser,
            response::SmtpResponse,
            text::{SmtpText, parsers::text as text_parser},
            vec1::SmtpVec1,
        },
        utils::parsers::{Extra, crlf, sp},
    };

    /// SMTP response parser.
    ///
    /// ```abnf
    /// Replies        = *( Reply-line ) Final-Reply
    /// Reply-line     = Reply-code "-" [ textstring ] CRLF
    /// Final-Reply    = Reply-code [ SP [ textstring ] ] CRLF
    /// Reply-code     = %x32-35 %x30-35 %x30-39
    /// ```
    pub(crate) fn response<'a>() -> impl Parser<'a, &'a [u8], SmtpResponse<'a>, Extra<'a>> + Clone {
        // NOTE: continuation: code '-' [text] CRLF
        let cont = reply_code_parser()
            .then_ignore(just(b'-'))
            .then(text_parser().or_not())
            .then_ignore(crlf());
        // NOTE: final: code [SP [text]] CRLF
        let last = reply_code_parser()
            .then(sp().ignore_then(text_parser().or_not()).or_not())
            .map(|(code, text)| (code, text.flatten()))
            .then_ignore(crlf());

        cont.repeated()
            .collect::<Vec<_>>()
            .then(last)
            .map(|(conts, (code, last_text))| {
                let mut lines: Vec<SmtpText> = conts
                    .into_iter()
                    .map(|(_, t)| t.unwrap_or(SmtpText(Cow::Borrowed(""))))
                    .collect();
                lines.push(last_text.unwrap_or(SmtpText(Cow::Borrowed(""))));
                let lines = SmtpVec1::unvalidated(lines);
                SmtpResponse::new_multiline(code, lines)
            })
            .labelled("SMTP response")
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use chumsky::Parser;

    use crate::rfc5321::types::response::{parse_well_formed, parsers};

    /// The hand-written reader and the parser agree on every input one byte
    /// away from a reply: each byte replaced by every value, every value
    /// inserted before each byte and at the end, and each truncation.
    #[test]
    fn well_formed_path_matches_the_parser() {
        let replies: [&[u8]; 6] = [
            b"250 2.0.0 Ok\r\n",
            b"354\r\n",
            b"421 \r\n",
            b"220-a\tb\xc3\xa9\r\n220-\r\n220 c\r\n",
            b"599-x\r\n500\r\n",
            b"250-~\r\n250 \x80\xff\r\n",
        ];

        let check = |input: &[u8]| {
            let expected = parsers::response().parse(input).into_result().ok();
            let actual = parse_well_formed(input);
            assert_eq!(actual, expected, "input {}", input.escape_ascii());
        };

        for reply in replies {
            assert!(parse_well_formed(reply).is_some());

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
