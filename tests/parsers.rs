//! Parser regression and correctness tests.
//!
//! Each test feeds raw server bytes into a `::parse()` or `::is_complete()`
//! method, or a value into a `try_from`, and asserts the result. When a
//! user reports a parsing failure, add a test case here so the behaviour is
//! preserved forever.

#![cfg(feature = "client")]

use io_smtp::rfc5321::{
    domain::SmtpDomain,
    ehlo::SmtpEhloResponse,
    greeting::SmtpGreeting,
    reply_code::SmtpReplyCode,
    response::{SmtpResponse, SmtpResponseExpected, SmtpResponseParseError},
    syntax_error::SmtpSyntaxError,
    text::SmtpText,
};

/// Parses `buf` as a reply, then reads it as a greeting.
fn greeting(buf: &[u8]) -> SmtpGreeting<'_> {
    SmtpGreeting::from_response(SmtpResponse::parse(buf).unwrap())
}

/// Parses `buf` as a reply, then reads it as an EHLO response.
fn ehlo_response(buf: &[u8]) -> SmtpEhloResponse<'_> {
    SmtpEhloResponse::from_response(SmtpResponse::parse(buf).unwrap())
}

// NOTE: ReplyCode tests below.

#[test]
fn reply_code_250() {
    let code = SmtpReplyCode::try_from(250).unwrap();
    assert_eq!(code, SmtpReplyCode::OK);
    assert!(code.is_positive_completion());
    assert!(!code.is_error());
}

#[test]
fn reply_code_354() {
    let code = SmtpReplyCode::try_from(354).unwrap();
    assert_eq!(code, SmtpReplyCode::START_MAIL_INPUT);
    assert!(code.is_positive_intermediate());
}

#[test]
fn reply_code_421() {
    let code = SmtpReplyCode::try_from(421).unwrap();
    assert_eq!(code, SmtpReplyCode::SERVICE_NOT_AVAILABLE);
    assert!(code.is_transient_negative());
}

#[test]
fn reply_code_535() {
    let code = SmtpReplyCode::try_from(535).unwrap();
    assert_eq!(code, SmtpReplyCode::AUTH_INVALID);
    assert!(code.is_permanent_negative());
}

#[test]
fn reply_code_235() {
    let code = SmtpReplyCode::try_from(235).unwrap();
    assert_eq!(code, SmtpReplyCode::AUTH_SUCCESSFUL);
    assert_eq!(code.code(), 235);
}

#[test]
fn reply_code_invalid_class() {
    for code in [150, 650, 99, 1000] {
        let err = SmtpReplyCode::try_from(code).unwrap_err();
        assert_eq!(err, SmtpSyntaxError::ReplyCode, "{code}");
    }

    assert_eq!(
        SmtpSyntaxError::ReplyCode.to_string(),
        "Invalid SMTP reply code"
    );
}

// NOTE: Response tests below.

#[test]
fn response_is_complete_single_line() {
    assert!(SmtpResponse::is_complete(b"250 Ok\r\n"));
    assert!(!SmtpResponse::is_complete(b"250 Ok"));
    assert!(!SmtpResponse::is_complete(b"250 Ok\n"));
}

#[test]
fn response_is_complete_multiline() {
    // NOTE: a continuation line alone is not complete
    assert!(!SmtpResponse::is_complete(b"250-Ok\r\n"));
    // NOTE: continuation + final line is complete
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

/// Clients must accept the code alone, without its space (RFC 5321
/// 4.2.1).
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
    // NOTE: some servers prefix text with an enhanced status code (RFC 2034)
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

/// The code of a multi-line reply is its last line's, the lines' text
/// kept whole, a tab and bytes from 0x80 included.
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

/// Where a malformed reply leaves the grammar, and what the grammar takes
/// there.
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

/// The error says what the grammar takes, where, and what came instead,
/// escaped so a peer's bytes cannot break the line it is printed on.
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

/// On every input one byte away from a reply (each byte replaced by every
/// value, every value inserted before each byte and at the end, each
/// truncation), the parser either reads a reply or points at a byte of the
/// input, or at its end, and names it.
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

// NOTE: Greeting tests below.

#[test]
fn greeting_is_complete_single() {
    assert!(SmtpGreeting::is_complete(b"220 smtp.example.com ESMTP\r\n"));
    assert!(!SmtpGreeting::is_complete(b"220 smtp.example.com ESMTP"));
    assert!(!SmtpGreeting::is_complete(b"220-smtp.example.com\r\n")); // NOTE: continuation, not done
}

#[test]
fn greeting_is_complete_multiline() {
    let buf = b"220-smtp.example.com Hello\r\n220 Ready\r\n";
    assert!(SmtpGreeting::is_complete(buf));
}

#[test]
fn greeting_parse_single_line() {
    let g = greeting(b"220 smtp.example.com ESMTP Postfix\r\n");
    assert_eq!(g.domain.as_ref(), "smtp.example.com");
    assert!(g.text.is_some());
    assert_eq!(g.text.as_ref().unwrap().as_ref(), "ESMTP Postfix");
}

#[test]
fn greeting_parse_single_line_no_text() {
    let g = greeting(b"220 mail.example.org\r\n");
    assert_eq!(g.domain.as_ref(), "mail.example.org");
    assert!(g.text.is_none());
}

#[test]
fn greeting_parse_multiline() {
    let buf = b"220-smtp.example.com ESMTP Sendmail\r\n\
                220-We do not relay\r\n\
                220 smtp.example.com\r\n";
    let g = greeting(buf);
    assert_eq!(g.domain.as_ref(), "smtp.example.com");
    // NOTE: text from the first line is retained
    assert!(g.text.is_some());
    assert_eq!(g.text.as_ref().unwrap().as_ref(), "ESMTP Sendmail");
}

#[test]
fn greeting_parse_multiline_no_continuation_text() {
    let buf = b"220-smtp.example.com\r\n220 smtp.example.com\r\n";
    let g = greeting(buf);
    assert_eq!(g.domain.as_ref(), "smtp.example.com");
    assert!(g.text.is_none());
}

#[test]
fn greeting_parse_multiline_bare_last_code() {
    let buf = b"220-smtp.example.com ESMTP\r\n220\r\n";
    assert!(SmtpGreeting::is_complete(buf));

    let g = greeting(buf);
    assert_eq!(g.domain.as_ref(), "smtp.example.com");
}

#[test]
fn ehlo_response_bare_last_code() {
    let buf = b"250-smtp.example.com\r\n250-PIPELINING\r\n250\r\n";
    assert!(SmtpEhloResponse::is_complete(buf));

    let r = ehlo_response(buf);
    assert_eq!(r.capabilities, ["PIPELINING"]);
}

/// The server name is taken as given: an address literal (RFC 5321
/// §4.2), an underscore, a trailing dot.
#[test]
fn greeting_parse_any_server_name() {
    for name in ["[192.0.2.1]", "mail_gw.corp.local", "mail.example.org."] {
        let buf = format!("220-{name} ESMTP\r\n220 ready\r\n");
        let g = greeting(buf.as_bytes());
        assert_eq!(g.domain.as_ref(), name);
        assert_eq!(g.text.unwrap().as_ref(), "ESMTP");
    }
}

#[test]
fn ehlo_response_any_server_name() {
    for name in ["[192.0.2.1]", "mail_gw.corp.local", "mail.example.org."] {
        let buf = format!("250-{name} Hello\r\n250-SIZE 1000\r\n250 8BITMIME\r\n");
        let r = ehlo_response(buf.as_bytes());
        assert_eq!(r.domain.as_ref(), name);
        assert_eq!(r.greet.unwrap().as_ref(), "Hello");
        assert_eq!(r.capabilities, ["SIZE 1000", "8BITMIME"]);
    }
}

/// A greeting and an EHLO response read any reply, whatever its code:
/// the coroutines refuse another code than 220 and 250 (tests/rfc5321.rs,
/// `refused_connection_returns_rejected_error` and
/// `refused_ehlo_returns_rejected_error`).
#[test]
fn greeting_and_ehlo_response_read_any_code() {
    let reply = SmtpResponse::parse(b"554 no service here\r\n").unwrap();
    assert_eq!(reply.code.code(), 554);
    let g = SmtpGreeting::from_response(reply);
    assert_eq!(
        (g.domain.as_ref(), g.text.unwrap().as_ref()),
        ("no", "service here")
    );

    let reply = SmtpResponse::parse(b"550 access denied\r\n").unwrap();
    assert_eq!(reply.code.code(), 550);
    let r = SmtpEhloResponse::from_response(reply);
    assert_eq!(r.domain.as_ref(), "access");
    assert!(r.capabilities.is_empty());
}

// NOTE: Domain tests below.

#[test]
fn domain_parse_simple() {
    let d = SmtpDomain::try_from("example.com").unwrap();
    assert_eq!(d.as_ref(), "example.com");
}

#[test]
fn domain_parse_subdomain() {
    let d = SmtpDomain::try_from("smtp.mail.example.com").unwrap();
    assert_eq!(d.as_ref(), "smtp.mail.example.com");
}

#[test]
fn domain_parse_with_hyphen() {
    let d = SmtpDomain::try_from("smtp-relay.example.com").unwrap();
    assert_eq!(d.as_ref(), "smtp-relay.example.com");
}

#[test]
fn domain_parse_reject_empty() {
    assert_eq!(SmtpDomain::try_from(""), Err(SmtpSyntaxError::Domain));
}

/// Non-ASCII characters count as Let-dig (RFC 6531 §3.3).
#[test]
fn domain_parse_non_ascii() {
    let d = SmtpDomain::try_from("bücher.example").unwrap();
    assert_eq!(d.as_ref(), "bücher.example");
}

// NOTE: EhloResponse tests below.

#[test]
fn ehlo_response_single_line() {
    let r = ehlo_response(b"250 smtp.example.com\r\n");
    assert_eq!(r.domain.as_ref(), "smtp.example.com");
    assert!(r.capabilities.is_empty());
}

#[test]
fn ehlo_response_with_greet() {
    let r = ehlo_response(b"250 smtp.example.com Hello\r\n");
    assert_eq!(r.domain.as_ref(), "smtp.example.com");
    assert!(r.greet.is_some());
    assert!(r.capabilities.is_empty());
}

#[test]
fn ehlo_response_multiline_capabilities() {
    let buf = b"250-smtp.example.com\r\n\
                250-SIZE 52428800\r\n\
                250-8BITMIME\r\n\
                250-PIPELINING\r\n\
                250-STARTTLS\r\n\
                250-AUTH PLAIN LOGIN\r\n\
                250 ENHANCEDSTATUSCODES\r\n";
    let r = ehlo_response(buf);
    assert_eq!(r.domain.as_ref(), "smtp.example.com");
    assert!(r.has_capability("SIZE"));
    assert!(r.has_capability("8BITMIME"));
    assert!(r.has_capability("PIPELINING"));
    assert!(r.has_capability("STARTTLS"));
    assert!(r.has_capability("AUTH"));
    assert!(r.has_capability("ENHANCEDSTATUSCODES"));
    let max_size: Option<u64> = r
        .capabilities
        .iter()
        .find(|c| {
            c.split_ascii_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("SIZE"))
        })
        .and_then(|c| c.split_ascii_whitespace().nth(1))
        .and_then(|v| v.parse().ok());
    assert_eq!(max_size, Some(52428800));
}

#[test]
fn ehlo_response_size_without_value() {
    let buf = b"250-smtp.example.com\r\n250 SIZE\r\n";
    let r = ehlo_response(buf);
    assert!(r.has_capability("SIZE"));
    let max_size: Option<u64> = r
        .capabilities
        .iter()
        .find(|c| {
            c.split_ascii_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("SIZE"))
        })
        .and_then(|c| c.split_ascii_whitespace().nth(1))
        .and_then(|v| v.parse().ok());
    assert_eq!(max_size, None);
}

#[test]
fn ehlo_response_auth_mechanisms() {
    let buf = b"250-smtp.example.com\r\n\
                250 AUTH PLAIN LOGIN SCRAM-SHA-256\r\n";
    let r = ehlo_response(buf);
    let mechs: Vec<&str> = r
        .capabilities
        .iter()
        .find(|c| {
            c.split_ascii_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("AUTH"))
        })
        .map_or(vec![], |c| c.split_ascii_whitespace().skip(1).collect());
    assert!(mechs.contains(&"PLAIN"));
    assert!(mechs.contains(&"LOGIN"));
    assert!(mechs.contains(&"SCRAM-SHA-256"));
}

#[test]
fn ehlo_response_unknown_capability() {
    let buf = b"250-smtp.example.com\r\n250 CHUNKING\r\n";
    let r = ehlo_response(buf);
    assert!(r.has_capability("CHUNKING"));
}

#[test]
fn ehlo_response_smtputf8() {
    let buf = b"250-smtp.example.com\r\n250 SMTPUTF8\r\n";
    let r = ehlo_response(buf);
    assert_eq!(r.capabilities[0].as_ref(), "SMTPUTF8");
}

#[test]
fn ehlo_response_is_complete() {
    // NOTE: incomplete: still a continuation line
    assert!(!SmtpEhloResponse::is_complete(b"250-smtp.example.com\r\n"));
    // NOTE: complete: final line has space not dash
    assert!(SmtpEhloResponse::is_complete(
        b"250-smtp.example.com\r\n250 OK\r\n"
    ));
    // NOTE: single-line with space is complete
    assert!(SmtpEhloResponse::is_complete(b"250 smtp.example.com\r\n"));
}

// NOTE: Real-world server response samples below.

/// Gmail EHLO response (real-world sample).
#[test]
fn real_world_gmail_ehlo() {
    let buf = b"250-smtp.gmail.com at your service, [1.2.3.4]\r\n\
                250-SIZE 35882577\r\n\
                250-8BITMIME\r\n\
                250-STARTTLS\r\n\
                250-ENHANCEDSTATUSCODES\r\n\
                250-PIPELINING\r\n\
                250-CHUNKING\r\n\
                250 SMTPUTF8\r\n";
    let r = ehlo_response(buf);
    assert_eq!(r.domain.as_ref(), "smtp.gmail.com");
    assert!(r.has_capability("STARTTLS"));
    assert!(r.has_capability("SMTPUTF8"));
    let max_size: Option<u64> = r
        .capabilities
        .iter()
        .find(|c| {
            c.split_ascii_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("SIZE"))
        })
        .and_then(|c| c.split_ascii_whitespace().nth(1))
        .and_then(|v| v.parse().ok());
    assert_eq!(max_size, Some(35882577));
}

/// Fastmail EHLO response (real-world sample).
#[test]
fn real_world_fastmail_ehlo() {
    let buf = b"250-smtp.fastmail.com\r\n\
                250-SIZE 52428800\r\n\
                250-8BITMIME\r\n\
                250-PIPELINING\r\n\
                250-STARTTLS\r\n\
                250-ENHANCEDSTATUSCODES\r\n\
                250 AUTH PLAIN\r\n";
    let r = ehlo_response(buf);
    assert!(r.has_capability("AUTH"));
    let mechs: Vec<&str> = r
        .capabilities
        .iter()
        .find(|c| {
            c.split_ascii_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("AUTH"))
        })
        .map_or(vec![], |c| c.split_ascii_whitespace().skip(1).collect());
    assert!(mechs.contains(&"PLAIN"));
}

/// Multi-line 220 greeting as sent by some Sendmail/Postfix configurations.
#[test]
fn real_world_multiline_greeting() {
    let buf = b"220-mail.example.org ESMTP Sendmail 8.17/8.17\r\n\
                220-Ready to receive messages\r\n\
                220 mail.example.org\r\n";
    assert!(SmtpGreeting::is_complete(buf));
    let g = greeting(buf);
    assert_eq!(g.domain.as_ref(), "mail.example.org");
}

/// Stalwart SMTP greeting (real-world sample).
#[test]
fn real_world_stalwart_greeting() {
    let g = greeting(b"220 localhost ESMTP Stalwart Mail Server\r\n");
    assert_eq!(g.domain.as_ref(), "localhost");
    assert_eq!(
        g.text.as_ref().unwrap().as_ref(),
        "ESMTP Stalwart Mail Server"
    );
}

/// Reply text built or parsed by hand never holds a line break, so it
/// cannot smuggle a second reply line.
#[test]
fn text_refuses_line_breaks() {
    for text in ["ok\r\n250 smuggled", "ok\n", "ok\r", "", "ok\x00", "ok\x7f"] {
        assert_eq!(
            SmtpText::try_from(text),
            Err(SmtpSyntaxError::Text),
            "{text:?}"
        );
    }

    let text = SmtpText::try_from("mail.example ready\tagain").unwrap();
    assert_eq!(text.to_string(), "mail.example ready\tagain");
    let text = SmtpText::try_from("Größe überschritten").unwrap();
    assert_eq!(text.to_string(), "Größe überschritten");
}

/// An atom is one or more ASCII atext, nothing else.
#[test]
fn atom_takes_atext_only() {
    use io_smtp::rfc5321::atom::SmtpAtom;

    let atom = SmtpAtom::try_from("a!#$%&'*+-/=?^_`{|}~9").unwrap();
    assert_eq!(atom.to_string(), "a!#$%&'*+-/=?^_`{|}~9");

    for s in ["", "a b", "a.b", "a@b", "\"a\"", "é"] {
        assert_eq!(SmtpAtom::try_from(s), Err(SmtpSyntaxError::Atom), "{s:?}");
    }
}

/// Hand-built greetings and replies print and classify as parsed ones.
#[test]
fn built_greetings_and_replies_match_parsed_ones() {
    let domain = SmtpText::try_from("mx.example").unwrap();
    let text = SmtpText::try_from("ESMTP ready").unwrap();
    let built = SmtpGreeting::new(domain.clone(), Some(text));
    assert_eq!(built.to_string(), "220 mx.example ESMTP ready");
    assert_eq!(greeting(b"220 mx.example ESMTP ready\r\n"), built);
    assert_eq!(
        SmtpGreeting::new(domain.clone(), None).to_string(),
        "220 mx.example"
    );

    let ok = SmtpResponse::new(SmtpReplyCode::OK, domain.clone());
    assert!(ok.is_success() && !ok.is_error());
    assert_eq!(SmtpResponse::parse(b"250 mx.example\r\n").unwrap(), ok);

    let refused = SmtpResponse::new(SmtpReplyCode::SYNTAX_ERROR, domain.clone());
    assert!(refused.is_error() && !refused.is_success());

    let lines = SmtpResponse::parse(b"250-a\r\n250 b\r\n").unwrap().lines;
    let lines: Vec<String> = lines.into_inner().iter().map(ToString::to_string).collect();
    assert_eq!(lines, ["a", "b"]);
}

/// An EHLO argument built from an address prints as the address literal
/// RFC 5321 section 4.1.3 asks, and survives its source.
#[test]
fn ehlo_arguments_from_addresses_print_as_literals() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bounded_static::{IntoBoundedStatic, ToBoundedStatic};
    use io_smtp::rfc5321::{address_literal::SmtpAddressLiteral, ehlo_domain::SmtpEhloDomain};

    let v4 = SmtpEhloDomain::from(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(v4.to_string(), "[192.0.2.1]");
    let v6 = SmtpEhloDomain::from("2001:db8::1".parse::<Ipv6Addr>().unwrap());
    assert_eq!(v6.to_string(), "[IPv6:2001:db8::1]");
    let named = SmtpEhloDomain::from(SmtpDomain::try_from("client.example").unwrap());
    assert_eq!(named.to_string(), "client.example");

    let owned = {
        let source = String::from("[x-tag:opaque]");
        let literal = SmtpAddressLiteral::try_from(source.as_str()).unwrap();
        assert_eq!(literal.to_static(), literal.clone().into_static());
        SmtpEhloDomain::from(literal.into_static())
    };
    assert_eq!(owned.to_string(), "[x-tag:opaque]");

    for literal in ["[192.0.2.1]", "[IPv6:2001:db8::1]"] {
        let parsed = SmtpAddressLiteral::try_from(literal).unwrap();
        assert_eq!(parsed.to_static().to_string(), literal);
        assert_eq!(parsed.into_static().to_string(), literal);
    }
}

/// The SIZE capability: its limit, none when bare or zero, and a clear
/// error for anything else.
#[test]
fn size_capability_reads_the_server_limit() {
    use io_smtp::rfc1870::size::{SmtpSizeCapability, SmtpSizeCapabilityError};

    assert_eq!(
        SmtpSizeCapability::parse("SIZE 52428800").unwrap().0,
        52428800
    );
    assert_eq!(SmtpSizeCapability::parse("size").unwrap().0, 0);
    assert!(matches!(
        SmtpSizeCapability::parse("AUTH PLAIN"),
        Err(SmtpSizeCapabilityError::InvalidKey(key)) if key == "AUTH"
    ));
    assert!(matches!(
        SmtpSizeCapability::parse(""),
        Err(SmtpSizeCapabilityError::InvalidKey(_))
    ));
    assert!(matches!(
        SmtpSizeCapability::parse("SIZE -1"),
        Err(SmtpSizeCapabilityError::InvalidValue(_, value)) if value == "-1"
    ));
}

/// DSN parameters print as RFC 3461 spells them.
#[test]
fn dsn_parameters_print_as_rfc3461_spells_them() {
    use io_smtp::rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet};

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

/// Enhanced status codes classify by their class digit.
#[test]
fn enhanced_status_codes_classify_by_class() {
    use io_smtp::rfc3463::enhanced_status_code::SmtpEnhancedStatusCode;

    let classes = [2, 4, 5].map(|class| {
        let code = SmtpEnhancedStatusCode::new(class, 1, 0).unwrap();
        [
            code.is_success(),
            code.is_temporary_failure(),
            code.is_permanent_failure(),
        ]
    });
    assert_eq!(
        classes,
        [
            [true, false, false],
            [false, true, false],
            [false, false, true]
        ]
    );
}
