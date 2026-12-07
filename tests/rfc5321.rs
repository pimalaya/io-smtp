//! # RFC 5321 commands
//!
//! The greeting, each command coroutine and the whole-message send run on
//! the scripted host. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use io_free::io::Io;
use io_smtp::{
    coroutine::Smtp,
    rfc5321::{
        ehlo::smtp_ehlo, ehlo_domain::SmtpEhloDomain, greeting::smtp_greeting_get, noop::smtp_noop,
        quit::smtp_quit, rset::smtp_rset,
    },
    send::SmtpCommandError,
};

use crate::scripted::{HANDLE, Step::*, script};

#[test]
fn greeting_220() {
    let steps = [Read(b"220 smtp.example.com ESMTP ready\r\n")];

    match script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps) {
        Ok(greeting) => assert_eq!(greeting.domain.as_ref(), "smtp.example.com"),
        any => panic!("unexpected result: {any:?}"),
    }
}

/// No CRLF: the coroutine asks for more bytes, then gets EOF, which
/// must end in an error.
#[test]
fn greeting_incomplete_rejected() {
    let steps = [Read(b"220 smtp.example.com"), Read(b"")];

    match script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps) {
        Err(_) => {}
        any => panic!("expected error for incomplete greeting, got: {any:?}"),
    }
}

#[test]
fn ehlo_single_line() {
    let steps = [
        Write(b"EHLO localhost\r\n"),
        Read(b"250 smtp.example.com\r\n"),
    ];
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();

    match script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps) {
        Ok(capabilities) => assert!(capabilities.is_empty()),
        any => panic!("unexpected result: {any:?}"),
    }
}

#[test]
fn ehlo_with_capabilities() {
    let response = b"250-smtp.example.com Hello\r\n\
                     250-SIZE 10240000\r\n\
                     250-STARTTLS\r\n\
                     250 ENHANCEDSTATUSCODES\r\n";
    let steps = [Write(b"EHLO localhost\r\n"), Read(response)];
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();

    match script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps) {
        Ok(capabilities) => assert_eq!(capabilities.len(), 3),
        any => panic!("unexpected result: {any:?}"),
    }
}

#[test]
fn noop_ok() {
    let steps = [Write(b"NOOP\r\n"), Read(b"250 OK\r\n")];
    let result: Result<(), SmtpCommandError> = script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps);
    assert!(matches!(result, Ok(())));
}

#[test]
fn quit_ok() {
    let steps = [Write(b"QUIT\r\n"), Read(b"221 Bye\r\n")];
    let result: Result<(), SmtpCommandError> = script(smtp_quit(Io::<Smtp>::new(), HANDLE), &steps);
    assert!(matches!(result, Ok(())));
}

#[test]
fn rset_ok() {
    let steps = [Write(b"RSET\r\n"), Read(b"250 OK\r\n")];
    let result: Result<(), SmtpCommandError> = script(smtp_rset(Io::<Smtp>::new(), HANDLE), &steps);
    assert!(matches!(result, Ok(())));
}

mod greeting {
    use io_free::{io::Io, net::NetError};
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::greeting::*,
        send::{SMTP_MAX_REPLY_LEN, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    #[test]
    fn single_line_success_returns_ok() {
        let steps = [Read(b"220 server.example.com ready\r\n")];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "server.example.com");
    }

    #[test]
    fn multi_line_success_returns_ok() {
        let reply = b"220-server.example.com hello\r\n220-extra info\r\n220 ready\r\n";
        let steps = [Read(reply)];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "server.example.com");
    }

    /// The line is 64 bytes, the scripted buffer's first capacity, so
    /// every read fits the free space while the buffer doubles.
    #[test]
    fn endless_greeting_returns_too_large() {
        let line = [b"220-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [ReadForever(&line)];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpGreetingGetError::Send(SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN))
        ));
    }

    /// A partial line, missing its CRLF, asks for another read.
    #[test]
    fn incomplete_greeting_re_yields_read() {
        let steps = [Read(b"220 server.example.com"), Read(b" ready\r\n")];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "server.example.com");
        assert_eq!(g.text.unwrap().as_ref(), "ready");
    }

    #[test]
    fn server_name_outside_the_grammar_returns_ok() {
        let names = [
            "[192.0.2.1]",
            "mail_gw.corp.local",
            "mail.example.org.",
            "***",
        ];

        for name in names {
            let reply = [b"220 ", name.as_bytes(), b" ESMTP ready\r\n"].concat();
            let steps = [Read(&reply)];

            let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
            assert_eq!(g.domain.as_ref(), name);
            assert_eq!(g.text.unwrap().as_ref(), "ESMTP ready");
        }
    }

    #[test]
    fn bare_code_returns_ok() {
        let steps = [Read(b"220\r\n")];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "");
        assert_eq!(g.text, None);
    }

    #[test]
    fn refused_connection_returns_rejected_error() {
        let reply = b"554-5.7.1 Service unavailable\r\n554 5.7.1 client host blocked\r\n";
        let steps = [Read(reply)];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        let SmtpGreetingGetError::Rejected { code, message } = err else {
            panic!("expected SmtpGreetingGetError::Rejected, got {err:?}");
        };
        assert_eq!(code, 554);
        assert_eq!(
            message,
            "5.7.1 Service unavailable 5.7.1 client host blocked"
        );
    }

    #[test]
    fn parse_error_returns_parse_error() {
        let steps = [Read(b"999 not a reply code\r\n")];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpGreetingGetError::Send(SmtpCommandSendError::ParseResponse(_))
        ));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Read(b"")];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpGreetingGetError::Send(SmtpCommandSendError::Eof)
        ));
    }

    #[test]
    fn a_failed_read_returns_net_error() {
        let steps = [Fail(NetError::TimedOut)];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpGreetingGetError::Send(SmtpCommandSendError::Net(NetError::TimedOut))
        ));
    }
}

mod ehlo {
    use io_free::{io::Io, net::NetError};
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::{ehlo::*, ehlo_domain::SmtpEhloDomain},
        send::{SMTP_MAX_REPLY_LEN, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    fn ehlo_domain() -> SmtpEhloDomain<'static> {
        SmtpEhloDomain::try_from("example.com").unwrap()
    }

    #[test]
    fn single_line_success_returns_empty_capabilities() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
        assert!(caps.is_empty());
    }

    /// The reply comes in two reads, the first one filling the scripted
    /// buffer's 64 bytes of first capacity.
    #[test]
    fn multi_line_success_returns_capabilities() {
        let domain = ehlo_domain();
        let reply = b"250-server.example.com\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n";
        let (head, tail) = reply.split_at(64);
        let steps = [Write(b"EHLO example.com\r\n"), Read(head), Read(tail)];

        let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
        assert_eq!(caps.len(), 2);
        assert!(caps.iter().any(|c| c.as_ref() == "AUTH PLAIN LOGIN"));
        assert!(caps.iter().any(|c| c.as_ref() == "SIZE 10485760"));
    }

    /// The line is 64 bytes, the scripted buffer's first capacity, so
    /// every read fits the free space while the buffer doubles.
    #[test]
    fn endless_response_returns_too_large() {
        let domain = ehlo_domain();
        let line = [b"250-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [Write(b"EHLO example.com\r\n"), ReadForever(&line)];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpEhloError::Send(SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN))
        ));
    }

    #[test]
    fn incomplete_response_re_yields_read() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"250-server.example.com\r\n250-AUTH PLAIN"),
            Read(b"\r\n250 SIZE 10485760\r\n"),
        ];

        let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
        assert_eq!(caps, ["AUTH PLAIN", "SIZE 10485760"]);
    }

    #[test]
    fn server_name_outside_the_grammar_returns_capabilities() {
        let domain = ehlo_domain();

        for name in ["[192.0.2.1]", "mail_gw.corp.local", "mail.example.org."] {
            let reply = [b"250-", name.as_bytes(), b" Hello\r\n250 PIPELINING\r\n"].concat();
            let steps = [Write(b"EHLO example.com\r\n"), Read(&reply)];

            let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
            assert_eq!(caps, ["PIPELINING"]);
        }
    }

    #[test]
    fn refused_ehlo_returns_rejected_error() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"550-Access denied\r\n550 Invalid HELO name\r\n"),
        ];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        let SmtpEhloError::Rejected { code, message } = err else {
            panic!("expected SmtpEhloError::Rejected, got {err:?}");
        };
        assert_eq!(code, 550);
        assert_eq!(message, "Access denied Invalid HELO name");
    }

    #[test]
    fn parse_error_returns_parse_error() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"999 not a reply code\r\n"),
        ];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpEhloError::Send(SmtpCommandSendError::ParseResponse(_))
        ));
    }

    #[test]
    fn eof_returns_eof_error() {
        let domain = ehlo_domain();
        let steps = [Write(b"EHLO example.com\r\n"), Read(b"")];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpEhloError::Send(SmtpCommandSendError::Eof)
        ));
    }

    #[test]
    fn a_failed_write_returns_net_error() {
        let steps = [Fail(NetError::Interrupted)];

        let domain = ehlo_domain();
        let ehlo = smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain);
        let err = script(ehlo, &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpEhloError::Send(SmtpCommandSendError::Net(NetError::Interrupted))
        ));
    }

    #[test]
    fn a_failed_read_returns_net_error() {
        let steps = [Write(b"EHLO example.com\r\n"), Fail(NetError::TimedOut)];

        let domain = ehlo_domain();
        let ehlo = smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain);
        let err = script(ehlo, &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpEhloError::Send(SmtpCommandSendError::Net(NetError::TimedOut))
        ));
    }
}

mod helo {
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::{domain::SmtpDomain, helo::*},
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    fn domain() -> SmtpDomain<'static> {
        SmtpDomain::try_from("example.com").unwrap()
    }

    #[test]
    fn success_returns_ok() {
        let domain = domain();
        let steps = [
            Write(b"HELO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        script(smtp_helo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let domain = domain();
        let steps = [Write(b"HELO example.com\r\n"), Read(b"550 bad domain\r\n")];

        let err = script(smtp_helo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 550);
        assert_eq!(message, "bad domain");
    }

    #[test]
    fn eof_returns_eof_error() {
        let domain = domain();
        let steps = [Write(b"HELO example.com\r\n"), Read(b"")];

        let err = script(smtp_helo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod mail {
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::{mail::*, path::SmtpReversePath},
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    fn null_path() -> SmtpReversePath<'static> {
        SmtpReversePath::Null
    }

    #[test]
    fn success_returns_ok() {
        let path = null_path();
        let steps = [Write(b"MAIL FROM:<>\r\n"), Read(b"250 sender ok\r\n")];

        script(smtp_mail(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let path = null_path();
        let steps = [
            Write(b"MAIL FROM:<>\r\n"),
            Read(b"550 mailbox unavailable\r\n"),
        ];

        let err = script(smtp_mail(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 550);
        assert_eq!(message, "mailbox unavailable");
    }

    #[test]
    fn eof_returns_eof_error() {
        let path = null_path();
        let steps = [Write(b"MAIL FROM:<>\r\n"), Read(b"")];

        let err = script(smtp_mail(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod rcpt {
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::{mailbox::SmtpMailbox, path::SmtpForwardPath, rcpt::*},
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    fn forward_path() -> SmtpForwardPath<'static> {
        SmtpForwardPath(SmtpMailbox::try_from("alice@example.com").unwrap())
    }

    #[test]
    fn success_returns_ok() {
        let path = forward_path();
        let steps = [
            Write(b"RCPT TO:<alice@example.com>\r\n"),
            Read(b"250 recipient ok\r\n"),
        ];

        script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap();
    }

    #[test]
    fn forwarded_returns_ok() {
        let path = forward_path();
        let steps = [
            Write(b"RCPT TO:<alice@example.com>\r\n"),
            Read(b"251 user not local, forwarding\r\n"),
        ];

        script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let path = forward_path();
        let steps = [
            Write(b"RCPT TO:<alice@example.com>\r\n"),
            Read(b"550 no such user\r\n"),
        ];

        let err = script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 550);
        assert_eq!(message, "no such user");
    }

    #[test]
    fn eof_returns_eof_error() {
        let path = forward_path();
        let steps = [Write(b"RCPT TO:<alice@example.com>\r\n"), Read(b"")];

        let err = script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod data {
    use core::{error::Error, pin::pin};

    use alloc::vec::Vec;

    use io_free::{
        buffer::ReadBuffer,
        io::{Io, WRITE_CHUNK},
        net::{NetError, NetOutput, NetWrite, NetYield},
        pump::{Pump, PumpState},
    };
    use io_smtp::{
        coroutine::{Smtp, SmtpOutput, SmtpYield},
        rfc5321::data::*,
        send::SmtpCommandSendError,
    };

    use crate::scripted::{HANDLE, Step::*, script};

    #[test]
    fn success_returns_ok() {
        let message = b"Subject: hi\r\n\r\nbody\r\n";
        let steps = [
            Write(b"DATA\r\n"),
            Read(b"354 send body\r\n"),
            Write(b"Subject: hi\r\n\r\nbody\r\n.\r\n"),
            Read(b"250 message accepted\r\n"),
        ];

        script(smtp_data(Io::<Smtp>::new(), HANDLE, message), &steps).unwrap();
    }

    #[test]
    fn command_rejected_returns_command_error() {
        let steps = [Write(b"DATA\r\n"), Read(b"503 bad sequence\r\n")];

        let err = script(smtp_data(Io::<Smtp>::new(), HANDLE, b"hi\r\n"), &steps).unwrap_err();
        let SmtpDataError::CommandRejected { code, message } = err else {
            panic!("expected SmtpDataError::CommandRejected, got {err:?}");
        };
        assert_eq!(code, 503);
        assert_eq!(message, "bad sequence");
    }

    #[test]
    fn body_rejected_returns_body_error() {
        let steps = [
            Write(b"DATA\r\n"),
            Read(b"354 send body\r\n"),
            Write(b"hi\r\n.\r\n"),
            Read(b"552 too large\r\n"),
        ];

        let err = script(smtp_data(Io::<Smtp>::new(), HANDLE, b"hi\r\n"), &steps).unwrap_err();
        let SmtpDataError::BodyRejected { code, message } = err else {
            panic!("expected SmtpDataError::BodyRejected, got {err:?}");
        };
        assert_eq!(code, 552);
        assert_eq!(message, "too large");
    }

    #[test]
    fn dot_stuffs_leading_dot_lines() {
        let body = prepare_body(b".hello\r\n.\r\nx\r\n");
        assert_eq!(body, b"..hello\r\n..\r\nx\r\n.\r\n");
    }

    #[test]
    fn turns_bare_line_endings_into_crlf() {
        let body = prepare_body(b"a\nb\rc\r\nd");
        assert_eq!(body, b"a\r\nb\r\nc\r\nd\r\n.\r\n");
    }

    /// A bare CR or LF before a dot cannot end the data early on a server
    /// reading bare line endings.
    #[test]
    fn dot_stuffs_after_bare_line_endings() {
        let body = prepare_body(b"a\r.\r\nb\n.\nc");
        assert_eq!(body, b"a\r\n..\r\nb\r\n..\r\nc\r\n.\r\n");
    }

    #[test]
    fn ends_an_empty_message() {
        assert_eq!(prepare_body(b""), b"\r\n.\r\n");
    }

    #[test]
    fn matches_a_byte_by_byte_rewrite() {
        let alphabet = *b"a.\r\n";
        let mut message = Vec::new();

        for len in 0..=8u32 {
            for mut n in 0..4usize.pow(len) {
                message.clear();

                for _ in 0..len {
                    message.push(alphabet[n % 4]);
                    n /= 4;
                }

                let expected = byte_by_byte(&message);
                assert_eq!(prepare_body(&message), expected);
            }
        }
    }

    /// Messages longer than the vector blocks of the line-ending search
    /// (`memchr2`), so that line endings fall anywhere in its blocks and
    /// across them: a seeded stream of mostly CRLF lines, with bare endings
    /// and leading dots.
    #[test]
    fn matches_a_byte_by_byte_rewrite_on_long_messages() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut message = Vec::new();

        for _ in 0..20_000 {
            message.clear();

            for _ in 0..next() % 300 {
                let piece: &[u8] = match next() % 40 {
                    0 => b"\r",
                    1 => b"\n",
                    2..=5 => b".",
                    6..=9 => b"\r\n",
                    _ => b"a",
                };
                message.extend_from_slice(piece);
            }

            let expected = byte_by_byte(&message);
            assert_eq!(prepare_body(&message), expected, "message {message:?}");
        }
    }

    /// The DATA body of `message`, its pieces joined.
    fn prepare_body(message: &[u8]) -> Vec<u8> {
        SmtpDataPieces::new(message).flatten().copied().collect()
    }

    /// The rewrite of RFC 5321 sections 2.3.8 and 4.5.2, one byte at a time.
    fn byte_by_byte(message: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut line_start = true;
        let mut bytes = message.iter().peekable();

        while let Some(&byte) = bytes.next() {
            if line_start && byte == b'.' {
                out.push(b'.');
            }

            line_start = byte == b'\r' || byte == b'\n';

            if line_start {
                out.extend_from_slice(b"\r\n");

                if byte == b'\r' && bytes.peek() == Some(&&b'\n') {
                    bytes.next();
                }
            } else {
                out.push(byte);
            }
        }

        if !line_start || out.is_empty() {
            out.extend_from_slice(b"\r\n");
        }

        out.extend_from_slice(b".\r\n");
        out
    }

    /// For every length around the first two chunk boundaries, a failed
    /// body write returns `Send` and a reply failed after the last one
    /// returns `Unconfirmed`, wherever the terminator was cut.
    #[test]
    fn only_a_failure_past_the_terminator_returns_unconfirmed() {
        let around = |n: usize| n * WRITE_CHUNK - 8..n * WRITE_CHUNK + 8;
        let lens = (0..8).chain(around(1)).chain(around(2));

        for len in lens {
            for ending in [&b""[..], b"\r\n", b"\r"] {
                let mut message = alloc::vec![b'x'; len];
                message.extend_from_slice(ending);

                let (writes, err) = data_failing(&message, usize::MAX);
                assert!(
                    matches!(err, SmtpDataError::Unconfirmed(SmtpCommandSendError::Eof)),
                    "{len} bytes + {ending:?}: got {err:?}",
                );
                assert!(err.source().is_some(), "{len} bytes: no source");

                for at in 0..writes {
                    let (_, err) = data_failing(&message, at);
                    assert!(
                        matches!(
                            err,
                            SmtpDataError::Send(SmtpCommandSendError::Net(NetError::Interrupted))
                        ),
                        "{len} bytes + {ending:?}, write {at} failed: got {err:?}",
                    );
                }
            }
        }
    }

    /// Sends `message` after a 354, failing body write number `at`, or
    /// meeting EOF on the reply once every write succeeded: returns the
    /// number of body writes asked and the error.
    fn data_failing(message: &[u8], at: usize) -> (usize, SmtpDataError) {
        let data = pin!(smtp_data(Io::<Smtp>::new(), HANDLE, message));
        let mut pump = Pump::<Smtp, _, _>::new(data, ReadBuffer::new(4096, 4096));
        let mut written = Vec::new();
        let mut writes = 0;
        let mut accepted = false;

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Net(NetYield::Write((_, bytes))) if !accepted => {
                        assert_eq!(bytes, b"DATA\r\n");
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Write(_)) if writes == at => {
                        writes += 1;
                        answer.fail::<NetWrite>(NetError::Interrupted);
                    }
                    SmtpYield::Net(NetYield::Write((_, bytes))) => {
                        writes += 1;
                        written.extend_from_slice(&bytes);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read((handle, _))) if !accepted => {
                        accepted = true;
                        let reply = b"354 go\r\n";
                        answer.spare(handle).unwrap()[..reply.len()].copy_from_slice(reply);
                        answer.filled(handle, reply.len());
                    }
                    SmtpYield::Net(NetYield::Read((handle, _))) => {
                        assert_eq!(written, prepare_body(message));
                        answer.filled(handle, 0);
                    }
                    _ => panic!("expected a read or a write"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        (writes, output.unwrap_err())
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"DATA\r\n"), Read(b"")];

        let err = script(smtp_data(Io::<Smtp>::new(), HANDLE, b"hi\r\n"), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpDataError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// A body over two chunks reaches the host in full chunks, each handed
    /// over whole and the next one started afresh, then the rest with the
    /// terminator, its reply read last.
    #[test]
    fn a_long_body_is_written_in_full_chunks() {
        let message = alloc::vec![b'x'; 2 * WRITE_CHUNK + 10];
        let body = prepare_body(&message);
        let coroutine = pin!(smtp_data(Io::<Smtp>::new(), HANDLE, &message));
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(64, 1024));
        let mut reads = [&b"354 send body\r\n"[..], b"250 queued\r\n"].into_iter();
        let mut writes = Vec::new();

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Net(NetYield::Write((_, bytes))) => {
                        writes.push(bytes);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read((handle, _))) => {
                        let bytes = reads.next().expect("unexpected read");
                        let spare = answer.spare(handle).expect("read buffer full");
                        spare[..bytes.len()].copy_from_slice(bytes);
                        answer.filled(handle, bytes.len());
                    }
                    _ => panic!("DATA only reads and writes"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        output.unwrap();
        assert!(reads.next().is_none(), "reads never asked");

        let lens: Vec<usize> = writes.iter().map(Vec::len).collect();
        let rest = body.len() - 2 * WRITE_CHUNK;
        assert_eq!(lens, [6, WRITE_CHUNK, WRITE_CHUNK, rest]);
        assert_eq!(writes[1..].concat(), body);
    }

    /// A message larger than a chunk fails at its first chunk: the rest is
    /// never written.
    #[test]
    fn a_failed_chunk_returns_net_error() {
        let message = alloc::vec![b'x'; WRITE_CHUNK + 1];
        let steps = [
            Write(b"DATA\r\n"),
            Read(b"354 send body\r\n"),
            Fail(NetError::Interrupted),
        ];

        let data = smtp_data(Io::<Smtp>::new(), HANDLE, &message);
        let err = script(data, &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpDataError::Send(SmtpCommandSendError::Net(NetError::Interrupted))
        ));
    }
}

mod noop {
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::noop::*,
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"NOOP\r\n"), Read(b"250 OK\r\n")];
        script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"500 syntax error\r\n")];
        let err = script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 500);
        assert_eq!(message, "syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"")];
        let err = script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod quit {
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::quit::*,
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"QUIT\r\n"), Read(b"221 service closing\r\n")];
        script(smtp_quit(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"QUIT\r\n"), Read(b"500 syntax error\r\n")];
        let err = script(smtp_quit(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 500);
        assert_eq!(message, "syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"QUIT\r\n"), Read(b"")];
        let err = script(smtp_quit(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod rset {
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::rset::*,
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"RSET\r\n"), Read(b"250 OK\r\n")];
        script(smtp_rset(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"RSET\r\n"), Read(b"500 syntax error\r\n")];
        let err = script(smtp_rset(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 500);
        assert_eq!(message, "syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"RSET\r\n"), Read(b"")];
        let err = script(smtp_rset(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod raw {
    use io_free::io::Io;
    use io_smtp::{coroutine::Smtp, rfc5321::raw::*, send::SmtpCommandSendError};

    use crate::scripted::{HANDLE, Step::*, script};

    #[test]
    fn success_returns_reply() {
        let steps = [Write(b"NOOP\r\n"), Read(b"250 OK\r\n")];

        let reply = script(smtp_raw(Io::<Smtp>::new(), HANDLE, "NOOP"), &steps).unwrap();
        assert_eq!(reply, "250 OK\r\n");
    }

    #[test]
    fn multiline_reply_is_returned_verbatim() {
        let steps = [
            Write(b"EHLO host\r\n"),
            Read(b"250-host greets you\r\n250 HELP\r\n"),
        ];

        let reply = script(smtp_raw(Io::<Smtp>::new(), HANDLE, "EHLO host"), &steps).unwrap();
        assert_eq!(reply, "250-host greets you\r\n250 HELP\r\n");
    }

    #[test]
    fn error_reply_is_returned_not_failed() {
        let steps = [Write(b"FOOBAR\r\n"), Read(b"500 command unrecognized\r\n")];

        let reply = script(smtp_raw(Io::<Smtp>::new(), HANDLE, "FOOBAR"), &steps).unwrap();
        assert_eq!(reply, "500 command unrecognized\r\n");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"")];

        let err = script(smtp_raw(Io::<Smtp>::new(), HANDLE, "NOOP"), &steps).unwrap_err();
        assert!(matches!(err, SmtpRawError::Send(SmtpCommandSendError::Eof)));
    }
}

mod message {
    use core::pin::pin;

    use alloc::{vec, vec::Vec};

    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        net::{NetOutput, NetYield},
        pump::{Pump, PumpState},
    };
    use io_smtp::{
        coroutine::{Smtp, SmtpOutput, SmtpYield},
        message::*,
        rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet},
        rfc5321::{
            data::SmtpDataError,
            mailbox::SmtpMailbox,
            parameter::SmtpParameter,
            path::{SmtpForwardPath, SmtpReversePath},
        },
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };

    use crate::scripted::HANDLE;

    #[test]
    fn removes_the_bcc_field_after_a_bare_cr() {
        let raw = b"To: b@x\rBcc: c@x\r\n\r\nbody\r\n";
        let written = transmitted(raw, SmtpMessageSendOptions::default());
        assert_eq!(written[3], b"To: b@x\r\n\r\nbody\r\n.\r\n");
    }

    #[test]
    fn keeps_the_empty_line_between_a_bare_cr_and_a_bare_lf() {
        let raw = b"To: b@x\rBcc: c@x\n\nbody\n";
        let written = transmitted(raw, SmtpMessageSendOptions::default());
        assert_eq!(written[3], b"To: b@x\r\n\r\nbody\r\n.\r\n");
    }

    #[test]
    fn transmits_the_bcc_field_only_when_kept() {
        let raw = b"From: a@x\r\nBcc: c@x\r\n\r\nbody\r\n";

        let removed = transmitted(raw, SmtpMessageSendOptions::default());
        assert!(!removed[3].windows(4).any(|w| w == b"Bcc:"));

        let options = SmtpMessageSendOptions {
            keep_bcc: true,
            ..Default::default()
        };
        let kept = transmitted(raw, options);
        assert!(kept[3].windows(4).any(|w| w == b"Bcc:"));
    }

    #[test]
    fn sends_the_parameters_on_mail_from_and_rcpt_to() {
        let notify = SmtpDsnNotify::SUCCESS | SmtpDsnNotify::FAILURE;
        let options = SmtpMessageSendOptions {
            mail_parameters: vec![
                SmtpDsnRet::Hdrs.into_parameter(),
                SmtpParameter::envid("abc123").unwrap(),
            ],
            rcpt_parameters: vec![notify.into_parameter()],
            ..Default::default()
        };

        let written = transmitted(b"\r\nbody\r\n", options);
        assert_eq!(written[0], b"MAIL FROM:<a@x> RET=HDRS ENVID=abc123\r\n");
        assert_eq!(written[1], b"RCPT TO:<c@x> NOTIFY=SUCCESS,FAILURE\r\n");
    }

    #[test]
    fn names_the_refused_recipient_and_resets() {
        let replies = [OK, OK, b"550-5.1.1 User\r\n550 unknown\r\n", OK];
        let (written, result) = sent(&["c@x", "d@x", "e@x"], Default::default(), &replies);

        let Err(SmtpMessageSendError::RcptTo {
            forward_path,
            error,
        }) = result
        else {
            panic!("expected SmtpMessageSendError::RcptTo, got {result:?}");
        };

        let SmtpCommandFailure::Rejected { code, message } = &error.failure else {
            panic!("expected Rejected, got {error:?}");
        };

        assert_eq!(*forward_path, path("d@x"));
        assert_eq!(error.command, "RCPT TO");
        assert_eq!(*code, 550);
        assert_eq!(message, "5.1.1 User unknown");

        let commands: [&[u8]; 4] = [
            b"MAIL FROM:<a@x>\r\n",
            b"RCPT TO:<c@x>\r\n",
            b"RCPT TO:<d@x>\r\n",
            b"RSET\r\n",
        ];
        assert_eq!(written, commands);
    }

    #[test]
    fn keeps_the_first_error_when_rset_fails() {
        let replies = [OK, b"550 no such user\r\n", b"500 what\r\n"];
        let (_, result) = sent(&["c@x"], Default::default(), &replies);
        assert!(matches!(result, Err(SmtpMessageSendError::RcptTo { .. })));
    }

    /// An RSET whose reply never came whole leaves the stream out of
    /// step, so the failure says so around the error it followed.
    #[test]
    fn a_lost_rset_wraps_the_first_error() {
        let replies = [OK, b"550 no such user\r\n", b""];
        let (_, result) = sent(&["c@x"], Default::default(), &replies);

        let Err(SmtpMessageSendError::ResetFailed { failure, cause }) = result else {
            panic!("expected SmtpMessageSendError::ResetFailed, got {result:?}");
        };

        assert!(matches!(*failure, SmtpMessageSendError::RcptTo { .. }));
        assert!(matches!(cause, SmtpCommandSendError::Eof));
    }

    #[test]
    fn sends_no_rset_when_the_session_state_is_unknown() {
        for rcpt_reply in [b"".as_slice(), b"421 closing\r\n", b"999 x\r\n"] {
            let replies = [OK, rcpt_reply];
            let (written, result) = sent(&["c@x"], Default::default(), &replies);
            assert!(matches!(result, Err(SmtpMessageSendError::RcptTo { .. })));
            assert_eq!(written.last().unwrap(), b"RCPT TO:<c@x>\r\n");
        }
    }

    #[test]
    fn sends_no_rset_after_a_refused_mail_from() {
        let replies = [b"550 sender refused\r\n".as_slice()];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        assert!(matches!(result, Err(SmtpMessageSendError::MailFrom(_))));
        assert_eq!(written.len(), 1);
    }

    #[test]
    fn resets_after_a_refused_data_command() {
        let replies = [OK, OK, b"554 no valid recipients\r\n", OK];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        let Err(SmtpMessageSendError::Data(error)) = result else {
            panic!("expected SmtpMessageSendError::Data, got {result:?}");
        };

        assert!(matches!(
            error,
            SmtpDataError::CommandRejected { code: 554, .. }
        ));
        assert_eq!(written.last().unwrap(), b"RSET\r\n");
    }

    #[test]
    fn sends_no_rset_once_the_body_was_answered() {
        let replies = [OK, OK, b"354 go\r\n", b"552 too large\r\n"];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        assert!(matches!(result, Err(SmtpMessageSendError::Data(_))));
        assert_eq!(written.len(), 4);
    }

    #[test]
    fn a_lost_reply_to_the_body_returns_unconfirmed() {
        let replies = [OK, OK, b"354 go\r\n", b""];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        assert!(matches!(
            result,
            Err(SmtpMessageSendError::Data(SmtpDataError::Unconfirmed(_)))
        ));
        assert_eq!(written.len(), 4);
    }

    #[test]
    fn skips_the_refused_recipients_when_told_to() {
        let options = SmtpMessageSendOptions {
            skip_refused_recipients: true,
            ..Default::default()
        };

        let replies = [OK, b"550 no such user\r\n", OK, b"354 go\r\n", OK];
        let (written, result) = sent(&["c@x", "d@x"], options, &replies);

        let refused = SmtpMessageSendRefusal {
            forward_path: path("c@x"),
            code: 550,
            message: "no such user".into(),
        };
        assert_eq!(result.unwrap(), [refused]);
        assert_eq!(written[3], b"DATA\r\n");
        assert_eq!(written.len(), 5);
    }

    #[test]
    fn fails_when_every_recipient_is_refused() {
        let options = SmtpMessageSendOptions {
            skip_refused_recipients: true,
            ..Default::default()
        };

        let replies = [OK, b"550 no such user\r\n", b"551 not local\r\n", OK];
        let (written, result) = sent(&["c@x", "d@x"], options, &replies);

        let Err(SmtpMessageSendError::NoRecipient(refused)) = result else {
            panic!("expected SmtpMessageSendError::NoRecipient, got {result:?}");
        };

        let codes: Vec<u16> = refused.iter().map(|refusal| refusal.code).collect();
        assert_eq!(codes, [550, 551]);
        assert_eq!(written.last().unwrap(), b"RSET\r\n");
        assert_eq!(written.len(), 4);
    }

    const OK: &[u8] = b"250 ok\r\n";

    type SendResult = Result<Vec<SmtpMessageSendRefusal>, SmtpMessageSendError>;

    fn path(address: &'static str) -> SmtpForwardPath<'static> {
        SmtpForwardPath(SmtpMailbox::try_from(address).unwrap())
    }

    /// Runs the send of one message against canned replies, returning
    /// every write.
    fn transmitted(raw: &[u8], options: SmtpMessageSendOptions) -> Vec<Vec<u8>> {
        let replies = [OK, OK, b"354 go\r\n", OK];
        let (written, result) = run(&["c@x"], raw, options, &replies);
        result.unwrap();
        written
    }

    /// Runs a send to the given recipients against canned replies,
    /// returning every write and how it completed.
    fn sent(
        recipients: &[&'static str],
        options: SmtpMessageSendOptions,
        replies: &[&[u8]],
    ) -> (Vec<Vec<u8>>, SendResult) {
        run(recipients, b"body\r\n", options, replies)
    }

    /// Drives the send over a host recording every write, its pieces
    /// joined, and answering each read with the next canned reply, an
    /// empty one meaning EOF.
    fn run(
        recipients: &[&'static str],
        raw: &[u8],
        options: SmtpMessageSendOptions,
        replies: &[&[u8]],
    ) -> (Vec<Vec<u8>>, SendResult) {
        let SmtpForwardPath(sender) = path("a@x");
        let reverse_path = SmtpReversePath::SmtpMailbox(sender);
        let forward_paths: Vec<_> = recipients.iter().copied().map(path).collect();

        let io = Io::<Smtp>::new();
        let send = smtp_message_send(io, HANDLE, &reverse_path, &forward_paths, raw, &options);
        let send = pin!(send);

        let mut pump = Pump::<Smtp, _, _>::new(send, ReadBuffer::new(4096, 1024 * 1024));
        let mut replies = replies.iter().copied();
        let mut written = Vec::new();

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Net(NetYield::Write((_, pieces))) => {
                        written.push(pieces);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read((handle, _))) => {
                        let reply = replies.next().expect("no canned reply left");
                        let spare = answer.spare(handle).unwrap();
                        spare[..reply.len()].copy_from_slice(reply);
                        answer.filled(handle, reply.len());
                    }
                    _ => panic!("expected a read or a write"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        (written, output)
    }
}
