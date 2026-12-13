//! # Replies
//!
//! How a command reads replies, however the server's bytes are cut.

#![cfg(feature = "client")]

mod scripted;

use std::error::Error;

use io_smtp::{
    client::{SmtpRun, SmtpSession},
    rfc5321::ehlo_domain::SmtpEhloDomain,
};

use crate::{replying::App, scripted::HANDLE};

mod replying {
    io_free::app! {
        net: crate::scripted::replies;
        random: crate::scripted::random;
    }
}

/// A catalogue answering each read with the next of `replies`.
fn replying<'a>(replies: impl IntoIterator<Item = &'a [u8]>) -> App<'static> {
    let mut app = App::new(&());
    app.modules.net.reply(replies);
    app
}

/// A fresh session on [`HANDLE`].
fn session() -> SmtpSession {
    SmtpSession {
        handle: HANDLE,
        lost: false,
    }
}

/// Every message of the chain, outermost first.
fn chain(err: &(dyn Error + 'static)) -> Vec<String> {
    let mut messages = vec![err.to_string()];
    let mut source = err.source();

    while let Some(err) = source {
        messages.push(err.to_string());
        source = err.source();
    }

    messages
}

/// Reads the greeting then sends NOOP, returning how each ended.
fn greeting_then_noop(chunks: Vec<&'static [u8]>) -> (Result<String, String>, Result<(), String>) {
    let mut app = replying(chunks);
    let mut session = session();
    let greeting = app.smtp_greeting_get(&mut session);
    let greeting = greeting.map(|greeting| greeting.domain.to_string());
    let noop = app.smtp_noop(&mut session);
    (
        greeting.map_err(|e| e.to_string()),
        noop.map_err(|e| e.to_string()),
    )
}

/// The NOOP reply comes before NOOP, in the greeting's read or in its own.
#[test]
fn a_reply_ends_the_same_whatever_the_reads() {
    let whole = greeting_then_noop(vec![b"220 mx\r\n250 early\r\n"]);
    let split = greeting_then_noop(vec![b"220 mx\r\n", b"250 early\r\n"]);

    assert_eq!(whole, split);
    assert_eq!(whole, (Ok(String::from("mx")), Ok(())));
}

/// The parse error comes last and names where the reply breaks.
#[test]
fn a_malformed_reply_reads_link_by_link() {
    let mut app = replying([&b"250x a\r\n250 b\r\n"[..]]);
    let err = app.smtp_noop(&mut session()).unwrap_err();

    let expected = [
        "SMTP NOOP failed",
        "Malformed SMTP reply",
        "Parse SMTP response error: expected '-', ' ' or CRLF at byte 3, found \"x\"",
    ];

    assert_eq!(chain(&err), expected);
}

/// Each failure prints its own level only.
#[test]
fn greeting_and_ehlo_failures_give_the_exchange_as_source() {
    let mut app = replying([&b"220 mx\r\n"[..], b"250-a\r\n25x b\r\n"]);
    let mut opened = session();
    app.smtp_greeting_get(&mut opened).unwrap();
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();
    let err = app.smtp_ehlo(&mut opened, domain).unwrap_err();

    let expected = [
        "SMTP EHLO failed",
        "Malformed SMTP reply",
        "Parse SMTP response error: expected a reply code digit at byte 9, found \"x\"",
    ];

    assert_eq!(chain(&err), expected);

    let mut app = replying([]);
    let err = app.smtp_greeting_get(&mut session()).unwrap_err();

    let expected = [
        "SMTP greeting failed",
        "SMTP command failed",
        "Network request failed",
        "peer reset",
    ];

    assert_eq!(chain(&err), expected);
}

mod send {
    use core::{error::Error, fmt};

    use io_free::io::Io;
    use io_net::NetError;
    use io_smtp::{coroutine::Smtp, send::*};

    use crate::scripted::{HANDLE, Step::*, script};

    /// Lines of 64 bytes, the most the scripted host's first read takes.
    #[test]
    fn endless_reply_returns_too_large() {
        let line = [b"250-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [Write(b"NOOP\r\n"), ReadForever(&line)];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, b"NOOP\r\n");
        let err = script(send, &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN)
        ));
    }

    /// Two replies in one read: the second stays for the next command.
    #[test]
    fn bytes_past_the_reply_are_left_for_the_next_reader() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"250-first\r\n250 one\r\n251 second\r\n"),
            Write(b"NOOP\r\n"),
        ];

        let io = Io::<Smtp>::new();
        let sends = async move {
            let first = smtp_command_send(io, HANDLE, b"NOOP\r\n").await;
            let second = smtp_command_send(io, HANDLE, b"NOOP\r\n").await;
            (first, second)
        };
        let (first, second) = script(sends, &steps);

        let first = first.unwrap();
        assert_eq!(
            (first.code.code(), first.message()),
            (250, "first one".into())
        );
        let second = second.unwrap();
        assert_eq!(
            (second.code.code(), second.message()),
            (251, "second".into())
        );
    }

    /// The limit bounds one reply, not the bytes that arrived after it.
    #[test]
    fn bytes_past_the_reply_count_against_the_next_reply_only() {
        let mut read = b"250 ok\r\n".to_vec();
        read.extend_from_slice(&[b'x'; SMTP_MAX_REPLY_LEN]);
        let steps = [Write(b"NOOP\r\n"), Read(&read)];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, b"NOOP\r\n");
        let reply = script(send, &steps).unwrap();

        assert_eq!(reply.code.code(), 250);
    }

    /// The host's error survives whole, down to its source.
    #[test]
    fn a_failed_read_returns_the_host_error() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"250-partial\r\n"),
            Fail(NetError::failed(fmt::Error)),
        ];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, b"NOOP\r\n");
        let err = script(send, &steps).unwrap_err();

        let SmtpCommandSendError::Net(net) = &err else {
            panic!("expected SmtpCommandSendError::Net, got {err:?}");
        };
        let host = net
            .source()
            .and_then(|err| err.downcast_ref::<fmt::Error>());
        assert!(host.is_some());
    }

    /// A failed write never waits for a reply.
    #[test]
    fn a_failed_write_returns_before_reading() {
        let steps = [Fail(NetError::Interrupted)];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, b"NOOP\r\n");
        let err = script(send, &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpCommandSendError::Net(NetError::Interrupted)
        ));
    }
}
