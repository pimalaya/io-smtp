//! # RFC 5321 commands
//!
//! The greeting, each command coroutine and the whole-message send, driven
//! by hand. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod greeting {
    use io_free::io::Io;
    use io_net::NetError;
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

    /// Lines of 64 bytes, the first buffer capacity, fit each read as it grows.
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
    use io_free::io::Io;
    use io_net::NetError;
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

    /// Two reads, the first filling the 64 bytes of the first buffer capacity.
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

    /// Lines of 64 bytes, the first buffer capacity, fit each read as it grows.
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

    use alloc::{vec, vec::Vec};

    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        pump::{Pump, PumpState},
    };
    use io_net::{NET_WRITE_CHUNK, NetAnswer, NetError, NetOutput, NetWrite, NetYield};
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

    /// The DATA body of `message`, its pieces joined.
    fn prepare_body(message: &[u8]) -> Vec<u8> {
        SmtpDataPieces::new(message).flatten().copied().collect()
    }

    /// Lengths around the first two chunk boundaries, the terminator anywhere.
    ///
    /// A failed body write returns `Send`, a reply failed after the last write
    /// `Unconfirmed`.
    #[test]
    fn only_a_failure_past_the_terminator_returns_unconfirmed() {
        let around = |n: usize| n * NET_WRITE_CHUNK - 8..n * NET_WRITE_CHUNK + 8;
        let lens = (0..8).chain(around(1)).chain(around(2));

        for len in lens {
            for ending in [&b""[..], b"\r\n", b"\r"] {
                let mut message = vec![b'x'; len];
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

    /// Sends `message` after a 354, failing body write `at`, else the reply.
    ///
    /// Returns the number of body writes asked, and the error.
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
                    SmtpYield::Net(NetYield::Write(params)) if !accepted => {
                        assert_eq!(params.bytes, b"DATA\r\n");
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Write(_)) if writes == at => {
                        writes += 1;
                        answer.fail::<NetWrite>(NetError::Interrupted);
                    }
                    SmtpYield::Net(NetYield::Write(params)) => {
                        writes += 1;
                        written.extend_from_slice(&params.bytes);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read(params)) if !accepted => {
                        accepted = true;
                        let reply = b"354 go\r\n";
                        answer.spare(params.handle).unwrap()[..reply.len()].copy_from_slice(reply);
                        answer.filled(params.handle, reply.len());
                    }
                    SmtpYield::Net(NetYield::Read(params)) => {
                        assert_eq!(written, prepare_body(message));
                        answer.filled(params.handle, 0);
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

    /// Full chunks, each handed over whole, then the rest with the terminator.
    #[test]
    fn a_long_body_is_written_in_full_chunks() {
        let message = vec![b'x'; 2 * NET_WRITE_CHUNK + 10];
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
                    SmtpYield::Net(NetYield::Write(params)) => {
                        writes.push(params.bytes);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read(params)) => {
                        let bytes = reads.next().expect("unexpected read");
                        let spare = answer.spare(params.handle).expect("read buffer full");
                        spare[..bytes.len()].copy_from_slice(bytes);
                        answer.filled(params.handle, bytes.len());
                    }
                    _ => panic!("DATA only reads and writes"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        output.unwrap();
        assert!(reads.next().is_none(), "reads never asked");

        let lens: Vec<usize> = writes.iter().map(Vec::len).collect();
        let rest = body.len() - 2 * NET_WRITE_CHUNK;
        assert_eq!(lens, [6, NET_WRITE_CHUNK, NET_WRITE_CHUNK, rest]);
        assert_eq!(writes[1..].concat(), body);
    }

    /// A message over a chunk fails at its first: the rest is never written.
    #[test]
    fn a_failed_chunk_returns_net_error() {
        let message = vec![b'x'; NET_WRITE_CHUNK + 1];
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
        pump::{Pump, PumpState},
    };
    use io_net::{NetAnswer, NetOutput, NetYield};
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

    /// An RSET without its whole reply puts the stream out of step.
    ///
    /// The failure says so, around the error the RSET followed.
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

    /// Sends one message against canned replies, returning every write.
    fn transmitted(raw: &[u8], options: SmtpMessageSendOptions) -> Vec<Vec<u8>> {
        let replies = [OK, OK, b"354 go\r\n", OK];
        let (written, result) = run(&["c@x"], raw, options, &replies);
        result.unwrap();
        written
    }

    /// Sends to `recipients` against canned replies, with writes and result.
    fn sent(
        recipients: &[&'static str],
        options: SmtpMessageSendOptions,
        replies: &[&[u8]],
    ) -> (Vec<Vec<u8>>, SendResult) {
        run(recipients, b"body\r\n", options, replies)
    }

    /// Runs the send over a host recording every write.
    ///
    /// Each read gets the next canned reply, an empty one meaning EOF.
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
                    SmtpYield::Net(NetYield::Write(params)) => {
                        written.push(params.bytes);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read(params)) => {
                        let reply = replies.next().expect("no canned reply left");
                        let spare = answer.spare(params.handle).unwrap();
                        spare[..reply.len()].copy_from_slice(reply);
                        answer.filled(params.handle, reply.len());
                    }
                    _ => panic!("expected a read or a write"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        (written, output)
    }
}
