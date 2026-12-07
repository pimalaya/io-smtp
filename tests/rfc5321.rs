//! Tests for RFC 5321: Simple Mail Transfer Protocol.
//!
//! All tests pump SMTP coroutines against pre-crafted in-memory
//! response buffers. No network connection is made.

#![cfg(feature = "client")]

use std::pin::pin;

use io_free::{buffer::*, io::*, net::*, pump::*};
use io_smtp::{
    coroutine::*,
    rfc5321::{SmtpEhloDomain, ehlo::*, greeting::*, noop::*, quit::*, rset::*},
    send::SmtpCommandError,
};

/// The stream every coroutine of these tests runs on.
const HANDLE: Handle = Handle(0);

/// Pumps `coroutine` to completion, answering its reads with `reads` in
/// order, then with EOF once they run out, and accepting every write.
fn run<F: Future>(coroutine: F, reads: &[&[u8]]) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(4096, 128 * 1024));
    let mut reads = reads.iter();

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Read((handle, _))) => {
                    let chunk = reads.next().copied().unwrap_or_default();
                    let spare = answer.spare(handle).unwrap();
                    spare[..chunk.len()].copy_from_slice(chunk);
                    answer.filled(handle, chunk.len());
                }
                SmtpYield::Net(NetYield::Write(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))))
                }
                _ => panic!("unexpected transport request"),
            },
            PumpState::Complete(output) => break output,
        }
    }
}

#[test]
fn greeting_220() {
    let response = b"220 smtp.example.com ESMTP ready\r\n";

    match run(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &[response]) {
        Ok(greeting) => assert_eq!(greeting.domain.as_ref(), "smtp.example.com"),
        any => panic!("unexpected result: {any:?}"),
    }
}

/// No CRLF: the coroutine asks for more bytes, then gets EOF, which
/// must end in an error.
#[test]
fn greeting_incomplete_rejected() {
    let response = b"220 smtp.example.com";

    match run(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &[response]) {
        Err(_) => {}
        any => panic!("expected error for incomplete greeting, got: {any:?}"),
    }
}

#[test]
fn ehlo_single_line() {
    let response = b"250 smtp.example.com\r\n";
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();

    match run(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &[response]) {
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
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();

    match run(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &[response]) {
        Ok(capabilities) => assert_eq!(capabilities.len(), 3),
        any => panic!("unexpected result: {any:?}"),
    }
}

#[test]
fn noop_ok() {
    let response = b"250 OK\r\n";
    let result: Result<(), SmtpCommandError> =
        run(smtp_noop(Io::<Smtp>::new(), HANDLE), &[response]);
    assert!(matches!(result, Ok(())));
}

#[test]
fn quit_ok() {
    let response = b"221 Bye\r\n";
    let result: Result<(), SmtpCommandError> =
        run(smtp_quit(Io::<Smtp>::new(), HANDLE), &[response]);
    assert!(matches!(result, Ok(())));
}

#[test]
fn rset_ok() {
    let response = b"250 OK\r\n";
    let result: Result<(), SmtpCommandError> =
        run(smtp_rset(Io::<Smtp>::new(), HANDLE), &[response]);
    assert!(matches!(result, Ok(())));
}
