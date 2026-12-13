//! # Reply tracing
//!
//! Each byte of a reply reaches the trace log once, however many reads it
//! takes: tracing the whole view at every read would be quadratic.

#![cfg(feature = "client")]

use std::{
    future::Future,
    pin::pin,
    sync::{Mutex, Once},
};

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_net::{NetAnswer, NetOutput, NetYield};
use io_smtp::{
    coroutine::{Smtp, SmtpOutput, SmtpYield},
    rfc3207::starttls::smtp_start_tls,
    rfc5321::noop::smtp_noop,
};
use log::{LevelFilter, Log, Metadata, Record, set_logger, set_max_level};

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));
static INIT: Once = Once::new();
static SERIAL: Mutex<()> = Mutex::new(());

/// Keeps what follows `bytes: ` in the records of io-smtp.
struct Capture(Mutex<Vec<String>>);

impl Log for Capture {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }

    fn log(&self, record: &Record) {
        if !record.target().starts_with("io_smtp") {
            return;
        }

        let message = record.args().to_string();

        if let Some((_, bytes)) = message.split_once("bytes: ") {
            self.0.lock().unwrap().push(bytes.to_owned());
        }
    }

    fn flush(&self) {}
}

/// What `coroutine` traces when `reply` comes in reads of `piece` bytes.
fn traced<F: Future>(coroutine: F, reply: &[u8], piece: usize) -> String {
    INIT.call_once(|| {
        set_logger(&CAPTURE).unwrap();
        set_max_level(LevelFilter::Trace);
    });

    CAPTURE.0.lock().unwrap().clear();

    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(4096, 64 * 1024));
    let mut rest = reply;

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Write(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))))
                }
                SmtpYield::Net(NetYield::Read(params)) => {
                    let n = piece.min(rest.len());
                    answer.spare(params.handle).unwrap()[..n].copy_from_slice(&rest[..n]);
                    rest = &rest[n..];
                    answer.filled(params.handle, n);
                }
                _ => unreachable!("reads and writes only"),
            },
            PumpState::Complete(output) => break output,
        }
    };

    drop(output);
    CAPTURE.0.lock().unwrap().concat()
}

#[test]
fn a_reply_read_in_pieces_is_traced_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|err| err.into_inner());
    let reply = b"250-first line\r\n250-second line\r\n250 last line\r\n";
    let noop = smtp_noop(Io::<Smtp>::new(), Handle(0));

    assert_eq!(traced(noop, reply, 5), escaped(reply));
}

#[test]
fn a_starttls_reply_read_in_pieces_is_traced_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|err| err.into_inner());
    let reply = b"220-ready\r\n220 go ahead\r\n";
    let starttls = smtp_start_tls(Io::<Smtp>::new(), Handle(0));

    assert_eq!(traced(starttls, reply, 3), escaped(reply));
}

/// `reply`, printable ASCII and CRLF only, as the trace log escapes it.
fn escaped(reply: &[u8]) -> String {
    String::from_utf8(reply.to_vec())
        .unwrap()
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}
