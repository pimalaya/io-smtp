//! SMTP DATA coroutine; sends the message body terminated by
//! `<CR><LF>.<CR><LF>`, every line ending as CRLF and dot-stuffing applied.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc5321::data::smtp_data,
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, MAIL/RCPT done)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let message = b"Subject: hi\r\n\r\nhello\r\n";
//! let coroutine = pin!(smtp_data(Io::<Smtp>::new(), Handle(0), message));
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request: ask, mut answer } => {
//!             match ask {
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
//!                 }
//!                 _ => unreachable!("DATA only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use alloc::{string::String, vec::Vec};
use core::{error::Error, fmt, mem};

use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::SmtpReplyCode,
    scan::position,
    send::{SmtpCommandSendError, response_read, smtp_command_send},
};
use io_free::{
    io::{Io, WRITE_CHUNK},
    net::Handle,
};

const CR: u8 = b'\r';
const LF: u8 = b'\n';
const CRLF: &[u8] = b"\r\n";

/// Failure causes during the SMTP DATA exchange.
#[derive(Clone, Debug)]
pub enum SmtpDataError {
    /// The server rejected the DATA command itself.
    CommandRejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The server rejected the message body.
    BodyRejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The underlying command exchange failed, the terminator not sent.
    Send(SmtpCommandSendError),
    /// The terminator went out but its reply failed: the server may have
    /// taken the message, so sending it again may deliver it twice.
    Unconfirmed(SmtpCommandSendError),
}

impl fmt::Display for SmtpDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommandRejected { code, message } => {
                write!(f, "SMTP DATA command failed: rejected {code} {message}")
            }
            Self::BodyRejected { code, message } => {
                write!(f, "SMTP DATA body failed: rejected {code} {message}")
            }
            Self::Send(_) => f.write_str("SMTP DATA failed"),
            Self::Unconfirmed(_) => f.write_str("SMTP DATA body sent, reply failed"),
        }
    }
}

impl Error for SmtpDataError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) | Self::Unconfirmed(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SmtpCommandSendError> for SmtpDataError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `DATA`, then `message` (the complete email, headers plus body)
/// and its terminator.
///
/// The pieces of the body ([`SmtpDataPieces`]) are copied once, into
/// write requests of [`WRITE_CHUNK`] bytes handed to the host one at a
/// time: the heap holds one chunk of the message, whatever its size or
/// its line endings.
///
/// A failure once the terminator went out is
/// [`SmtpDataError::Unconfirmed`], whatever writes the body took: a host
/// tells a message possibly delivered from one never sent by this
/// variant, not by the bytes it wrote.
pub async fn smtp_data<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    message: &[u8],
) -> Result<(), SmtpDataError> {
    let response = smtp_command_send(io, handle, &[b"DATA\r\n"]).await?;

    if response.code != SmtpReplyCode::START_MAIL_INPUT {
        let code = response.code.code();
        let message = response.message();
        return Err(SmtpDataError::CommandRejected { code, message });
    }

    debug!("data accepted, sending body");

    let mut chunk = Vec::with_capacity(message.len().saturating_add(5).min(WRITE_CHUNK));

    for mut piece in SmtpDataPieces::new(message) {
        while !piece.is_empty() {
            if chunk.capacity() == 0 {
                chunk.reserve_exact(WRITE_CHUNK);
            }

            let room = WRITE_CHUNK - chunk.len();
            let (now, rest) = piece.split_at(room.min(piece.len()));
            chunk.extend_from_slice(now);
            piece = rest;

            if chunk.len() == WRITE_CHUNK {
                io.write_owned(handle, mem::take(&mut chunk))
                    .await
                    .map_err(SmtpCommandSendError::from)?;
            }
        }
    }

    io.write_owned(handle, chunk)
        .await
        .map_err(SmtpCommandSendError::from)?;

    debug!("body sent, awaiting response");

    let response = response_read(io, handle)
        .await
        .map_err(SmtpDataError::Unconfirmed)?;

    debug!("response parsed");
    trace!("{response:?}");

    if response.code == SmtpReplyCode::OK {
        debug!("body accepted");
        return Ok(());
    }

    let code = response.code.code();
    let message = response.message();
    Err(SmtpDataError::BodyRejected { code, message })
}

/// The DATA body as slices: every bare CR and bare LF becomes CRLF, a
/// dot starting a line is doubled, the last line is ended, then the `.`
/// line closes the body.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-2.3.8>,
/// <https://datatracker.ietf.org/doc/html/rfc5321#section-4.5.2>
pub struct SmtpDataPieces<'a> {
    message: &'a [u8],
    copied: usize,
    queue: [&'a [u8]; 3],
    head: usize,
    queued: usize,
    started: bool,
    done: bool,
}

impl<'a> SmtpDataPieces<'a> {
    /// Splits `message` into the pieces of its DATA body.
    pub fn new(message: &'a [u8]) -> Self {
        Self {
            message,
            copied: 0,
            queue: [&[]; 3],
            head: 0,
            queued: 0,
            started: false,
            done: false,
        }
    }

    fn push(&mut self, piece: &'a [u8]) {
        self.queue[self.queued] = piece;
        self.queued += 1;
    }
}

impl<'a> Iterator for SmtpDataPieces<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            if self.head < self.queued {
                let piece = self.queue[self.head];
                self.head += 1;

                if piece.is_empty() {
                    continue;
                }

                return Some(piece);
            }

            if self.done {
                return None;
            }

            self.head = 0;
            self.queued = 0;
            let message = self.message;

            if !self.started {
                self.started = true;

                if message.first() == Some(&b'.') {
                    self.push(b".");
                }

                continue;
            }

            let Some((i, end, dot)) = rewrite_find(message, self.copied) else {
                self.push(&message[self.copied..]);

                let ended = match self.copied < message.len() {
                    true => message.ends_with(CRLF),
                    false => !message.is_empty(),
                };

                if !ended {
                    self.push(CRLF);
                }

                self.push(b".\r\n");
                self.done = true;
                continue;
            };

            self.push(&message[self.copied..i]);
            self.push(CRLF);

            if dot {
                self.push(b".");
            }

            self.copied = end;
        }
    }
}

/// The first line ending from `at` the DATA body rewrites, a bare CR, a
/// bare LF or a CRLF before a dot: its start, its end, and whether a dot
/// follows it.
///
/// The CRLFs left as they are, a message's every line, are skipped here in
/// a loop over [`position`] rather than one [`SmtpDataPieces::next`] round
/// each.
fn rewrite_find(message: &[u8], mut at: usize) -> Option<(usize, usize, bool)> {
    loop {
        let i = at + position(&message[at..], |b| (b == CR) | (b == LF))?;

        match message.get(i..i + 3) {
            Some([CR, LF, b'.']) => return Some((i, i + 2, true)),
            Some([CR, LF, _]) => at = i + 2,
            None if &message[i..] == CRLF => return None,
            _ => return Some((i, i + 1, message.get(i + 1) == Some(&b'.'))),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::{error::Error, pin::pin};

    use alloc::vec::Vec;

    use crate::{
        coroutine::{
            Smtp, SmtpOutput, SmtpYield,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::data::*,
        send::SmtpCommandSendError,
    };
    use io_free::{
        buffer::ReadBuffer,
        io::{Io, WRITE_CHUNK},
        net::{NetError, NetOutput, NetWrite, NetYield},
        pump::{Pump, PumpState},
    };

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

    /// Messages longer than a block of [`crate::scan::position`], so that
    /// line endings fall anywhere in its sixteen-byte blocks and across
    /// them: a seeded stream of mostly CRLF lines, with bare endings and
    /// leading dots.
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
