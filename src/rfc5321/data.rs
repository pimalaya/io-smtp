//! # SMTP DATA (RFC 5321 §4.1.1.4)
//!
//! Sends the message, every line ending in CRLF and dot-stuffed, then the
//! final `<CR><LF>.<CR><LF>`.
//!
//! ## Example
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, MAIL FROM and RCPT TO accepted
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
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use core::{error::Error, fmt, mem};

use alloc::{string::String, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use io_net::{NET_WRITE_CHUNK, NetAsk};
use log::{debug, trace};
use memchr::memchr2;

use crate::{
    coroutine::SmtpIo,
    rfc5321::reply_code::SmtpReplyCode,
    send::{SmtpCommandSendError, response_read, smtp_command_send},
};

const CR: u8 = b'\r';
const LF: u8 = b'\n';
const CRLF: &[u8] = b"\r\n";

/// The failure of [`smtp_data`].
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
    /// The terminator went out, its reply failed: a resend may deliver twice.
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

/// Sends `DATA`, then `message` (headers and body) and its terminator.
///
/// The body goes in [`NET_WRITE_CHUNK`] writes, one at a time, so the heap
/// holds one chunk whatever the message. Only [`SmtpDataError::Unconfirmed`],
/// not the bytes written, tells a host the message may have been delivered.
pub async fn smtp_data<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    message: &[u8],
) -> Result<(), SmtpDataError> {
    let response = smtp_command_send(io, handle, b"DATA\r\n").await?;

    if response.code != SmtpReplyCode::START_MAIL_INPUT {
        let code = response.code.code();
        let message = response.message();
        return Err(SmtpDataError::CommandRejected { code, message });
    }

    debug!("data accepted, sending body");

    let mut chunk = Vec::with_capacity(message.len().saturating_add(5).min(NET_WRITE_CHUNK));

    for mut piece in SmtpDataPieces::new(message) {
        while !piece.is_empty() {
            if chunk.capacity() == 0 {
                chunk.reserve_exact(NET_WRITE_CHUNK);
            }

            let room = NET_WRITE_CHUNK - chunk.len();
            let (now, rest) = piece.split_at(room.min(piece.len()));
            chunk.extend_from_slice(now);
            piece = rest;

            if chunk.len() == NET_WRITE_CHUNK {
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

/// The DATA body as slices: line endings as CRLF, leading dots doubled.
///
/// The last line is ended, then the `.` line closes the body.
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

/// The next ending from `at` to rewrite: its start, its end, a dot after it.
///
/// A bare CR, a bare LF, or a CRLF before a dot. Kept CRLFs, every line of a
/// message, are skipped in a [`memchr2`] loop, not a [`SmtpDataPieces::next`]
/// round each.
fn rewrite_find(message: &[u8], mut at: usize) -> Option<(usize, usize, bool)> {
    loop {
        let i = at + memchr2(CR, LF, &message[at..])?;

        match message.get(i..i + 3) {
            Some([CR, LF, b'.']) => return Some((i, i + 2, true)),
            Some([CR, LF, _]) => at = i + 2,
            None if &message[i..] == CRLF => return None,
            _ => return Some((i, i + 1, message.get(i + 1) == Some(&b'.'))),
        }
    }
}
