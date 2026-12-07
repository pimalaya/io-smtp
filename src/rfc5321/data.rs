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
    rfc5321::reply_code::SmtpReplyCode,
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
