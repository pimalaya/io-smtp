//! SMTP raw passthrough coroutine; sends an arbitrary command line
//! and returns the server reply verbatim.
//!
//! Reserved for simple request/reply commands (`NOOP`, `VRFY`, `HELP`,
//! `RSET`, ...); do not use for `DATA` or `STARTTLS`, which switch the
//! stream into a different mode.
//!
//! The line is sent as given, unlike the arguments of the typed
//! commands: a CR or LF in it starts another command, so never build
//! it from a string the caller does not control.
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
//!     rfc5321::raw::smtp_raw,
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, SMTP-handshaked)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let coroutine = pin!(smtp_raw(Io::<Smtp>::new(), Handle(0), "VRFY postmaster"));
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
//!                 _ => unreachable!("a raw command only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! let reply = output.unwrap();
//! print!("{reply}");
//! ```

use core::{error::Error, fmt, fmt::Write};

use alloc::{borrow::Cow, string::String, vec::Vec};

use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    send::{SmtpCommandSendError, smtp_command_send_owned},
};
use io_free::{io::Io, net::Handle};

/// An arbitrary raw SMTP command line, without the trailing CRLF.
pub struct SmtpRawCommand<'a> {
    /// The command line to send, as given; CRLF is appended on
    /// serialisation.
    pub line: Cow<'a, str>,
}

impl<'a> From<SmtpRawCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpRawCommand<'a>) -> Vec<u8> {
        let mut buf = cmd.line.into_owned();
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Failure causes during the SMTP raw exchange.
#[derive(Clone, Debug)]
pub enum SmtpRawError {
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpRawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send(_) => f.write_str("SMTP raw command failed"),
        }
    }
}

impl Error for SmtpRawError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
        }
    }
}

impl From<SmtpCommandSendError> for SmtpRawError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends an arbitrary command line, without its CRLF, and returns the
/// reply verbatim, rebuilt line by line from the parsed response.
///
/// Any reply code is an answer, 4xx and 5xx included; only transport
/// and parse failures are errors.
pub async fn smtp_raw<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    line: &str,
) -> Result<String, SmtpRawError> {
    let command: Vec<u8> = SmtpRawCommand {
        line: Cow::Borrowed(line),
    }
    .into();

    let response = smtp_command_send_owned(io, handle, command).await?;
    let lines = response.lines.as_ref();
    let last = lines.len() - 1;

    let mut reply = String::new();

    for (i, line) in lines.iter().enumerate() {
        let sep = if i == last { ' ' } else { '-' };
        let _ = write!(reply, "{}{sep}{line}\r\n", response.code);
    }

    debug!("raw reply received");
    trace!("{reply:?}");
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::raw::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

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
