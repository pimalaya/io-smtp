//! # SMTP raw command
//!
//! Sends a command line as given and returns the reply as is.
//!
//! For simple request and reply commands (`VRFY`, `HELP`), never `DATA` or
//! `STARTTLS`, which switch the stream to another mode. A CR or LF in the
//! line starts another command: never build it from a string the caller does
//! not control.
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
//!     rfc5321::raw::smtp_raw,
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, session open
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
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use core::{
    error::Error,
    fmt::{self, Write},
};

use alloc::{borrow::Cow, string::String, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    send::{SmtpCommandSendError, smtp_command_send},
};

/// The failure of [`smtp_raw`].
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

/// An arbitrary raw SMTP command line, without the trailing CRLF.
pub struct SmtpRawCommand<'a> {
    /// The command line, sent as given: serialisation appends CRLF.
    pub line: Cow<'a, str>,
}

impl<'a> From<SmtpRawCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpRawCommand<'a>) -> Vec<u8> {
        let mut buf = cmd.line.into_owned();
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Sends a command line, without its CRLF, and returns the reply verbatim.
///
/// The reply is rebuilt line by line from the parsed response. Any code is an
/// answer, 4xx and 5xx included: only transport and parse failures are errors.
pub async fn smtp_raw<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    line: &str,
) -> Result<String, SmtpRawError> {
    let command: Vec<u8> = SmtpRawCommand {
        line: Cow::Borrowed(line),
    }
    .into();

    let response = smtp_command_send(io, handle, command).await?;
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
