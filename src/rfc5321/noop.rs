//! # SMTP NOOP (RFC 5321 §4.1.1.9)
//!
//! A keep-alive or round-trip probe.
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
//!     rfc5321::noop::smtp_noop,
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
//! let coroutine = pin!(smtp_noop(Io::<Smtp>::new(), Handle(0)));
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
//!                 _ => unreachable!("NOOP only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use alloc::{string::String, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{reply_code::SmtpReplyCode, string::SmtpString},
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send},
};

/// The NOOP command (RFC 5321 §4.1.1.9).
pub struct SmtpNoopCommand<'a> {
    /// Optional string argument; servers must ignore it.
    pub string: Option<SmtpString<'a>>,
}

impl<'a> From<SmtpNoopCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpNoopCommand<'a>) -> Vec<u8> {
        let mut buf = String::from("NOOP");

        if let Some(s) = cmd.string {
            buf.push(' ');
            buf.push_str(s.as_ref());
        }

        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Sends `NOOP`.
pub async fn smtp_noop<V: SmtpIo>(io: Io<V>, handle: Handle) -> Result<(), SmtpCommandError> {
    let reply = smtp_command_send(io, handle, b"NOOP\r\n").await;
    smtp_command_reply("NOOP", reply, &[SmtpReplyCode::OK])?;

    debug!("noop accepted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::rfc5321::{
        noop::SmtpNoopCommand, string::SmtpString, syntax_error::SmtpSyntaxError,
    };

    #[test]
    fn noop_string_crlf() {
        let err = SmtpString::try_from("x\r\nMAIL FROM:<>").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::String);

        let string = SmtpString::try_from("\"still here\"").unwrap();
        let wire: Vec<u8> = SmtpNoopCommand {
            string: Some(string),
        }
        .into();

        assert_eq!(wire, b"NOOP \"still here\"\r\n");
    }
}
