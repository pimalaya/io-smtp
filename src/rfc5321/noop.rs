//! SMTP NOOP coroutine, useful as keep-alive or round-trip probe.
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
//!     rfc5321::noop::smtp_noop,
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
//! let coroutine = pin!(smtp_noop(Io::<Smtp>::new(), Handle(0)));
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
//!                 _ => unreachable!("NOOP only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{SmtpReplyCode, SmtpString},
    send::{SmtpCommandSendError, smtp_command_send},
};
use io_free::{io::Io, net::Handle};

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

/// Failure causes during the SMTP NOOP exchange.
#[derive(Clone, Debug)]
pub enum SmtpNoopError {
    /// The server rejected the NOOP command.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpNoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP NOOP failed: rejected {code} {message}")
            }
            Self::Send(_) => f.write_str("SMTP NOOP failed"),
        }
    }
}

impl Error for SmtpNoopError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SmtpCommandSendError> for SmtpNoopError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `NOOP`.
pub async fn smtp_noop<V: SmtpIo>(io: Io<V>, handle: Handle) -> Result<(), SmtpNoopError> {
    let response = smtp_command_send(io, handle, &[b"NOOP\r\n"]).await?;

    if response.code == SmtpReplyCode::OK {
        debug!("noop accepted");
        return Ok(());
    }

    let code = response.code.code();
    let message = response.message();
    Err(SmtpNoopError::Rejected { code, message })
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::noop::*,
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"NOOP\r\n"), Read(b"250 OK\r\n")];
        script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"500 syntax error\r\n")];
        let err = script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        let SmtpNoopError::Rejected { code, message } = err else {
            panic!("expected SmtpNoopError::Rejected, got {err:?}");
        };
        assert_eq!(code, 500);
        assert_eq!(message, "syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"")];
        let err = script(smtp_noop(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpNoopError::Send(SmtpCommandSendError::Eof)
        ));
    }
}
