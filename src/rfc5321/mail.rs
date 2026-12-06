//! SMTP MAIL FROM coroutine; opens a mail transaction.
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
//!     rfc5321::{SmtpReversePath, mail::smtp_mail},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, EHLO consumed)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let reverse_path = SmtpReversePath::Null;
//! let coroutine = pin!(smtp_mail(Io::<Smtp>::new(), Handle(0), &reverse_path, &[]));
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
//!                 _ => unreachable!("MAIL FROM only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{SmtpParameter, SmtpReplyCode, SmtpReversePath},
    send::{SmtpCommandSendError, smtp_command_send_owned},
};
use io_free::{io::Io, net::Handle};

/// The MAIL FROM command (RFC 5321 §4.1.1.2).
pub struct SmtpMailCommand<'a> {
    /// The sender's reverse path (may be the null path `<>`).
    pub reverse_path: SmtpReversePath<'a>,
    /// Optional ESMTP parameters (e.g. `SIZE=`, `BODY=`).
    pub parameters: Vec<SmtpParameter<'a>>,
}

impl<'a> From<SmtpMailCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpMailCommand<'a>) -> Vec<u8> {
        let mut buf = String::from("MAIL FROM:");
        buf.push_str(&cmd.reverse_path.to_string());
        for p in cmd.parameters {
            buf.push(' ');
            buf.push_str(&p.to_string());
        }
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Failure causes during the SMTP MAIL FROM exchange.
#[derive(Clone, Debug)]
pub enum SmtpMailError {
    /// The server rejected the MAIL FROM command.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpMailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP MAIL FROM failed: rejected {code} {message}")
            }
            Self::Send(_) => f.write_str("SMTP MAIL FROM failed"),
        }
    }
}

impl Error for SmtpMailError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SmtpCommandSendError> for SmtpMailError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `MAIL FROM:<reverse-path>`, with its ESMTP parameters when
/// `parameters` is not empty (e.g. `SIZE=`, `BODY=`, DSN).
pub async fn smtp_mail<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    reverse_path: &SmtpReversePath<'_>,
    parameters: &[SmtpParameter<'_>],
) -> Result<(), SmtpMailError> {
    let command: Vec<u8> = SmtpMailCommand {
        reverse_path: reverse_path.clone(),
        parameters: parameters.to_vec(),
    }
    .into();

    let response = smtp_command_send_owned(io, handle, command).await?;

    if response.code == SmtpReplyCode::OK {
        debug!("mail from accepted");
        return Ok(());
    }

    let code = response.code.code();
    let message = response.message();
    Err(SmtpMailError::Rejected { code, message })
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::{SmtpReversePath, mail::*},
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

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
        let SmtpMailError::Rejected { code, message } = err else {
            panic!("expected SmtpMailError::Rejected, got {err:?}");
        };
        assert_eq!(code, 550);
        assert_eq!(message, "mailbox unavailable");
    }

    #[test]
    fn eof_returns_eof_error() {
        let path = null_path();
        let steps = [Write(b"MAIL FROM:<>\r\n"), Read(b"")];

        let err = script(smtp_mail(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpMailError::Send(SmtpCommandSendError::Eof)
        ));
    }
}
