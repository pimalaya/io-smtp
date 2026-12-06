//! SMTP RCPT TO coroutine; declares one recipient.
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
//!     rfc5321::{SmtpForwardPath, SmtpMailbox, rcpt::smtp_rcpt},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, MAIL FROM accepted)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let mailbox = SmtpMailbox::try_from("alice@example.com").unwrap();
//! let forward_path = SmtpForwardPath(mailbox);
//! let coroutine = pin!(smtp_rcpt(Io::<Smtp>::new(), Handle(0), &forward_path, &[]));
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
//!                 _ => unreachable!("RCPT TO only reads and writes"),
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
    rfc5321::{SmtpForwardPath, SmtpParameter, SmtpReplyCode},
    send::{SmtpCommandSendError, smtp_command_send_owned},
};
use io_free::{io::Io, net::Handle};

/// The RCPT TO command (RFC 5321 §4.1.1.3).
pub struct SmtpRcptCommand<'a> {
    /// The recipient's forward path.
    pub forward_path: SmtpForwardPath<'a>,
    /// Optional ESMTP parameters (e.g. DSN `NOTIFY=`, `ORCPT=`).
    pub parameters: Vec<SmtpParameter<'a>>,
}

impl<'a> From<SmtpRcptCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpRcptCommand<'a>) -> Vec<u8> {
        let mut buf = String::from("RCPT TO:");
        buf.push_str(&cmd.forward_path.to_string());
        for p in cmd.parameters {
            buf.push(' ');
            buf.push_str(&p.to_string());
        }
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Failure causes during the SMTP RCPT TO exchange.
#[derive(Clone, Debug)]
pub enum SmtpRcptError {
    /// The server rejected the RCPT TO command.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpRcptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP RCPT TO failed: rejected {code} {message}")
            }
            Self::Send(_) => f.write_str("SMTP RCPT TO failed"),
        }
    }
}

impl Error for SmtpRcptError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SmtpCommandSendError> for SmtpRcptError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `RCPT TO:<forward-path>`, with its ESMTP parameters when
/// `parameters` is not empty (e.g. DSN `NOTIFY=`, `ORCPT=`).
pub async fn smtp_rcpt<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    forward_path: &SmtpForwardPath<'_>,
    parameters: &[SmtpParameter<'_>],
) -> Result<(), SmtpRcptError> {
    let command: Vec<u8> = SmtpRcptCommand {
        forward_path: forward_path.clone(),
        parameters: parameters.to_vec(),
    }
    .into();

    let response = smtp_command_send_owned(io, handle, command).await?;

    if response.code == SmtpReplyCode::OK
        || response.code == SmtpReplyCode::USER_NOT_LOCAL_WILL_FORWARD
    {
        debug!("rcpt to accepted");
        return Ok(());
    }

    let code = response.code.code();
    let message = response.message();
    Err(SmtpRcptError::Rejected { code, message })
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::{SmtpForwardPath, SmtpMailbox, rcpt::*},
        send::SmtpCommandSendError,
    };
    use io_free::io::Io;

    fn forward_path() -> SmtpForwardPath<'static> {
        SmtpForwardPath(SmtpMailbox::try_from("alice@example.com").unwrap())
    }

    #[test]
    fn success_returns_ok() {
        let path = forward_path();
        let steps = [
            Write(b"RCPT TO:<alice@example.com>\r\n"),
            Read(b"250 recipient ok\r\n"),
        ];

        script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap();
    }

    #[test]
    fn forwarded_returns_ok() {
        let path = forward_path();
        let steps = [
            Write(b"RCPT TO:<alice@example.com>\r\n"),
            Read(b"251 user not local, forwarding\r\n"),
        ];

        script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let path = forward_path();
        let steps = [
            Write(b"RCPT TO:<alice@example.com>\r\n"),
            Read(b"550 no such user\r\n"),
        ];

        let err = script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        let SmtpRcptError::Rejected { code, message } = err else {
            panic!("expected SmtpRcptError::Rejected, got {err:?}");
        };
        assert_eq!(code, 550);
        assert_eq!(message, "no such user");
    }

    #[test]
    fn eof_returns_eof_error() {
        let path = forward_path();
        let steps = [Write(b"RCPT TO:<alice@example.com>\r\n"), Read(b"")];

        let err = script(smtp_rcpt(Io::<Smtp>::new(), HANDLE, &path, &[]), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpRcptError::Send(SmtpCommandSendError::Eof)
        ));
    }
}
