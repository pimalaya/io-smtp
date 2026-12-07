//! SMTP HELO coroutine; legacy handshake. Prefer
//! [`crate::rfc5321::ehlo::smtp_ehlo`] and fall back to HELO only when the
//! server rejects EHLO with `500`/`502`.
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
//!     rfc5321::{SmtpDomain, helo::smtp_helo},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, greeting consumed)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let domain = SmtpDomain::try_from("example.com").unwrap();
//! let coroutine = pin!(smtp_helo(Io::<Smtp>::new(), Handle(0), &domain));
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
//!                 _ => unreachable!("HELO only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use alloc::{string::String, vec::Vec};

use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{SmtpDomain, SmtpReplyCode},
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send_owned},
};
use io_free::{io::Io, net::Handle};

/// The HELO command (RFC 5321 §4.1.1.1).
pub struct SmtpHeloCommand<'a> {
    /// The client's domain.
    pub domain: SmtpDomain<'a>,
}

impl<'a> From<SmtpHeloCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpHeloCommand<'a>) -> Vec<u8> {
        let mut buf = String::from("HELO ");
        buf.push_str(cmd.domain.as_ref());
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Sends `HELO <domain>`.
pub async fn smtp_helo<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    domain: &SmtpDomain<'_>,
) -> Result<(), SmtpCommandError> {
    let command: Vec<u8> = SmtpHeloCommand {
        domain: domain.clone(),
    }
    .into();

    let reply = smtp_command_send_owned(io, handle, command).await;
    smtp_command_reply("HELO", reply, &[SmtpReplyCode::OK])?;

    debug!("helo accepted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::{SmtpDomain, helo::*},
        send::{SmtpCommandFailure, SmtpCommandSendError},
    };
    use io_free::io::Io;

    fn domain() -> SmtpDomain<'static> {
        SmtpDomain::try_from("example.com").unwrap()
    }

    #[test]
    fn success_returns_ok() {
        let domain = domain();
        let steps = [
            Write(b"HELO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        script(smtp_helo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let domain = domain();
        let steps = [Write(b"HELO example.com\r\n"), Read(b"550 bad domain\r\n")];

        let err = script(smtp_helo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        let SmtpCommandFailure::Rejected { code, message } = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(*code, 550);
        assert_eq!(message, "bad domain");
    }

    #[test]
    fn eof_returns_eof_error() {
        let domain = domain();
        let steps = [Write(b"HELO example.com\r\n"), Read(b"")];

        let err = script(smtp_helo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(
            err.failure,
            SmtpCommandFailure::Send(SmtpCommandSendError::Eof)
        ));
    }
}
