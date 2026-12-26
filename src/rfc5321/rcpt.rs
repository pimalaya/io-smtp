//! # SMTP RCPT TO (RFC 5321 §4.1.1.3)
//!
//! Declares one recipient.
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
//!     rfc5321::{path::SmtpForwardPath, mailbox::SmtpMailbox, rcpt::smtp_rcpt},
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, MAIL FROM accepted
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
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{parameter::SmtpParameter, path::SmtpForwardPath, reply_code::SmtpReplyCode},
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send},
};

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

/// Sends `RCPT TO:<forward-path>` and its ESMTP parameters, if any.
pub async fn smtp_rcpt<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    forward_path: &SmtpForwardPath<'_>,
    parameters: &[SmtpParameter<'_>],
) -> Result<(), SmtpCommandError> {
    let command: Vec<u8> = SmtpRcptCommand {
        forward_path: forward_path.clone(),
        parameters: parameters.to_vec(),
    }
    .into();

    let accepted = [
        SmtpReplyCode::OK,
        SmtpReplyCode::USER_NOT_LOCAL_WILL_FORWARD,
    ];

    let reply = smtp_command_send(io, handle, command).await;
    smtp_command_reply("RCPT TO", reply, &accepted)?;

    debug!("rcpt to accepted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use crate::rfc5321::{
        ehlo_domain::SmtpEhloDomain, local_part::SmtpLocalPart, mailbox::SmtpMailbox,
        parameter::SmtpParameter, path::SmtpForwardPath, rcpt::SmtpRcptCommand,
        syntax_error::SmtpSyntaxError,
    };

    #[test]
    fn rcpt_to_orcpt_plus() {
        let mailbox = SmtpMailbox::try_from("a@x").unwrap();
        let orcpt = SmtpParameter::orcpt_rfc822("a+b@x").unwrap();
        let wire = rcpt(mailbox, vec![orcpt]);

        assert_eq!(wire, b"RCPT TO:<a@x> ORCPT=rfc822;a+2Bb@x\r\n");
    }

    #[test]
    fn rcpt_to_local_part_space() {
        let err = SmtpMailbox::try_from("john doe@x").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::LocalPart);

        let mailbox = SmtpMailbox {
            local_part: SmtpLocalPart::quote("john doe").unwrap(),
            domain: SmtpEhloDomain::try_from("x").unwrap(),
        };

        assert_eq!(rcpt(mailbox, Vec::new()), b"RCPT TO:<\"john doe\"@x>\r\n");
    }

    fn rcpt(mailbox: SmtpMailbox<'_>, parameters: Vec<SmtpParameter<'_>>) -> Vec<u8> {
        let command = SmtpRcptCommand {
            forward_path: SmtpForwardPath(mailbox),
            parameters,
        };

        command.into()
    }
}
