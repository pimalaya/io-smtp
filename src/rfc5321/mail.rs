//! # SMTP MAIL FROM (RFC 5321 §4.1.1.2)
//!
//! Opens a mail transaction.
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
//!     rfc5321::{path::SmtpReversePath, mail::smtp_mail},
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, EHLO done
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
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{parameter::SmtpParameter, path::SmtpReversePath, reply_code::SmtpReplyCode},
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send},
};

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

/// Sends `MAIL FROM:<reverse-path>` and its ESMTP parameters, if any.
pub async fn smtp_mail<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    reverse_path: &SmtpReversePath<'_>,
    parameters: &[SmtpParameter<'_>],
) -> Result<(), SmtpCommandError> {
    let command: Vec<u8> = SmtpMailCommand {
        reverse_path: reverse_path.clone(),
        parameters: parameters.to_vec(),
    }
    .into();

    let reply = smtp_command_send(io, handle, command).await;
    smtp_command_reply("MAIL FROM", reply, &[SmtpReplyCode::OK])?;

    debug!("mail from accepted");
    Ok(())
}
