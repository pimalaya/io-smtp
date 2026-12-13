//! # SMTP HELO (RFC 5321 §4.1.1.1)
//!
//! The legacy handshake, only for a server rejecting EHLO with 500 or 502:
//! prefer [`smtp_ehlo`](crate::rfc5321::ehlo::smtp_ehlo).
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
//!     rfc5321::{domain::SmtpDomain, helo::smtp_helo},
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, greeting read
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
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{domain::SmtpDomain, reply_code::SmtpReplyCode},
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send},
};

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

    let reply = smtp_command_send(io, handle, command).await;
    smtp_command_reply("HELO", reply, &[SmtpReplyCode::OK])?;

    debug!("helo accepted");
    Ok(())
}
