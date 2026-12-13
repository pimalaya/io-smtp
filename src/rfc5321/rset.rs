//! # SMTP RSET (RFC 5321 §4.1.1.5)
//!
//! Aborts the current mail transaction.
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
//!     rfc5321::rset::smtp_rset,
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
//! let coroutine = pin!(smtp_rset(Io::<Smtp>::new(), Handle(0)));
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
//!                 _ => unreachable!("RSET only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::reply_code::SmtpReplyCode,
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send},
};

/// Sends `RSET`, aborting the current mail transaction.
pub async fn smtp_rset<V: SmtpIo>(io: Io<V>, handle: Handle) -> Result<(), SmtpCommandError> {
    let reply = smtp_command_send(io, handle, b"RSET\r\n").await;
    smtp_command_reply("RSET", reply, &[SmtpReplyCode::OK])?;

    debug!("rset accepted");
    Ok(())
}
