//! # STARTTLS
//!
//! The STARTTLS coroutine. RFC 3207 §4 forbids bytes past the 220 reply, so
//! any of them fails it with [`SmtpStartTlsError::Injection`]: no upgrade.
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
//!     rfc3207::starttls::smtp_start_tls,
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // Ready stream needed (TCP-connected, plain SMTP, greeting + EHLO done)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let coroutine = pin!(smtp_start_tls(Io::<Smtp>::new(), Handle(0)));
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
//!                 _ => unreachable!("STARTTLS only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! // An error, injection included, refuses the upgrade.
//! output.unwrap();
//! // Now upgrade `stream` to TLS before sending further SMTP commands.
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use io_free::{buffer::Handle, io::Io};
use io_net::NetAsk;
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::reply_code::SmtpReplyCode,
    send::{SmtpCommandSendError, response_read},
};

/// The failure of [`smtp_start_tls`].
#[derive(Clone, Debug)]
pub enum SmtpStartTlsError {
    /// The server rejected the STARTTLS command.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The server sent bytes past its 220 reply.
    ///
    /// An attacker injected plaintext the stream would read as if sent over
    /// TLS (RFC 3207 §4). The bytes stay unread: neither upgrade the stream
    /// nor read that buffer once upgraded.
    Injection,
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpStartTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP STARTTLS failed: rejected {code} {message}")
            }
            Self::Injection => f.write_str(
                "SMTP STARTTLS failed: bytes past the 220 reply, refusing the TLS upgrade",
            ),
            Self::Send(_) => f.write_str("SMTP STARTTLS failed"),
        }
    }
}

impl Error for SmtpStartTlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SmtpCommandSendError> for SmtpStartTlsError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `STARTTLS` and reads its 220 reply.
///
/// A rejection comes first, then [`SmtpStartTlsError::Injection`] for bytes
/// past the reply: the refusal is the coroutine's own, so no caller can
/// upgrade past them by ignoring a count.
pub async fn smtp_start_tls<V: SmtpIo>(io: Io<V>, handle: Handle) -> Result<(), SmtpStartTlsError> {
    io.write(handle, &[b"STARTTLS\r\n"])
        .await
        .map_err(SmtpCommandSendError::from)?;
    debug!("starttls sent, awaiting response");

    let response = response_read(io, handle).await?;

    if response.code != SmtpReplyCode::SERVICE_READY {
        let code = response.code.code();
        let message = response.message();
        return Err(SmtpStartTlsError::Rejected { code, message });
    }

    if io.peek(handle, |view| !view.data().is_empty()).await {
        debug!("starttls reply followed by unread bytes, refusing the upgrade");
        return Err(SmtpStartTlsError::Injection);
    }

    debug!("starttls accepted, ready to upgrade");
    Ok(())
}
