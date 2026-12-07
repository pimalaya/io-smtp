//! SMTP STARTTLS coroutine. RFC 3207 §4 forbids bytes past the `220`
//! reply, so their presence is a STARTTLS-injection signal: the coroutine
//! fails with [`SmtpStartTlsError::Injection`] and the upgrade must not
//! happen.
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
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
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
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

use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::reply_code::SmtpReplyCode,
    send::{SmtpCommandSendError, response_read},
};
use io_free::{io::Io, net::Handle};

/// Failure causes during the SMTP STARTTLS handshake.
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
    /// RFC 3207 §4 forbids them, so their presence means an attacker
    /// injected plaintext the stream would read as if sent over TLS. The
    /// bytes stay unread in the host's buffer: the stream must not be
    /// upgraded, nor that buffer read once it is.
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

/// Sends `STARTTLS` and reads its 220 reply, failing with
/// [`SmtpStartTlsError::Injection`] when the server sent bytes past it.
///
/// The reply is read as any other, the bytes past it left unread in the
/// host's buffer. Here they arrived early and from an attacker (RFC 3207
/// §4). A rejection code comes first, then the injection: the refusal is
/// the coroutine's, so no caller can upgrade the stream past them by
/// ignoring a count.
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
