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
//!     net::Handle,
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
//!                 SmtpYield::Write((_, bytes)) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Write(Ok(())));
//!                 }
//!                 SmtpYield::Read((handle, _)) => {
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
    rfc5321::SmtpReplyCode,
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

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::vec::Vec;

    use crate::{
        coroutine::{
            Smtp, SmtpOutput, SmtpYield,
            script::{HANDLE, Step::*, script},
        },
        rfc3207::starttls::*,
        send::{SMTP_MAX_REPLY_LEN, SmtpCommandSendError},
    };
    use io_free::{
        buffer::{HostBuffers, ReadBuffer},
        io::Io,
        net::NetError,
        pump::{Pump, PumpState},
    };

    #[test]
    fn ready_reply_succeeds() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"220 ready\r\n")];
        script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn multi_line_ready_reply_succeeds() {
        let steps = [
            Write(b"STARTTLS\r\n"),
            Read(b"220-server.example.com\r\n220 ready\r\n"),
        ];
        script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn bytes_past_a_bare_code_reply_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220\r\nRSET\r\n"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The injected command rides in the same TCP segment as the 220
    /// reply, so the server would replay it inside the TLS session; the
    /// coroutine refuses the upgrade and leaves it unread.
    #[test]
    fn bytes_past_the_reply_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220 ready\r\nRSET\r\n"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The reply ends in a later read than it started, the injected
    /// command riding in that later read.
    #[test]
    fn bytes_past_a_split_reply_refuse_the_upgrade() {
        let reads: [&[u8]; 3] = [b"220-server.example.com\r\n", b"220 rea", b"dy\r\nRSET\r\n"];

        let (output, unread) = starttls_over(&reads);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The reply's CRLF is split across two reads, the injected command
    /// following its LF.
    #[test]
    fn bytes_past_a_split_crlf_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220 ready\r", b"\nRSET\r\n"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// Only the first bytes of the injected command came with the reply:
    /// they are enough to refuse the upgrade.
    #[test]
    fn partial_bytes_past_the_reply_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220 ready\r\nRS"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RS");
    }

    /// A rejection followed by bytes is reported as the rejection: the
    /// code comes first, the injection only on a 220.
    #[test]
    fn a_rejection_comes_before_the_bytes_past_it() {
        let (output, unread) = starttls_over(&[b"454 not now\r\nRSET\r\n"]);
        assert!(matches!(
            output,
            Err(SmtpStartTlsError::Rejected { code: 454, .. })
        ));
        assert_eq!(unread, b"RSET\r\n");
    }

    #[test]
    fn endless_reply_returns_too_large() {
        let line = [b"220-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [Write(b"STARTTLS\r\n"), ReadForever(&line)];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN))
        ));
    }

    #[test]
    fn partial_reply_re_yields_read() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"220 rea"), Read(b"dy\r\n")];
        script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"454 TLS not available\r\n")];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        let SmtpStartTlsError::Rejected { code, message } = err else {
            panic!("expected SmtpStartTlsError::Rejected, got {err:?}");
        };
        assert_eq!(code, 454);
        assert_eq!(message, "TLS not available");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"")];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// Runs STARTTLS over `reads`, returning its output and the bytes it
    /// left unread in the host's buffer, which the scripted host does not
    /// expose.
    fn starttls_over(reads: &[&[u8]]) -> (Result<(), SmtpStartTlsError>, Vec<u8>) {
        let coroutine = pin!(smtp_start_tls(Io::<Smtp>::new(), HANDLE));
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(64, 1024 * 1024));
        let mut reads = reads.iter();

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Write((_, pieces)) => {
                        assert_eq!(pieces, b"STARTTLS\r\n");
                        answer.reply(SmtpOutput::Write(Ok(())));
                    }
                    SmtpYield::Read((handle, _)) => {
                        let bytes = reads.next().expect("unexpected read");
                        let spare = answer.spare(handle).expect("read buffer full");
                        spare[..bytes.len()].copy_from_slice(bytes);
                        answer.filled(handle, bytes.len());
                    }
                    _ => panic!("STARTTLS only reads and writes"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        assert!(reads.next().is_none(), "reads never asked");

        let output = output;
        let unread = pump.buffers().view(HANDLE).data().to_vec();
        (output, unread)
    }

    #[test]
    fn a_failed_write_returns_net_error() {
        let steps = [Fail(NetError::Interrupted)];

        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::Net(NetError::Interrupted))
        ));
    }

    #[test]
    fn a_failed_read_returns_net_error() {
        let steps = [Write(b"STARTTLS\r\n"), Fail(NetError::TimedOut)];

        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::Net(NetError::TimedOut))
        ));
    }

    /// A complete reply that is no SMTP reply fails as such, before any
    /// upgrade.
    #[test]
    fn an_unparsable_reply_fails_the_exchange() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"2x0 ready\r\n")];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(
            matches!(
                err,
                SmtpStartTlsError::Send(SmtpCommandSendError::ParseResponse(_))
            ),
            "{err:?}"
        );
    }
}
