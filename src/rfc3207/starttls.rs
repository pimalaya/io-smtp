//! SMTP STARTTLS coroutine; returns how many bytes the server sent past
//! the `220` reply. RFC 3207 §6 forbids trailing bytes, so a non-zero
//! count is a STARTTLS-injection signal: refuse the upgrade.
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
//!     coroutine::{Smtp, SmtpReply, SmtpYield},
//!     rfc3207::starttls::smtp_start_tls,
//! };
//! use pimalaya_coroutine::{buffer::ReadBuffer, io::Io, net::Handle, pump::Pump};
//!
//! // Ready stream needed (TCP-connected, plain SMTP, greeting + EHLO done)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let coroutine = pin!(smtp_start_tls(Io::<Smtp>::new(), Handle(0)));
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! while let Some((ask, mut answer)) = pump.resume() {
//!     match ask {
//!         SmtpYield::Write((_, bytes)) => {
//!             stream.write_all(&bytes).unwrap();
//!             answer.reply(SmtpReply::Write(Ok(())));
//!         }
//!         SmtpYield::Read((handle, _)) => {
//!             let spare = answer.spare(handle).unwrap();
//!             let n = stream.read(spare).unwrap();
//!             answer.filled(handle, n);
//!         }
//!         _ => unreachable!("STARTTLS only reads and writes"),
//!     }
//! }
//!
//! let unread = pump.output().unwrap();
//! assert_eq!(unread, 0, "STARTTLS-injection: refuse the upgrade");
//! // Now upgrade `stream` to TLS before sending further SMTP commands.
//! ```

use alloc::{string::String, vec::Vec};

use log::{debug, trace};
use thiserror::Error;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{SmtpReplyCode, SmtpResponse},
    send::{SMTP_MAX_REPLY_LEN, SmtpCommandSendError},
    utils::{escape_byte_string, parsers::format_rich_errors},
};
use pimalaya_coroutine::{io::Io, net::Handle};

/// The STARTTLS command (RFC 3207).
pub struct SmtpStartTlsCommand;

impl From<SmtpStartTlsCommand> for Vec<u8> {
    fn from(_: SmtpStartTlsCommand) -> Vec<u8> {
        b"STARTTLS\r\n".to_vec()
    }
}

/// Failure causes during the SMTP STARTTLS handshake.
#[derive(Clone, Debug, Error)]
pub enum SmtpStartTlsError {
    /// The server rejected the STARTTLS command.
    #[error("SMTP STARTTLS failed: rejected {code} {message}")]
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The underlying command exchange failed.
    #[error("SMTP STARTTLS failed: {0}")]
    Send(#[from] SmtpCommandSendError),
}

/// Sends `STARTTLS` and reads its 220 reply, returning how many bytes
/// the server sent past it.
///
/// The reply is read here rather than through
/// [`smtp_command_send`](crate::send::smtp_command_send), which consumes all it
/// read: the bytes past the reply arrived early and, for STARTTLS, from
/// an attacker (RFC 3207 §4). They stay unread in the host's buffer, and
/// a non-zero count must refuse the upgrade.
pub async fn smtp_start_tls<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<usize, SmtpStartTlsError> {
    io.write(handle, &[b"STARTTLS\r\n"])
        .await
        .map_err(SmtpCommandSendError::from)?;
    debug!("starttls sent, awaiting response");

    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        trace!("unread bytes: {}", escape_byte_string(data));

        if data.len() > SMTP_MAX_REPLY_LEN {
            let err = SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN);
            return Some(Err(SmtpStartTlsError::Send(err)));
        }

        let end = reply_end(data)?;
        view.consume(end);
        debug!("starttls response complete, parsing");

        Some(match SmtpResponse::parse(&data[..end]) {
            Ok(response) if response.code == SmtpReplyCode::SERVICE_READY => {
                debug!("starttls accepted, ready to upgrade");
                Ok(data.len() - end)
            }
            Ok(response) => {
                let code = response.code.code();
                let message = response.message();
                Err(SmtpStartTlsError::Rejected { code, message })
            }
            Err(errors) => {
                let reason = format_rich_errors(errors);
                let err = SmtpCommandSendError::ParseResponse(reason);
                Err(SmtpStartTlsError::Send(err))
            }
        })
    });

    read.await.map_err(SmtpCommandSendError::read)?
}

/// Finds where the first complete reply ends in `buf`.
///
/// A reply ends at the first line whose fourth byte is a space, or that is
/// the code alone (RFC 5321 §4.2.1); a hyphen continues it. Returns the
/// index just past that line's CRLF, or [`None`] while the reply is still
/// incomplete. Anything past that index arrived early and, for STARTTLS,
/// arrived from an attacker.
fn reply_end(buf: &[u8]) -> Option<usize> {
    let mut start = 0;

    while let Some(rel) = buf[start..].iter().position(|&b| b == b'\n') {
        let end = start + rel + 1;
        let line = &buf[start..end];

        if matches!(line.get(3..), Some([b' ', ..] | [b'\r', b'\n'])) {
            return Some(end);
        }

        start = end;
    }

    None
}

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::vec::Vec;

    use crate::{
        coroutine::{
            Smtp, SmtpReply, SmtpYield,
            script::{HANDLE, Step::*, script},
        },
        rfc3207::starttls::*,
        send::SmtpCommandSendError,
    };
    use pimalaya_coroutine::{
        buffer::{HostBuffers, ReadBuffer},
        io::Io,
        net::NetError,
        pump::Pump,
    };

    #[test]
    fn success_returns_empty_remaining() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"220 ready\r\n")];
        let remaining = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn multi_line_success_returns_empty_remaining() {
        let steps = [
            Write(b"STARTTLS\r\n"),
            Read(b"220-server.example.com\r\n220 ready\r\n"),
        ];
        let remaining = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn bare_code_success_returns_remaining() {
        let (remaining, unread) = starttls_over(&[b"220\r\nRSET\r\n"]);
        assert_eq!(remaining.unwrap(), 6);
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The injected command rides in the same TCP segment as the 220
    /// reply, so the server would replay it inside the TLS session; the
    /// caller must refuse the upgrade.
    #[test]
    fn bytes_past_the_reply_are_returned_verbatim() {
        let (remaining, unread) = starttls_over(&[b"220 ready\r\nRSET\r\n"]);
        assert_eq!(remaining.unwrap(), 6);
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The reply ends in a later read than it started, the injected
    /// command riding in that later read.
    #[test]
    fn bytes_past_a_split_reply_are_returned_verbatim() {
        let reads: [&[u8]; 3] = [b"220-server.example.com\r\n", b"220 rea", b"dy\r\nRSET\r\n"];

        let (remaining, unread) = starttls_over(&reads);
        assert_eq!(remaining.unwrap(), 6);
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The reply's CRLF is split across two reads, the injected command
    /// following its LF.
    #[test]
    fn bytes_past_a_split_crlf_are_returned_verbatim() {
        let (remaining, unread) = starttls_over(&[b"220 ready\r", b"\nRSET\r\n"]);
        assert_eq!(remaining.unwrap(), 6);
        assert_eq!(unread, b"RSET\r\n");
    }

    /// Only the first bytes of the injected command came with the reply:
    /// they are enough to refuse the upgrade.
    #[test]
    fn partial_bytes_past_the_reply_are_returned_verbatim() {
        let (remaining, unread) = starttls_over(&[b"220 ready\r\nRS"]);
        assert_eq!(remaining.unwrap(), 2);
        assert_eq!(unread, b"RS");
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
        let remaining = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(remaining, 0);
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
    fn starttls_over(reads: &[&[u8]]) -> (Result<usize, SmtpStartTlsError>, Vec<u8>) {
        let coroutine = pin!(smtp_start_tls(Io::<Smtp>::new(), HANDLE));
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(64, 1024 * 1024));
        let mut reads = reads.iter();

        while let Some((ask, mut answer)) = pump.resume() {
            match ask {
                SmtpYield::Write((_, pieces)) => {
                    assert_eq!(pieces, b"STARTTLS\r\n");
                    answer.reply(SmtpReply::Write(Ok(())));
                }
                SmtpYield::Read((handle, _)) => {
                    let bytes = reads.next().expect("unexpected read");
                    let spare = answer.spare(handle).expect("read buffer full");
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                }
                _ => panic!("STARTTLS only reads and writes"),
            }
        }

        assert!(reads.next().is_none(), "reads never asked");

        let output = pump.output();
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
}
