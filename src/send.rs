//! Base coroutine that every higher-level SMTP coroutine delegates
//! to: writes a command, reads the reply in the host's buffer up to its
//! last line, and feeds it through [`SmtpResponse::parse`].

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use bounded_static::IntoBoundedStatic;
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::SmtpResponse,
    utils::{escape_byte_string, parsers::format_rich_errors},
};
use pimalaya_coroutine::{
    io::Io,
    net::{Handle, NetError},
};

/// Maximum size in bytes of a reply, all its lines included: 64 KiB.
///
/// A reply line holds 512 bytes at most (RFC 5321 §4.5.3.1.5), so this
/// leaves room for the longest EHLO response while a server never ending
/// its reply cannot exhaust memory.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-4.5.3.1.5>
pub const SMTP_MAX_REPLY_LEN: usize = 64 * 1024;

/// Failure causes raised by [`smtp_command_send`].
#[derive(Clone, Debug)]
pub enum SmtpCommandSendError {
    /// The stream reached EOF before a complete reply arrived.
    Eof,
    /// The reply grew past the given limit before it completed.
    TooLarge(usize),
    /// The reply could not be parsed as an SMTP response.
    ParseResponse(String),
    /// The host failed a network request.
    Net(NetError),
}

impl fmt::Display for SmtpCommandSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("Reached unexpected EOF on SMTP stream"),
            Self::TooLarge(n) => write!(f, "SMTP reply exceeds {n} bytes"),
            Self::ParseResponse(err) => write!(f, "Parse SMTP response error: {err}"),
            Self::Net(_) => f.write_str("SMTP command failed"),
        }
    }
}

impl Error for SmtpCommandSendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for SmtpCommandSendError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

impl SmtpCommandSendError {
    /// Turns the failure of a read into an SMTP one, EOF included.
    pub(crate) fn read(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// Writes one SMTP command, given as pieces, and parses its reply.
pub async fn smtp_command_send<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    command: &[&[u8]],
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    io.write(handle, command).await?;
    reply_read(io, handle).await
}

/// Writes one SMTP command built in a buffer of its own, handed to the
/// host without a copy, and parses its reply.
pub(crate) async fn smtp_command_send_owned<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    command: Vec<u8>,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    io.write_owned(handle, command).await?;
    reply_read(io, handle).await
}

/// Reads and parses the reply of the command just sent.
async fn reply_read<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    debug!("command sent, awaiting response");

    let response = response_read(io, handle).await?;
    debug!("response parsed");
    trace!("{response:?}");

    Ok(response)
}

/// Reads one reply in the host's buffer and parses it.
///
/// Only the bytes up to the end of the first complete reply are consumed
/// and parsed, [`SMTP_MAX_REPLY_LEN`] bounding that reply alone. The
/// bytes past it stay unread in the host's buffer for the next reader,
/// so a reply ends the same whatever reads the server's bytes came in.
///
/// Each byte reaches the trace log once, however many reads the reply
/// takes: the closure sees the whole unread view after every read.
pub(crate) async fn response_read<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    let mut traced = 0;

    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        let fresh = data.get(traced..).unwrap_or_default();
        trace!("read bytes: {}", escape_byte_string(fresh));
        traced = data.len();

        let window = &data[..data.len().min(SMTP_MAX_REPLY_LEN)];

        let Some(end) = reply_end(window) else {
            if data.len() > SMTP_MAX_REPLY_LEN {
                let err = SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN);
                return Some(Err(err));
            }

            return None;
        };

        view.consume(end);
        debug!("response complete, parsing");

        Some(match SmtpResponse::parse(&data[..end]) {
            Ok(response) => Ok(response.into_static()),
            Err(errors) => {
                let reason = format_rich_errors(errors);
                Err(SmtpCommandSendError::ParseResponse(reason))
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
/// incomplete. Anything past that index arrived early: the server does not
/// know the next command yet.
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
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        send::*,
    };
    use core::{error::Error, fmt};

    use pimalaya_coroutine::{io::Io, net::NetError};

    /// Each line is 64 bytes long, what the scripted host's first read
    /// takes at most.
    #[test]
    fn endless_reply_returns_too_large() {
        let line = [b"250-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [Write(b"NOOP\r\n"), ReadForever(&line)];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, &[b"NOOP\r\n"]);
        let err = script(send, &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN)
        ));
    }

    /// Two replies in one read, across two commands: each command gets
    /// its own, the second left unread for the next command.
    #[test]
    fn bytes_past_the_reply_are_left_for_the_next_reader() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"250-first\r\n250 one\r\n251 second\r\n"),
            Write(b"NOOP\r\n"),
        ];

        let io = Io::<Smtp>::new();
        let sends = async move {
            let first = smtp_command_send(io, HANDLE, &[b"NOOP\r\n"]).await;
            let second = smtp_command_send(io, HANDLE, &[b"NOOP\r\n"]).await;
            (first, second)
        };
        let (first, second) = script(sends, &steps);

        let first = first.unwrap();
        assert_eq!(
            (first.code.code(), first.message()),
            (250, "first one".into())
        );
        let second = second.unwrap();
        assert_eq!(
            (second.code.code(), second.message()),
            (251, "second".into())
        );
    }

    /// The limit bounds one reply, not the bytes that arrived after it.
    #[test]
    fn bytes_past_the_reply_count_against_the_next_reply_only() {
        let mut read = b"250 ok\r\n".to_vec();
        read.extend_from_slice(&[b'x'; SMTP_MAX_REPLY_LEN]);
        let steps = [Write(b"NOOP\r\n"), Read(&read)];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, &[b"NOOP\r\n"]);
        let reply = script(send, &steps).unwrap();

        assert_eq!(reply.code.code(), 250);
    }

    /// The host's error survives whole, down to its source.
    #[test]
    fn a_failed_read_returns_the_host_error() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"250-partial\r\n"),
            Fail(NetError::failed(fmt::Error)),
        ];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, &[b"NOOP\r\n"]);
        let err = script(send, &steps).unwrap_err();

        let SmtpCommandSendError::Net(net) = &err else {
            panic!("expected SmtpCommandSendError::Net, got {err:?}");
        };
        let host = net
            .source()
            .and_then(|err| err.downcast_ref::<fmt::Error>());
        assert!(host.is_some());
    }

    /// A failed write never waits for a reply.
    #[test]
    fn a_failed_write_returns_before_reading() {
        let steps = [Fail(NetError::Interrupted)];

        let send = smtp_command_send(Io::<Smtp>::new(), HANDLE, &[b"NOOP\r\n"]);
        let err = script(send, &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpCommandSendError::Net(NetError::Interrupted)
        ));
    }
}
