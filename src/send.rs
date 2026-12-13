//! # Command send
//!
//! The coroutine every SMTP command goes through: write the command, read its
//! reply in the host's buffer, parse it.

use core::{error::Error, fmt, future::Future};

use alloc::{borrow::Cow, string::String};

use bounded_static::IntoBoundedStatic;
use io_free::{buffer::Handle, io::Io};
use io_net::{NetAsk, NetError};
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{
        reply_code::SmtpReplyCode,
        response::{SmtpResponse, SmtpResponseParseError, escape_byte_string},
    },
};

/// Most bytes a reply may take, all its lines included: 64 KiB.
///
/// A line holds 512 bytes at most (RFC 5321 §4.5.3.1.5): room for the longest
/// EHLO response, while a reply that never ends cannot exhaust memory.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-4.5.3.1.5>
pub const SMTP_MAX_REPLY_LEN: usize = 64 * 1024;

/// The failure of [`smtp_command_send`].
#[derive(Clone, Debug)]
pub enum SmtpCommandSendError {
    /// The stream reached EOF before a complete reply arrived.
    Eof,
    /// The reply grew past the given limit before it completed.
    TooLarge(usize),
    /// The reply could not be parsed as an SMTP response.
    ParseResponse(SmtpResponseParseError),
    /// The host failed a network request.
    Net(NetError),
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

impl fmt::Display for SmtpCommandSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("Reached unexpected EOF on SMTP stream"),
            Self::TooLarge(n) => write!(f, "SMTP reply exceeds {n} bytes"),
            Self::ParseResponse(_) => f.write_str("Malformed SMTP reply"),
            Self::Net(_) => f.write_str("SMTP command failed"),
        }
    }
}

impl Error for SmtpCommandSendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ParseResponse(err) => Some(err),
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

/// A failed command: which one, and how.
///
/// The error of every command with no failure of its own, and of the MAIL FROM
/// and RCPT TO steps of a message send.
#[derive(Clone, Debug)]
pub struct SmtpCommandError {
    /// The command as its failure names it (`MAIL FROM`): a label, not a key.
    pub command: &'static str,
    /// How the command failed.
    pub failure: SmtpCommandFailure,
}

impl fmt::Display for SmtpCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let command = self.command;

        match &self.failure {
            SmtpCommandFailure::Rejected { code, message } => {
                write!(f, "SMTP {command} failed: rejected {code} {message}")
            }
            SmtpCommandFailure::Send(_) => write!(f, "SMTP {command} failed"),
        }
    }
}

impl Error for SmtpCommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.failure {
            SmtpCommandFailure::Rejected { .. } => None,
            SmtpCommandFailure::Send(err) => Some(err),
        }
    }
}

/// How a command fails.
#[derive(Clone, Debug)]
pub enum SmtpCommandFailure {
    /// The server rejected the command.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text.
        message: String,
    },
    /// The underlying command exchange failed.
    Send(SmtpCommandSendError),
}

/// Writes one SMTP command and parses its reply.
///
/// A command built in a `Vec` reaches the host without a copy, a borrowed one
/// (`b"RSET\r\n"`) is copied once.
pub fn smtp_command_send<'a, V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    command: impl Into<Cow<'a, [u8]>>,
) -> impl Future<Output = Result<SmtpResponse<'static>, SmtpCommandSendError>> {
    command_send(io, handle, command.into())
}

/// The body of [`smtp_command_send`], one future for every command type.
async fn command_send<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    command: Cow<'_, [u8]>,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    io.write_owned(handle, command.into_owned()).await?;
    reply_read(io, handle).await
}

/// The reply when its code is in `accepted`, the command's failure otherwise.
pub(crate) fn smtp_command_reply(
    command: &'static str,
    reply: Result<SmtpResponse<'static>, SmtpCommandSendError>,
    accepted: &[SmtpReplyCode],
) -> Result<SmtpResponse<'static>, SmtpCommandError> {
    let failed = |failure| SmtpCommandError { command, failure };

    let reply = reply.map_err(|err| failed(SmtpCommandFailure::Send(err)))?;

    if accepted.contains(&reply.code) {
        return Ok(reply);
    }

    let code = reply.code.code();
    let message = reply.message();
    Err(failed(SmtpCommandFailure::Rejected { code, message }))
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
/// Consumes the first complete reply only, bounded by [`SMTP_MAX_REPLY_LEN`]:
/// the bytes past it stay for the next reader, so a reply ends the same
/// however the server's bytes are split. Each byte is traced and searched once.
pub(crate) async fn response_read<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    let mut traced = 0;
    let mut reply_end = ReplyEnd::default();

    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        let fresh = data.get(traced..).unwrap_or_default();
        trace!("read bytes: {}", escape_byte_string(fresh));
        traced = data.len();

        let window = &data[..data.len().min(SMTP_MAX_REPLY_LEN)];

        let Some(end) = reply_end.find(window) else {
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
            Err(err) => Err(SmtpCommandSendError::ParseResponse(err)),
        })
    });

    read.await.map_err(SmtpCommandSendError::read)?
}

/// The search for the end of the first reply, resumed across reads.
///
/// A reply ends at the first line whose fourth byte is a space, or that is the
/// code alone (RFC 5321 §4.2.1). Resumed, a reply arriving in k reads costs
/// its length, not k times it.
#[derive(Debug, Default)]
struct ReplyEnd {
    /// Where the line being searched starts.
    line: usize,
    /// How far the search for that line's LF went.
    searched: usize,
}

impl ReplyEnd {
    /// The index past the first reply in `buf`, [`None`] while incomplete.
    ///
    /// `buf` starts with every byte of the previous call's.
    fn find(&mut self, buf: &[u8]) -> Option<usize> {
        while let Some(rel) = buf[self.searched..].iter().position(|&b| b == b'\n') {
            let end = self.searched + rel + 1;
            let line = &buf[self.line..end];

            if matches!(line.get(3..), Some([b' ', ..] | [b'\r', b'\n'])) {
                return Some(end);
            }

            self.line = end;
            self.searched = end;
        }

        self.searched = buf.len();
        None
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::send::ReplyEnd;

    /// The end of the first reply, searched from the start of `buf`.
    fn fresh_reply_end(buf: &[u8]) -> Option<usize> {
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

    /// Seeded streams of reply-like bytes, cut into seeded reads.
    #[test]
    fn a_resumed_search_matches_a_fresh_one_over_any_reads() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut bytes = Vec::new();
        let mut found = 0;

        for _ in 0..20_000 {
            bytes.clear();

            for _ in 0..next() % 40 {
                let piece: &[u8] = match next() % 12 {
                    0..=3 => b"250-continued\r\n",
                    4 => b"250 last\r\n",
                    5 => b"250\r\n",
                    6 => b"25\r\n",
                    7 => b"\n",
                    8 => b"\r\n",
                    9 => b"-",
                    10 => b" ",
                    _ => b"x",
                };
                bytes.extend_from_slice(piece);
            }

            let mut search = ReplyEnd::default();
            let mut len = 0;

            loop {
                let rest = bytes.len() - len;
                len += if rest == 0 {
                    0
                } else {
                    1 + (next() as usize) % rest.min(24)
                };

                let resumed = search.find(&bytes[..len]);
                assert_eq!(
                    resumed,
                    fresh_reply_end(&bytes[..len]),
                    "{bytes:?} at {len}"
                );

                if resumed.is_some() {
                    found += 1;
                    break;
                }

                if len == bytes.len() {
                    break;
                }
            }
        }

        assert!(found > 10_000, "only {found} streams held a reply");
    }
}
