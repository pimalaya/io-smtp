//! Base coroutine that every higher-level SMTP coroutine delegates
//! to: writes a command, reads the reply in the host's buffer, and
//! feeds it through [`SmtpResponse::is_complete`] /
//! [`SmtpResponse::parse`].

use alloc::string::String;

use bounded_static::IntoBoundedStatic;
use log::{debug, trace};
use thiserror::Error;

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
#[derive(Clone, Debug, Error)]
pub enum SmtpCommandSendError {
    /// The stream reached EOF before a complete reply arrived.
    #[error("Reached unexpected EOF on SMTP stream")]
    Eof,
    /// The reply grew past the given limit before it completed.
    #[error("SMTP reply exceeds {0} bytes")]
    TooLarge(usize),
    /// The reply could not be parsed as an SMTP response.
    #[error("Parse SMTP response error: {0}")]
    ParseResponse(String),
    /// The host failed a network request.
    #[error("SMTP command failed: {0}")]
    Net(#[from] NetError),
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
    debug!("command sent, awaiting response");

    let response = response_read(io, handle, SmtpResponse::is_complete).await?;
    debug!("response parsed");
    trace!("{response:?}");

    Ok(response)
}

/// Reads one reply in the host's buffer, `is_complete` telling when it
/// ended, and parses it.
pub(crate) async fn response_read<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    is_complete: fn(&[u8]) -> bool,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        trace!("unread bytes: {}", escape_byte_string(data));

        if data.len() > SMTP_MAX_REPLY_LEN {
            let err = SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN);
            return Some(Err(err));
        }

        if !is_complete(data) {
            return None;
        }

        view.consume(data.len());
        debug!("response complete, parsing");

        Some(match SmtpResponse::parse(data) {
            Ok(response) => Ok(response.into_static()),
            Err(errors) => {
                let reason = format_rich_errors(errors);
                Err(SmtpCommandSendError::ParseResponse(reason))
            }
        })
    });

    read.await.map_err(SmtpCommandSendError::read)?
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
