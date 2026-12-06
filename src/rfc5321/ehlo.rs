//! SMTP EHLO coroutine; returns the raw capability lines the
//! server advertises in its multi-line `250` reply.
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
//!     rfc5321::{SmtpEhloDomain, ehlo::smtp_ehlo},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, greeting consumed)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let domain = SmtpEhloDomain::try_from("example.com").unwrap();
//! let coroutine = pin!(smtp_ehlo(Io::<Smtp>::new(), Handle(0), &domain));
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
//!                 _ => unreachable!("EHLO only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! let capabilities = output.unwrap();
//! println!("{capabilities:?}");
//! ```

use core::{error::Error, fmt};

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};

use bounded_static::IntoBoundedStatic;
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{SmtpEhloDomain, SmtpEhloResponse, SmtpReplyCode},
    send::{SmtpCommandSendError, response_read},
};
use io_free::{
    io::Io,
    net::{Handle, NetError},
};

/// The EHLO command (RFC 5321 §4.1.1.1).
pub struct SmtpEhloCommand<'a> {
    /// The client's domain or address literal.
    pub domain: SmtpEhloDomain<'a>,
}

impl<'a> From<SmtpEhloCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpEhloCommand<'a>) -> Vec<u8> {
        let mut buf = String::from("EHLO ");
        buf.push_str(&cmd.domain.to_string());
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Failure causes during the SMTP EHLO exchange.
#[derive(Clone, Debug)]
pub enum SmtpEhloError {
    /// The stream reached EOF before a complete reply arrived.
    Eof,
    /// The reply grew past the given limit before it completed.
    TooLarge(usize),
    /// The server answered with another code than 250.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text, every line joined by a space.
        message: String,
    },
    /// The reply could not be parsed as an SMTP reply.
    ParseResponse(String),
    /// The host failed a network request.
    Net(NetError),
}

impl fmt::Display for SmtpEhloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("SMTP EHLO failed: reached unexpected EOF on stream"),
            Self::TooLarge(n) => write!(f, "SMTP EHLO failed: reply exceeds {n} bytes"),
            Self::Rejected { code, message } => {
                write!(f, "SMTP EHLO failed: rejected {code} {message}")
            }
            Self::ParseResponse(err) => write!(f, "SMTP EHLO failed: parse error: {err}"),
            Self::Net(_) => f.write_str("SMTP EHLO failed"),
        }
    }
}

impl Error for SmtpEhloError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for SmtpEhloError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

/// Sends `EHLO <domain>` and returns the capability lines.
pub async fn smtp_ehlo<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    domain: &SmtpEhloDomain<'_>,
) -> Result<Vec<Cow<'static, str>>, SmtpEhloError> {
    let command: Vec<u8> = SmtpEhloCommand {
        domain: domain.clone(),
    }
    .into();

    io.write_owned(handle, command).await?;
    debug!("ehlo sent, awaiting response");

    let response = match response_read(io, handle).await {
        Ok(response) => response,
        Err(SmtpCommandSendError::Eof) => return Err(SmtpEhloError::Eof),
        Err(SmtpCommandSendError::TooLarge(n)) => return Err(SmtpEhloError::TooLarge(n)),
        Err(SmtpCommandSendError::ParseResponse(reason)) => {
            return Err(SmtpEhloError::ParseResponse(reason));
        }
        Err(SmtpCommandSendError::Net(err)) => return Err(SmtpEhloError::Net(err)),
    };

    if response.code != SmtpReplyCode::OK {
        let code = response.code.code();
        let message = response.message();
        debug!("ehlo rejected");
        return Err(SmtpEhloError::Rejected { code, message });
    }

    let response = SmtpEhloResponse::from_response(response);
    let capabilities = response.into_static().capabilities;
    debug!("ehlo response parsed");
    trace!("{capabilities:?}");
    Ok(capabilities)
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::{SmtpEhloDomain, ehlo::*},
        send::SMTP_MAX_REPLY_LEN,
    };
    use io_free::{io::Io, net::NetError};

    fn ehlo_domain() -> SmtpEhloDomain<'static> {
        SmtpEhloDomain::try_from("example.com").unwrap()
    }

    #[test]
    fn single_line_success_returns_empty_capabilities() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
        assert!(caps.is_empty());
    }

    /// The reply comes in two reads, the first one filling the scripted
    /// buffer's 64 bytes of first capacity.
    #[test]
    fn multi_line_success_returns_capabilities() {
        let domain = ehlo_domain();
        let reply = b"250-server.example.com\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n";
        let (head, tail) = reply.split_at(64);
        let steps = [Write(b"EHLO example.com\r\n"), Read(head), Read(tail)];

        let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
        assert_eq!(caps.len(), 2);
        assert!(caps.iter().any(|c| c.as_ref() == "AUTH PLAIN LOGIN"));
        assert!(caps.iter().any(|c| c.as_ref() == "SIZE 10485760"));
    }

    /// The line is 64 bytes, the scripted buffer's first capacity, so
    /// every read fits the free space while the buffer doubles.
    #[test]
    fn endless_response_returns_too_large() {
        let domain = ehlo_domain();
        let line = [b"250-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [Write(b"EHLO example.com\r\n"), ReadForever(&line)];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(err, SmtpEhloError::TooLarge(SMTP_MAX_REPLY_LEN)));
    }

    #[test]
    fn incomplete_response_re_yields_read() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"250-server.example.com\r\n250-AUTH PLAIN"),
            Read(b"\r\n250 SIZE 10485760\r\n"),
        ];

        let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
        assert_eq!(caps, ["AUTH PLAIN", "SIZE 10485760"]);
    }

    #[test]
    fn server_name_outside_the_grammar_returns_capabilities() {
        let domain = ehlo_domain();

        for name in ["[192.0.2.1]", "mail_gw.corp.local", "mail.example.org."] {
            let reply = [b"250-", name.as_bytes(), b" Hello\r\n250 PIPELINING\r\n"].concat();
            let steps = [Write(b"EHLO example.com\r\n"), Read(&reply)];

            let caps = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap();
            assert_eq!(caps, ["PIPELINING"]);
        }
    }

    #[test]
    fn refused_ehlo_returns_rejected_error() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"550-Access denied\r\n550 Invalid HELO name\r\n"),
        ];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        let SmtpEhloError::Rejected { code, message } = err else {
            panic!("expected SmtpEhloError::Rejected, got {err:?}");
        };
        assert_eq!(code, 550);
        assert_eq!(message, "Access denied Invalid HELO name");
    }

    #[test]
    fn parse_error_returns_parse_error() {
        let domain = ehlo_domain();
        let steps = [
            Write(b"EHLO example.com\r\n"),
            Read(b"999 not a reply code\r\n"),
        ];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(err, SmtpEhloError::ParseResponse(_)));
    }

    #[test]
    fn eof_returns_eof_error() {
        let domain = ehlo_domain();
        let steps = [Write(b"EHLO example.com\r\n"), Read(b"")];

        let err = script(smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain), &steps).unwrap_err();
        assert!(matches!(err, SmtpEhloError::Eof));
    }

    #[test]
    fn a_failed_write_returns_net_error() {
        let steps = [Fail(NetError::Interrupted)];

        let domain = ehlo_domain();
        let ehlo = smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain);
        let err = script(ehlo, &steps).unwrap_err();
        assert!(matches!(err, SmtpEhloError::Net(NetError::Interrupted)));
    }

    #[test]
    fn a_failed_read_returns_net_error() {
        let steps = [Write(b"EHLO example.com\r\n"), Fail(NetError::TimedOut)];

        let domain = ehlo_domain();
        let ehlo = smtp_ehlo(Io::<Smtp>::new(), HANDLE, &domain);
        let err = script(ehlo, &steps).unwrap_err();
        assert!(matches!(err, SmtpEhloError::Net(NetError::TimedOut)));
    }
}
