//! SMTP greeting coroutine; reads the initial `220 <domain> …`
//! banner sent right after the transport handshake.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{io::Read, net::TcpStream, pin::pin};
//!
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpYield},
//!     rfc5321::greeting::smtp_greeting_get,
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated if implicit)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let coroutine = pin!(smtp_greeting_get(Io::<Smtp>::new(), Handle(0)));
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request: ask, mut answer } => {
//!             match ask {
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
//!                 }
//!                 _ => unreachable!("the greeting only reads"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! let greeting = output.unwrap();
//! println!("{greeting:?}");
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use bounded_static::IntoBoundedStatic;
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{SmtpGreeting, SmtpReplyCode},
    send::{SmtpCommandSendError, response_read},
};
use io_free::{
    io::Io,
    net::{Handle, NetError},
};

/// Failure causes while reading the SMTP greeting.
#[derive(Clone, Debug)]
pub enum SmtpGreetingGetError {
    /// The stream reached EOF before a complete greeting arrived.
    Eof,
    /// The greeting grew past the given limit before it completed.
    TooLarge(usize),
    /// The server answered with another code than 220.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text, every line joined by a space.
        message: String,
    },
    /// The banner could not be parsed as an SMTP reply.
    ParseResponse(String),
    /// The host failed a network request.
    Net(NetError),
}

impl fmt::Display for SmtpGreetingGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("SMTP greeting failed: reached unexpected EOF on stream"),
            Self::TooLarge(n) => {
                write!(f, "SMTP greeting failed: greeting exceeds {n} bytes")
            }
            Self::Rejected { code, message } => {
                write!(f, "SMTP greeting failed: rejected {code} {message}")
            }
            Self::ParseResponse(err) => {
                write!(f, "SMTP greeting failed: parse error: {err}")
            }
            Self::Net(_) => f.write_str("SMTP greeting failed"),
        }
    }
}

impl Error for SmtpGreetingGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

/// Reads the server greeting, the first reply of a connection.
pub async fn smtp_greeting_get<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<SmtpGreeting<'static>, SmtpGreetingGetError> {
    let response = match response_read(io, handle).await {
        Ok(response) => response,
        Err(SmtpCommandSendError::Eof) => return Err(SmtpGreetingGetError::Eof),
        Err(SmtpCommandSendError::TooLarge(n)) => return Err(SmtpGreetingGetError::TooLarge(n)),
        Err(SmtpCommandSendError::ParseResponse(reason)) => {
            return Err(SmtpGreetingGetError::ParseResponse(reason));
        }
        Err(SmtpCommandSendError::Net(err)) => return Err(SmtpGreetingGetError::Net(err)),
    };

    if response.code != SmtpReplyCode::SERVICE_READY {
        let code = response.code.code();
        let message = response.message();
        debug!("greeting rejected");
        return Err(SmtpGreetingGetError::Rejected { code, message });
    }

    let greeting = SmtpGreeting::from_response(response).into_static();
    debug!("greeting parsed");
    trace!("{greeting:?}");
    Ok(greeting)
}

#[cfg(test)]
mod tests {
    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc5321::greeting::*,
        send::SMTP_MAX_REPLY_LEN,
    };
    use io_free::{io::Io, net::NetError};

    #[test]
    fn single_line_success_returns_ok() {
        let steps = [Read(b"220 server.example.com ready\r\n")];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "server.example.com");
    }

    #[test]
    fn multi_line_success_returns_ok() {
        let reply = b"220-server.example.com hello\r\n220-extra info\r\n220 ready\r\n";
        let steps = [Read(reply)];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "server.example.com");
    }

    /// The line is 64 bytes, the scripted buffer's first capacity, so
    /// every read fits the free space while the buffer doubles.
    #[test]
    fn endless_greeting_returns_too_large() {
        let line = [b"220-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [ReadForever(&line)];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpGreetingGetError::TooLarge(SMTP_MAX_REPLY_LEN)
        ));
    }

    /// A partial line, missing its CRLF, asks for another read.
    #[test]
    fn incomplete_greeting_re_yields_read() {
        let steps = [Read(b"220 server.example.com"), Read(b" ready\r\n")];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "server.example.com");
        assert_eq!(g.text.unwrap().as_ref(), "ready");
    }

    #[test]
    fn server_name_outside_the_grammar_returns_ok() {
        let names = [
            "[192.0.2.1]",
            "mail_gw.corp.local",
            "mail.example.org.",
            "***",
        ];

        for name in names {
            let reply = [b"220 ", name.as_bytes(), b" ESMTP ready\r\n"].concat();
            let steps = [Read(&reply)];

            let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
            assert_eq!(g.domain.as_ref(), name);
            assert_eq!(g.text.unwrap().as_ref(), "ESMTP ready");
        }
    }

    #[test]
    fn bare_code_returns_ok() {
        let steps = [Read(b"220\r\n")];

        let g = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
        assert_eq!(g.domain.as_ref(), "");
        assert_eq!(g.text, None);
    }

    #[test]
    fn refused_connection_returns_rejected_error() {
        let reply = b"554-5.7.1 Service unavailable\r\n554 5.7.1 client host blocked\r\n";
        let steps = [Read(reply)];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        let SmtpGreetingGetError::Rejected { code, message } = err else {
            panic!("expected SmtpGreetingGetError::Rejected, got {err:?}");
        };
        assert_eq!(code, 554);
        assert_eq!(
            message,
            "5.7.1 Service unavailable 5.7.1 client host blocked"
        );
    }

    #[test]
    fn parse_error_returns_parse_error() {
        let steps = [Read(b"999 not a reply code\r\n")];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(err, SmtpGreetingGetError::ParseResponse(_)));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Read(b"")];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(err, SmtpGreetingGetError::Eof));
    }

    #[test]
    fn a_failed_read_returns_net_error() {
        let steps = [Fail(NetError::TimedOut)];

        let err = script(smtp_greeting_get(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(err, SmtpGreetingGetError::Net(NetError::TimedOut)));
    }
}
