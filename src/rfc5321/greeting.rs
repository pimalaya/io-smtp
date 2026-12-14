//! # SMTP greeting (RFC 5321 §4.2)
//!
//! Reads the `220` banner the server sends right after the transport
//! handshake into a [`SmtpGreeting`].
//!
//! ## Example
//!
//! ```rust,no_run
//! use std::{io::Read, net::TcpStream, pin::pin};
//!
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpYield},
//!     rfc5321::greeting::smtp_greeting_get,
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetYield};
//!
//! // A connected stream, TLS done if implicit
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
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use alloc::{borrow::Cow, string::String};

use bounded_static::IntoBoundedStatic;
use bounded_static_derive::ToStatic;
use io_free::{buffer::Handle, io::Io};
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{reply_code::SmtpReplyCode, response::SmtpResponse, text::SmtpText},
    send::{SmtpCommandSendError, response_read},
};

/// The failure of [`smtp_greeting_get`].
#[derive(Clone, Debug)]
pub enum SmtpGreetingGetError {
    /// The server answered with another code than 220.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text, every line joined by a space.
        message: String,
    },
    /// The greeting could not be read.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpGreetingGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP greeting failed: rejected {code} {message}")
            }
            Self::Send(_) => f.write_str("SMTP greeting failed"),
        }
    }
}

impl Error for SmtpGreetingGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Rejected { .. } => None,
            Self::Send(err) => Some(err),
        }
    }
}

impl From<SmtpCommandSendError> for SmtpGreetingGetError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Server greeting sent upon connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpGreeting<'a> {
    /// The server name, the first word of the first line, taken as given.
    pub domain: SmtpText<'a>,
    /// The text after the server name on the first line.
    pub text: Option<SmtpText<'a>>,
}

impl<'a> SmtpGreeting<'a> {
    /// Reads the greeting out of a reply, whatever its code.
    ///
    /// The server name is not checked against the grammar, and the other lines
    /// carry nothing to act on.
    pub fn from_response(response: SmtpResponse<'a>) -> Self {
        let first = response.lines.into_iter().next();
        let first = first.unwrap_or(SmtpText(Cow::Borrowed("")));
        let (domain, text) = first.split_identity();

        Self { domain, text }
    }
}

impl SmtpGreeting<'_> {
    /// Same as [`SmtpResponse::is_complete`].
    pub fn is_complete(buf: &[u8]) -> bool {
        SmtpResponse::is_complete(buf)
    }

    /// Creates a new greeting.
    pub fn new<'a>(domain: SmtpText<'a>, text: Option<SmtpText<'a>>) -> SmtpGreeting<'a> {
        SmtpGreeting { domain, text }
    }
}

impl fmt::Display for SmtpGreeting<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "220 {}", self.domain)?;

        if let Some(ref text) = self.text {
            write!(f, " {text}")?;
        }

        Ok(())
    }
}

/// Reads the server greeting, the first reply of a connection.
pub async fn smtp_greeting_get<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<SmtpGreeting<'static>, SmtpGreetingGetError> {
    let response = response_read(io, handle).await?;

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
    use alloc::{
        format,
        string::{String, ToString},
        vec::Vec,
    };

    use crate::rfc5321::{
        greeting::SmtpGreeting, reply_code::SmtpReplyCode, response::SmtpResponse, text::SmtpText,
    };

    /// Parses `buf` as a reply, then reads it as a greeting.
    fn greeting(buf: &[u8]) -> SmtpGreeting<'_> {
        SmtpGreeting::from_response(SmtpResponse::parse(buf).unwrap())
    }

    #[test]
    fn greeting_is_complete_single() {
        assert!(SmtpGreeting::is_complete(b"220 smtp.example.com ESMTP\r\n"));
        assert!(!SmtpGreeting::is_complete(b"220 smtp.example.com ESMTP"));
        assert!(!SmtpGreeting::is_complete(b"220-smtp.example.com\r\n"));
    }

    #[test]
    fn greeting_is_complete_multiline() {
        let buf = b"220-smtp.example.com Hello\r\n220 Ready\r\n";
        assert!(SmtpGreeting::is_complete(buf));
    }

    #[test]
    fn greeting_parse_single_line() {
        let g = greeting(b"220 smtp.example.com ESMTP Postfix\r\n");
        assert_eq!(g.domain.as_ref(), "smtp.example.com");
        assert!(g.text.is_some());
        assert_eq!(g.text.as_ref().unwrap().as_ref(), "ESMTP Postfix");
    }

    #[test]
    fn greeting_parse_single_line_no_text() {
        let g = greeting(b"220 mail.example.org\r\n");
        assert_eq!(g.domain.as_ref(), "mail.example.org");
        assert!(g.text.is_none());
    }

    #[test]
    fn greeting_parse_multiline() {
        let buf = b"220-smtp.example.com ESMTP Sendmail\r\n\
                    220-We do not relay\r\n\
                    220 smtp.example.com\r\n";
        let g = greeting(buf);
        assert_eq!(g.domain.as_ref(), "smtp.example.com");
        assert!(g.text.is_some());
        assert_eq!(g.text.as_ref().unwrap().as_ref(), "ESMTP Sendmail");
    }

    #[test]
    fn greeting_parse_multiline_no_continuation_text() {
        let buf = b"220-smtp.example.com\r\n220 smtp.example.com\r\n";
        let g = greeting(buf);
        assert_eq!(g.domain.as_ref(), "smtp.example.com");
        assert!(g.text.is_none());
    }

    #[test]
    fn greeting_parse_multiline_bare_last_code() {
        let buf = b"220-smtp.example.com ESMTP\r\n220\r\n";
        assert!(SmtpGreeting::is_complete(buf));

        let g = greeting(buf);
        assert_eq!(g.domain.as_ref(), "smtp.example.com");
    }

    /// Any server name: an address literal (RFC 5321 §4.2), `_`, a final dot.
    #[test]
    fn greeting_parse_any_server_name() {
        for name in ["[192.0.2.1]", "mail_gw.corp.local", "mail.example.org."] {
            let buf = format!("220-{name} ESMTP\r\n220 ready\r\n");
            let g = greeting(buf.as_bytes());
            assert_eq!(g.domain.as_ref(), name);
            assert_eq!(g.text.unwrap().as_ref(), "ESMTP");
        }
    }

    /// Multi-line 220 greeting as sent by some Sendmail/Postfix configurations.
    #[test]
    fn real_world_multiline_greeting() {
        let buf = b"220-mail.example.org ESMTP Sendmail 8.17/8.17\r\n\
                    220-Ready to receive messages\r\n\
                    220 mail.example.org\r\n";
        assert!(SmtpGreeting::is_complete(buf));
        let g = greeting(buf);
        assert_eq!(g.domain.as_ref(), "mail.example.org");
    }

    /// Stalwart SMTP greeting (real-world sample).
    #[test]
    fn real_world_stalwart_greeting() {
        let g = greeting(b"220 localhost ESMTP Stalwart Mail Server\r\n");
        assert_eq!(g.domain.as_ref(), "localhost");
        assert_eq!(
            g.text.as_ref().unwrap().as_ref(),
            "ESMTP Stalwart Mail Server"
        );
    }

    /// Hand-built greetings and replies print and classify as parsed ones.
    #[test]
    fn built_greetings_and_replies_match_parsed_ones() {
        let domain = SmtpText::try_from("mx.example").unwrap();
        let text = SmtpText::try_from("ESMTP ready").unwrap();
        let built = SmtpGreeting::new(domain.clone(), Some(text));
        assert_eq!(built.to_string(), "220 mx.example ESMTP ready");
        assert_eq!(greeting(b"220 mx.example ESMTP ready\r\n"), built);
        assert_eq!(
            SmtpGreeting::new(domain.clone(), None).to_string(),
            "220 mx.example"
        );

        let ok = SmtpResponse::new(SmtpReplyCode::OK, domain.clone());
        assert!(ok.is_success() && !ok.is_error());
        assert_eq!(SmtpResponse::parse(b"250 mx.example\r\n").unwrap(), ok);

        let refused = SmtpResponse::new(SmtpReplyCode::SYNTAX_ERROR, domain.clone());
        assert!(refused.is_error() && !refused.is_success());

        let lines = SmtpResponse::parse(b"250-a\r\n250 b\r\n").unwrap().lines;
        let lines: Vec<String> = lines.into_inner().iter().map(ToString::to_string).collect();
        assert_eq!(lines, ["a", "b"]);
    }
}
