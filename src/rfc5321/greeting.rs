//! # SMTP greeting (RFC 5321 §4.2)
//!
//! The greeting coroutine reads the initial `220 <domain> …` banner sent
//! right after the transport handshake into a [`SmtpGreeting`].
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

use alloc::{borrow::Cow, string::String, vec::Vec};

use bounded_static::IntoBoundedStatic;
use bounded_static_derive::ToStatic;
use chumsky::prelude::*;
use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{reply_code::SmtpReplyCode, response::SmtpResponse, text::SmtpText},
    send::{SmtpCommandSendError, response_read},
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

/// Server greeting sent upon connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpGreeting<'a> {
    /// The name the server gives itself, taken as given: the first
    /// word of the first line, empty when the line is
    pub domain: SmtpText<'a>,
    /// Optional greeting text (from the first greeting line)
    pub text: Option<SmtpText<'a>>,
}

impl<'a> SmtpGreeting<'a> {
    /// Reads the greeting out of a reply, whatever its code.
    pub(crate) fn from_response(response: SmtpResponse<'a>) -> Self {
        let first = response.lines.into_iter().next();
        let first = first.unwrap_or(SmtpText(Cow::Borrowed("")));
        let (domain, text) = first.split_identity();

        Self { domain, text }
    }
}

impl SmtpGreeting<'_> {
    /// Returns true if `buf` contains a complete greeting.
    ///
    /// A greeting completes as any response does, see
    /// [`SmtpResponse::is_complete`].
    pub fn is_complete(buf: &[u8]) -> bool {
        SmtpResponse::is_complete(buf)
    }

    /// Parses a greeting from raw bytes.
    pub fn parse<'a>(buf: &'a [u8]) -> Result<SmtpGreeting<'a>, Vec<Rich<'a, u8>>> {
        parsers::greeting().parse(buf).into_result()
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

pub(crate) mod parsers {
    //! Chumsky parser for the SMTP greeting.

    use chumsky::prelude::*;

    use crate::{
        rfc5321::{greeting::SmtpGreeting, reply_code::SmtpReplyCode, response::parsers::response},
        utils::parsers::Extra,
    };

    /// SMTP greeting parser.
    ///
    /// A reply of code 220, single-line or multi-line:
    ///
    /// ```abnf
    /// Greeting       = ( "220 " (Domain / address-literal)
    ///                [ SP textstring ] CRLF ) /
    ///                ( "220-" (Domain / address-literal)
    ///                [ SP textstring ] CRLF
    ///                *( "220-" [ textstring ] CRLF )
    ///                "220" [ SP textstring ] CRLF )
    /// ```
    ///
    /// The server name is not checked against the grammar: it is the first
    /// word of the first line. Only the first line is retained;
    /// continuation lines carry text clients do not need to act on.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc5321#section-4.2>
    pub(crate) fn greeting<'a>() -> impl Parser<'a, &'a [u8], SmtpGreeting<'a>, Extra<'a>> + Clone {
        response()
            .try_map(|response, span| {
                if response.code == SmtpReplyCode::SERVICE_READY {
                    Ok(SmtpGreeting::from_response(response))
                } else {
                    Err(Rich::custom(span, "expected reply code 220"))
                }
            })
            .labelled("greeting")
    }
}
