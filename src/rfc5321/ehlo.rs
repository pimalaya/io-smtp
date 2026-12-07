//! # SMTP EHLO (RFC 5321 §4.1.1.1)
//!
//! The EHLO coroutine returns the raw capability lines the server
//! advertises in its multi-line `250` reply, read as a [`SmtpEhloResponse`].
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
//!     rfc5321::{ehlo_domain::SmtpEhloDomain, ehlo::smtp_ehlo},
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
use bounded_static_derive::ToStatic;
use chumsky::prelude::*;
use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{
        ehlo_domain::SmtpEhloDomain, reply_code::SmtpReplyCode, response::SmtpResponse,
        text::SmtpText,
    },
    send::{SmtpCommandSendError, response_read},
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

/// EHLO response containing server capabilities.
///
/// Each capability is stored as a raw string exactly as advertised by
/// the server (e.g. `"AUTH PLAIN LOGIN"`, `"SIZE 10485760"`,
/// `"STARTTLS"`).  Individual RFC modules are responsible for parsing
/// the parameters of their own capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpEhloResponse<'a> {
    /// The name the server gives itself, taken as given: the first
    /// word of the first line, empty when the line is
    pub domain: SmtpText<'a>,
    /// Optional greeting text on the first line.
    pub greet: Option<SmtpText<'a>>,
    /// Server capabilities as raw keyword strings.
    pub capabilities: Vec<Cow<'a, str>>,
}

impl<'a> SmtpEhloResponse<'a> {
    /// Reads the EHLO response out of a reply, whatever its code.
    pub(crate) fn from_response(response: SmtpResponse<'a>) -> Self {
        let mut lines = response.lines.into_iter();

        let first = lines.next().unwrap_or(SmtpText(Cow::Borrowed("")));
        let (domain, greet) = first.split_identity();

        let capabilities = lines
            .filter(|line| !line.as_ref().is_empty())
            .map(Cow::from)
            .collect();

        Self {
            domain,
            greet,
            capabilities,
        }
    }
}

impl SmtpEhloResponse<'_> {
    /// Returns true if `buf` contains a complete EHLO response.
    ///
    /// It completes as any response does, see [`SmtpResponse::is_complete`].
    pub fn is_complete(buf: &[u8]) -> bool {
        SmtpResponse::is_complete(buf)
    }

    /// Parses an EHLO response from raw bytes.
    pub fn parse<'a>(buf: &'a [u8]) -> Result<SmtpEhloResponse<'a>, Vec<Rich<'a, u8>>> {
        parsers::ehlo_response().parse(buf).into_result()
    }

    /// Returns true if the server advertised the given capability keyword.
    ///
    /// The comparison is case-insensitive and matches only the keyword part
    /// (e.g. `"AUTH"` matches `"AUTH PLAIN LOGIN"`).
    pub fn has_capability(&self, keyword: &str) -> bool {
        self.get_capability(keyword).is_some()
    }

    /// Returns the full capability line for the given keyword, if
    /// advertised.
    ///
    /// The returned string is the raw line including the keyword and
    /// any parameters (e.g. `"AUTH PLAIN LOGIN"`, `"SIZE 52428800"`).
    /// Parse capability-specific values with `str::parse::<T>()`
    /// using the type from the relevant RFC module.
    ///
    /// The keyword comparison is case-insensitive.
    pub fn get_capability(&self, keyword: &str) -> Option<&str> {
        self.capabilities
            .iter()
            .find(|cap| {
                cap.split_ascii_whitespace()
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case(keyword))
            })
            .map(|cap| cap.as_ref())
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

pub(crate) mod parsers {
    //! Chumsky parser for the SMTP EHLO response.

    use chumsky::prelude::*;

    use crate::{
        rfc5321::{ehlo::SmtpEhloResponse, reply_code::SmtpReplyCode, response::parsers::response},
        utils::parsers::Extra,
    };

    /// SMTP EHLO response parser.
    ///
    /// A reply of code 250, single-line or multi-line:
    ///
    /// ```abnf
    /// ehlo-ok-rsp    = ( "250" SP Domain [ SP ehlo-greet ] CRLF )
    ///                / ( "250-" Domain [ SP ehlo-greet ] CRLF
    ///                  *( "250-" ehlo-line CRLF )
    ///                  "250" [ SP ehlo-line ] CRLF )
    /// ehlo-line      = ehlo-keyword *( SP ehlo-param )
    /// ```
    ///
    /// The server name is not checked against the grammar: it is the first
    /// word of the first line. Every other line that is not empty is a
    /// capability.
    pub(crate) fn ehlo_response<'a>() -> impl Parser<'a, &'a [u8], SmtpEhloResponse<'a>, Extra<'a>>
    {
        response().try_map(|response, span| {
            if response.code == SmtpReplyCode::OK {
                Ok(SmtpEhloResponse::from_response(response))
            } else {
                Err(Rich::custom(span, "expected reply code 250"))
            }
        })
    }
}
