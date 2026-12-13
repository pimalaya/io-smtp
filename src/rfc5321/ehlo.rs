//! # SMTP EHLO (RFC 5321 §4.1.1.1)
//!
//! Sends EHLO and reads the capabilities of its multi-line `250` reply into a
//! [`SmtpEhloResponse`].
//!
//! ## Example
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, greeting read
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
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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
use io_free::{buffer::Handle, io::Io};
use io_net::{NetAsk, NetError};
use log::{debug, trace};

use crate::{
    coroutine::SmtpIo,
    rfc5321::{
        ehlo_domain::SmtpEhloDomain, reply_code::SmtpReplyCode, response::SmtpResponse,
        text::SmtpText,
    },
    send::{SmtpCommandSendError, response_read},
};

/// The failure of [`smtp_ehlo`].
#[derive(Clone, Debug)]
pub enum SmtpEhloError {
    /// The server answered with another code than 250.
    Rejected {
        /// The reply code.
        code: u16,
        /// The reply text, every line joined by a space.
        message: String,
    },
    /// The command exchange failed.
    Send(SmtpCommandSendError),
}

impl fmt::Display for SmtpEhloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, message } => {
                write!(f, "SMTP EHLO failed: rejected {code} {message}")
            }
            Self::Send(_) => f.write_str("SMTP EHLO failed"),
        }
    }
}

impl Error for SmtpEhloError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Rejected { .. } => None,
            Self::Send(err) => Some(err),
        }
    }
}

impl From<SmtpCommandSendError> for SmtpEhloError {
    fn from(err: SmtpCommandSendError) -> Self {
        Self::Send(err)
    }
}

impl From<NetError> for SmtpEhloError {
    fn from(err: NetError) -> Self {
        Self::Send(SmtpCommandSendError::Net(err))
    }
}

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

/// The EHLO response: the server name, its greeting and its capabilities.
///
/// Each capability is the raw line as advertised (`AUTH PLAIN LOGIN`), which
/// the module of its RFC parses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, ToStatic)]
pub struct SmtpEhloResponse<'a> {
    /// The server name, the first word of the first line, taken as given.
    pub domain: SmtpText<'a>,
    /// Optional greeting text on the first line.
    pub greet: Option<SmtpText<'a>>,
    /// Server capabilities as raw keyword strings.
    pub capabilities: Vec<Cow<'a, str>>,
}

impl<'a> SmtpEhloResponse<'a> {
    /// Reads the EHLO response out of a reply, whatever its code.
    ///
    /// The server name is not checked against the grammar: it is the first
    /// word of the first line. Every other line not empty is a capability.
    pub fn from_response(response: SmtpResponse<'a>) -> Self {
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
    /// Same as [`SmtpResponse::is_complete`].
    pub fn is_complete(buf: &[u8]) -> bool {
        SmtpResponse::is_complete(buf)
    }

    /// Returns true if the server advertised `keyword`, case-insensitive.
    ///
    /// Only the keyword part matches: `AUTH` matches `AUTH PLAIN LOGIN`.
    pub fn has_capability(&self, keyword: &str) -> bool {
        self.get_capability(keyword).is_some()
    }

    /// The whole line of capability `keyword`, case-insensitive, if advertised.
    ///
    /// Keyword and parameters (`SIZE 52428800`), for the type of the RFC module
    /// to parse.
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

    let response = response_read(io, handle).await?;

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
