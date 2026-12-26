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

#[cfg(test)]
mod tests {
    use alloc::{format, vec, vec::Vec};

    use crate::rfc5321::{ehlo::SmtpEhloResponse, greeting::SmtpGreeting, response::SmtpResponse};

    /// Parses `buf` as a reply, then reads it as an EHLO response.
    fn ehlo_response(buf: &[u8]) -> SmtpEhloResponse<'_> {
        SmtpEhloResponse::from_response(SmtpResponse::parse(buf).unwrap())
    }

    #[test]
    fn ehlo_response_bare_last_code() {
        let buf = b"250-smtp.example.com\r\n250-PIPELINING\r\n250\r\n";
        assert!(SmtpEhloResponse::is_complete(buf));

        let r = ehlo_response(buf);
        assert_eq!(r.capabilities, ["PIPELINING"]);
    }

    #[test]
    fn ehlo_response_any_server_name() {
        for name in ["[192.0.2.1]", "mail_gw.corp.local", "mail.example.org."] {
            let buf = format!("250-{name} Hello\r\n250-SIZE 1000\r\n250 8BITMIME\r\n");
            let r = ehlo_response(buf.as_bytes());
            assert_eq!(r.domain.as_ref(), name);
            assert_eq!(r.greet.unwrap().as_ref(), "Hello");
            assert_eq!(r.capabilities, ["SIZE 1000", "8BITMIME"]);
        }
    }

    #[test]
    fn ehlo_response_single_line() {
        let r = ehlo_response(b"250 smtp.example.com\r\n");
        assert_eq!(r.domain.as_ref(), "smtp.example.com");
        assert!(r.capabilities.is_empty());
    }

    #[test]
    fn ehlo_response_with_greet() {
        let r = ehlo_response(b"250 smtp.example.com Hello\r\n");
        assert_eq!(r.domain.as_ref(), "smtp.example.com");
        assert!(r.greet.is_some());
        assert!(r.capabilities.is_empty());
    }

    #[test]
    fn ehlo_response_multiline_capabilities() {
        let buf = b"250-smtp.example.com\r\n\
                    250-SIZE 52428800\r\n\
                    250-8BITMIME\r\n\
                    250-PIPELINING\r\n\
                    250-STARTTLS\r\n\
                    250-AUTH PLAIN LOGIN\r\n\
                    250 ENHANCEDSTATUSCODES\r\n";
        let r = ehlo_response(buf);
        assert_eq!(r.domain.as_ref(), "smtp.example.com");
        assert!(r.has_capability("SIZE"));
        assert!(r.has_capability("8BITMIME"));
        assert!(r.has_capability("PIPELINING"));
        assert!(r.has_capability("STARTTLS"));
        assert!(r.has_capability("AUTH"));
        assert!(r.has_capability("ENHANCEDSTATUSCODES"));
        let max_size: Option<u64> = r
            .capabilities
            .iter()
            .find(|c| {
                c.split_ascii_whitespace()
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("SIZE"))
            })
            .and_then(|c| c.split_ascii_whitespace().nth(1))
            .and_then(|v| v.parse().ok());
        assert_eq!(max_size, Some(52428800));
    }

    #[test]
    fn ehlo_response_size_without_value() {
        let buf = b"250-smtp.example.com\r\n250 SIZE\r\n";
        let r = ehlo_response(buf);
        assert!(r.has_capability("SIZE"));
        let max_size: Option<u64> = r
            .capabilities
            .iter()
            .find(|c| {
                c.split_ascii_whitespace()
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("SIZE"))
            })
            .and_then(|c| c.split_ascii_whitespace().nth(1))
            .and_then(|v| v.parse().ok());
        assert_eq!(max_size, None);
    }

    #[test]
    fn ehlo_response_auth_mechanisms() {
        let buf = b"250-smtp.example.com\r\n\
                    250 AUTH PLAIN LOGIN SCRAM-SHA-256\r\n";
        let r = ehlo_response(buf);
        let mechs: Vec<&str> = r
            .capabilities
            .iter()
            .find(|c| {
                c.split_ascii_whitespace()
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("AUTH"))
            })
            .map_or(vec![], |c| c.split_ascii_whitespace().skip(1).collect());
        assert!(mechs.contains(&"PLAIN"));
        assert!(mechs.contains(&"LOGIN"));
        assert!(mechs.contains(&"SCRAM-SHA-256"));
    }

    #[test]
    fn ehlo_response_unknown_capability() {
        let buf = b"250-smtp.example.com\r\n250 CHUNKING\r\n";
        let r = ehlo_response(buf);
        assert!(r.has_capability("CHUNKING"));
    }

    #[test]
    fn ehlo_response_smtputf8() {
        let buf = b"250-smtp.example.com\r\n250 SMTPUTF8\r\n";
        let r = ehlo_response(buf);
        assert_eq!(r.capabilities[0].as_ref(), "SMTPUTF8");
    }

    #[test]
    fn ehlo_response_is_complete() {
        assert!(!SmtpEhloResponse::is_complete(b"250-smtp.example.com\r\n"));
        assert!(SmtpEhloResponse::is_complete(
            b"250-smtp.example.com\r\n250 OK\r\n"
        ));
        assert!(SmtpEhloResponse::is_complete(b"250 smtp.example.com\r\n"));
    }

    /// Gmail EHLO response (real-world sample).
    #[test]
    fn real_world_gmail_ehlo() {
        let buf = b"250-smtp.gmail.com at your service, [1.2.3.4]\r\n\
                    250-SIZE 35882577\r\n\
                    250-8BITMIME\r\n\
                    250-STARTTLS\r\n\
                    250-ENHANCEDSTATUSCODES\r\n\
                    250-PIPELINING\r\n\
                    250-CHUNKING\r\n\
                    250 SMTPUTF8\r\n";
        let r = ehlo_response(buf);
        assert_eq!(r.domain.as_ref(), "smtp.gmail.com");
        assert!(r.has_capability("STARTTLS"));
        assert!(r.has_capability("SMTPUTF8"));
        let max_size: Option<u64> = r
            .capabilities
            .iter()
            .find(|c| {
                c.split_ascii_whitespace()
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("SIZE"))
            })
            .and_then(|c| c.split_ascii_whitespace().nth(1))
            .and_then(|v| v.parse().ok());
        assert_eq!(max_size, Some(35882577));
    }

    /// Fastmail EHLO response (real-world sample).
    #[test]
    fn real_world_fastmail_ehlo() {
        let buf = b"250-smtp.fastmail.com\r\n\
                    250-SIZE 52428800\r\n\
                    250-8BITMIME\r\n\
                    250-PIPELINING\r\n\
                    250-STARTTLS\r\n\
                    250-ENHANCEDSTATUSCODES\r\n\
                    250 AUTH PLAIN\r\n";
        let r = ehlo_response(buf);
        assert!(r.has_capability("AUTH"));
        let mechs: Vec<&str> = r
            .capabilities
            .iter()
            .find(|c| {
                c.split_ascii_whitespace()
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("AUTH"))
            })
            .map_or(vec![], |c| c.split_ascii_whitespace().skip(1).collect());
        assert!(mechs.contains(&"PLAIN"));
    }

    /// A greeting and an EHLO response read any reply, whatever its code.
    ///
    /// The coroutines refuse codes other than 220 and 250 (tests/rfc5321.rs).
    #[test]
    fn greeting_and_ehlo_response_read_any_code() {
        let reply = SmtpResponse::parse(b"554 no service here\r\n").unwrap();
        assert_eq!(reply.code.code(), 554);
        let g = SmtpGreeting::from_response(reply);
        assert_eq!(
            (g.domain.as_ref(), g.text.unwrap().as_ref()),
            ("no", "service here")
        );

        let reply = SmtpResponse::parse(b"550 access denied\r\n").unwrap();
        assert_eq!(reply.code.code(), 550);
        let r = SmtpEhloResponse::from_response(reply);
        assert_eq!(r.domain.as_ref(), "access");
        assert!(r.capabilities.is_empty());
    }
}
