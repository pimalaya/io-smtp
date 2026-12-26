//! # AUTH
//!
//! The AUTH exchange of whichever mechanism the credentials name (RFC 4954),
//! handed to the coroutine of that mechanism.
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
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc4954::authenticate::smtp_authenticate,
//!     rfc5321::ehlo_domain::SmtpEhloDomain,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:587").unwrap();
//! let domain = SmtpEhloDomain::try_from("example.com").unwrap();
//! let sasl = SaslPlainCreds {
//!     authzid: None,
//!     authcid: String::from("alice"),
//!     passwd: String::from("secret").into(),
//! };
//!
//! let io = Io::<Smtp>::new();
//! let opts = Default::default();
//! let sasl = sasl.into();
//! let coroutine = smtp_authenticate(io, Handle(0), sasl, &domain, &opts);
//! let coroutine = pin!(coroutine);
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             SmtpYield::Net(NetYield::Write(params)) => {
//!                 stream.write_all(&params.bytes).unwrap();
//!                 answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             SmtpYield::Net(NetYield::Read(params)) => {
//!                 let n = stream.read(answer.spare(params.handle).unwrap()).unwrap();
//!                 answer.filled(params.handle, n);
//!             }
//!             _ => unreachable!("AUTH only reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use io_free::{buffer::Handle, io::Io};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
use io_sasl::{
    login::SaslLoginCreds,
    mechanism::{Sasl, SaslMechanism},
    rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds,
    rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
use log::debug;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    coroutine::SmtpAuthenticateIo,
    rfc5321::ehlo_domain::SmtpEhloDomain,
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
};

/// The failure of [`smtp_authenticate`], the error of its mechanism.
#[derive(Debug)]
pub enum SmtpAuthenticateError {
    /// Credentials were given for a mechanism this crate does not frame.
    UnsupportedMechanism(SaslMechanism),
    /// The AUTH ANONYMOUS coroutine failed.
    Anonymous(SmtpAuthAnonymousError),
    /// The AUTH LOGIN coroutine failed.
    Login(SmtpAuthLoginError),
    /// The AUTH PLAIN coroutine failed.
    Plain(SmtpAuthPlainError),
    /// The AUTH OAUTHBEARER coroutine failed.
    Oauthbearer(SmtpAuthOauthbearerError),
    /// The AUTH XOAUTH2 coroutine failed.
    Xoauth2(SmtpAuthXoauth2Error),
    /// The AUTH SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    ScramSha256(SmtpAuthScramSha256Error),
}

impl fmt::Display for SmtpAuthenticateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMechanism(mechanism) => write!(
                f,
                "{} SASL mechanism is not supported by this crate",
                mechanism.as_str()
            ),
            Self::Anonymous(err) => fmt::Display::fmt(err, f),
            Self::Login(err) => fmt::Display::fmt(err, f),
            Self::Plain(err) => fmt::Display::fmt(err, f),
            Self::Oauthbearer(err) => fmt::Display::fmt(err, f),
            Self::Xoauth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::ScramSha256(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpAuthenticateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnsupportedMechanism(_) => None,
            Self::Anonymous(err) => err.source(),
            Self::Login(err) => err.source(),
            Self::Plain(err) => err.source(),
            Self::Oauthbearer(err) => err.source(),
            Self::Xoauth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::ScramSha256(err) => err.source(),
        }
    }
}

impl From<SmtpAuthAnonymousError> for SmtpAuthenticateError {
    fn from(err: SmtpAuthAnonymousError) -> Self {
        Self::Anonymous(err)
    }
}

impl From<SmtpAuthLoginError> for SmtpAuthenticateError {
    fn from(err: SmtpAuthLoginError) -> Self {
        Self::Login(err)
    }
}

impl From<SmtpAuthPlainError> for SmtpAuthenticateError {
    fn from(err: SmtpAuthPlainError) -> Self {
        Self::Plain(err)
    }
}

impl From<SmtpAuthOauthbearerError> for SmtpAuthenticateError {
    fn from(err: SmtpAuthOauthbearerError) -> Self {
        Self::Oauthbearer(err)
    }
}

impl From<SmtpAuthXoauth2Error> for SmtpAuthenticateError {
    fn from(err: SmtpAuthXoauth2Error) -> Self {
        Self::Xoauth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<SmtpAuthScramSha256Error> for SmtpAuthenticateError {
    fn from(err: SmtpAuthScramSha256Error) -> Self {
        Self::ScramSha256(err)
    }
}

/// Options of [`smtp_authenticate`], handed to the mechanism.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthenticateOptions {
    /// Sends the initial response inline (SASL-IR). LOGIN and SCRAM ignore it.
    pub initial_request: bool,
    /// Refreshes the capabilities with an EHLO after success.
    ///
    /// Off by default: no mechanism adds a security layer.
    pub ensure_capabilities: bool,
    /// Lowest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_min_iterations: Option<u32>,
    /// Highest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_max_iterations: Option<u32>,
}

impl Default for SmtpAuthenticateOptions {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
            scram_min_iterations: None,
            scram_max_iterations: None,
        }
    }
}

/// Runs the AUTH exchange of the mechanism `sasl` names.
///
/// `domain` is what a refreshing EHLO sends. A mechanism this crate does not
/// frame fails before anything is written. SCRAM credentials with an empty
/// client nonce get one drawn from the host's random bytes before anything
/// is written; every other mechanism asks none.
pub async fn smtp_authenticate<V: SmtpAuthenticateIo>(
    io: Io<V>,
    handle: Handle,
    sasl: Sasl,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpAuthenticateOptions,
) -> Result<(), SmtpAuthenticateError> {
    let initial_request = opts.initial_request;
    let ensure_capabilities = opts.ensure_capabilities;

    debug!("authenticate with {}", sasl.mechanism().as_str());

    match sasl {
        Sasl::Anonymous(SaslAnonymousCreds { message }) => {
            let opts = SmtpAuthAnonymousOptions {
                initial_request,
                ensure_capabilities,
            };

            smtp_auth_anonymous(io, handle, message.as_deref(), domain, &opts).await?;
        }
        Sasl::Login(SaslLoginCreds { username, password }) => {
            let opts = SmtpAuthLoginOptions {
                initial_request,
                ensure_capabilities,
            };

            smtp_auth_login(io, handle, &username, &password, domain, &opts).await?;
        }
        Sasl::Plain(SaslPlainCreds {
            authzid,
            authcid,
            passwd,
        }) => {
            let opts = SmtpAuthPlainOptions {
                initial_request,
                ensure_capabilities,
            };

            let authzid = authzid.as_deref();
            smtp_auth_plain(io, handle, authzid, &authcid, &passwd, domain, &opts).await?;
        }
        Sasl::Oauthbearer(SaslOauthbearerCreds {
            username,
            host,
            port,
            token,
        }) => {
            let opts = SmtpAuthOauthbearerOptions {
                initial_request,
                ensure_capabilities,
            };

            smtp_auth_oauthbearer(io, handle, &username, &host, port, &token, domain, &opts)
                .await?;
        }
        Sasl::Xoauth2(SaslXoauth2Creds { username, token }) => {
            let opts = SmtpAuthXoauth2Options {
                initial_request,
                ensure_capabilities,
            };

            smtp_auth_xoauth2(io, handle, &username, &token, domain, &opts).await?;
        }
        #[cfg(feature = "scram")]
        Sasl::ScramSha256(creds) => {
            let opts = SmtpAuthScramSha256Options {
                initial_request,
                ensure_capabilities,
                scram: SaslScramOptions {
                    min_iterations: opts.scram_min_iterations,
                    max_iterations: opts.scram_max_iterations,
                },
            };

            smtp_auth_scram_sha256(io, handle, creds, domain, &opts).await?;
        }
        sasl => {
            let mechanism = sasl.mechanism();
            return Err(SmtpAuthenticateError::UnsupportedMechanism(mechanism));
        }
    }

    Ok(())
}
