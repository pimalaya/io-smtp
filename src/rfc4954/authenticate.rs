//! The AUTH exchange of whichever mechanism the credentials name (RFC
//! 4954): one coroutine over every mechanism this crate frames, each run
//! by its own coroutine.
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc4954::authenticate::smtp_authenticate,
//!     rfc5321::SmtpEhloDomain,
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
//!             SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                 let n = stream.read(answer.spare(handle).unwrap()).unwrap();
//!                 answer.filled(handle, n);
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

use io_free::{io::Io, net::Handle};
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
    coroutine::SmtpIo,
    rfc5321::SmtpEhloDomain,
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
};

/// Options of [`smtp_authenticate`], handed to the coroutine of the
/// mechanism.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpAuthenticateOptions {
    /// `true` sends the initial response with the AUTH command (SASL-IR),
    /// `false` waits for the server's first challenge. LOGIN and SCRAM
    /// ignore it.
    pub initial_request: bool,
    /// Whether to refresh capabilities with an `EHLO` after a successful
    /// auth. Disabled by default because no mechanism adds a security
    /// layer.
    pub ensure_capabilities: bool,
    /// The bounds of the iteration count a SCRAM server may announce,
    /// outside which the exchange fails before any key is derived.
    #[cfg(feature = "scram")]
    pub scram: SaslScramOptions,
}

impl Default for SmtpAuthenticateOptions {
    fn default() -> Self {
        Self {
            initial_request: true,
            ensure_capabilities: false,
            #[cfg(feature = "scram")]
            scram: SaslScramOptions::default(),
        }
    }
}

/// Failure causes of the AUTH exchange, the mechanism's own error.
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

/// Runs the AUTH exchange of the mechanism `sasl` names, `domain` being
/// the one a refreshing EHLO sends.
///
/// A mechanism this crate does not frame fails with
/// [`SmtpAuthenticateError::UnsupportedMechanism`] before anything is
/// written. A SCRAM exchange draws nothing: its nonce travels with the
/// credentials.
pub async fn smtp_authenticate<V: SmtpIo>(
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
                scram: opts.scram.clone(),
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

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};

    use io_free::io::Io;
    use io_sasl::{
        mechanism::{Sasl, SaslMechanism},
        rfc4422::external::SaslExternalCreds,
        rfc4616::plain::SaslPlainCreds,
    };

    use crate::{
        coroutine::{
            Smtp,
            script::{HANDLE, Step::*, script},
        },
        rfc4954::authenticate::*,
        rfc5321::SmtpEhloDomain,
    };

    const IO: Io<Smtp> = Io::new();

    /// The credentials pick the mechanism, its coroutine writing the
    /// command with the initial response inline.
    #[test]
    fn plain_credentials_run_auth_plain() {
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let sasl = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("secret").into(),
        });
        let opts = SmtpAuthenticateOptions::default();
        let steps = [
            Write(b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"235 2.7.0 Authentication successful\r\n"),
        ];

        script(smtp_authenticate(IO, HANDLE, sasl, &domain, &opts), &steps).unwrap();
    }

    /// A mechanism this crate does not frame is named, nothing written.
    #[test]
    fn an_unsupported_mechanism_fails_unwritten() {
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let sasl = Sasl::External(SaslExternalCreds { authzid: None });
        let opts = SmtpAuthenticateOptions::default();
        let err = script(smtp_authenticate(IO, HANDLE, sasl, &domain, &opts), &[]).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthenticateError::UnsupportedMechanism(SaslMechanism::External)
        ));
        assert_eq!(
            err.to_string(),
            "EXTERNAL SASL mechanism is not supported by this crate"
        );
    }
}
