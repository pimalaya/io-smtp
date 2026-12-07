//! Composite session-opening coroutine: everything between a bare
//! address and an authenticated SMTP session.
//!
//! The handshake is where the protocol knowledge accumulates: which
//! transport a scheme implies, that the greeting precedes the first
//! EHLO, that STARTTLS is only offered on a cleartext transport, that
//! EHLO must be re-issued once the connection is encrypted, and that
//! every authentication exchange carries the EHLO domain along. Holding
//! all of that in a std client would put it out of reach of every other
//! runtime, so it lives here as a coroutine instead.
//!
//! Unlike a command coroutine, [`smtp_session_open`] yields transport
//! requests as well as reads and writes: connect this socket, upgrade
//! that one to TLS. The caller answers them with whatever sockets its
//! runtime has, and inherits the ordering for free. A caller that skips
//! a step cannot advance, because the state machine never asks for the
//! next one.
//!
//! SMTP has no PREAUTH greeting, so authentication is skipped only when
//! no SASL mechanism is given, which is what a pre-authenticated socket
//! proxy wants.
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
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc5321::ehlo_domain::SmtpEhloDomain,
//!     session::{SmtpSessionOpenOptions, SmtpSessionTransport, smtp_session_open},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetConnectTo, NetEndpoint, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! let transport = SmtpSessionTransport::Tcp {
//!     host: String::from("localhost"),
//!     port: 25,
//! };
//!
//! let domain = SmtpEhloDomain::try_from("localhost").unwrap();
//!
//! let sasl = SaslPlainCreds {
//!     authzid: None,
//!     authcid: String::from("alice"),
//!     passwd: String::from("secret").into(),
//! };
//!
//! let opts = SmtpSessionOpenOptions::default();
//! let coroutine = pin!(smtp_session_open(Io::<Smtp>::new(), &transport, &domain, Some(sasl), &opts));
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//! let mut stream: Option<TcpStream> = None;
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request: ask, mut answer } => {
//!             match ask {
//!                 SmtpYield::Net(NetYield::Connect(connect)) => {
//!                     let NetConnectTo { endpoint, .. } = connect;
//!                     let NetEndpoint::Tcp { host, port } = endpoint else {
//!                         unreachable!("plain TCP");
//!                     };
//!
//!                     let tcp = TcpStream::connect((host.as_str(), port));
//!                     stream = Some(tcp.unwrap());
//!                     let connected = NetOutput::Connect(Ok(Handle(0)));
//!                     answer.reply(SmtpOutput::Net(connected));
//!                 }
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.as_mut().unwrap().write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.as_mut().unwrap().read(spare).unwrap();
//!                     answer.filled(handle, n);
//!                 }
//!                 _ => unreachable!("plain TCP without STARTTLS"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! let (_handle, session) = output.unwrap();
//! println!("{:?}", session.capabilities);
//! ```

use core::{error::Error, fmt};

use alloc::{borrow::Cow, string::String, vec, vec::Vec};
#[cfg(feature = "url")]
use alloc::{format, string::ToString};

use io_sasl::mechanism::{Sasl, SaslMechanism};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
use log::debug;
#[cfg(feature = "url")]
use url::{Host, Url};

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    coroutine::{SmtpIo, SmtpSessionIo},
    rfc3207::starttls::*,
    rfc4954::authenticate::*,
    rfc5321::{ehlo::*, ehlo_domain::SmtpEhloDomain, greeting::*},
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
};
use io_free::{
    io::Io,
    net::{Handle, NetEndpoint, NetError, NetProfile},
};

/// Failure causes while opening an SMTP session.
#[derive(Debug)]
pub enum SmtpSessionOpenError {
    /// STARTTLS was requested on a transport that is already TLS.
    StartTlsOverTls,
    /// STARTTLS was requested on a local socket, which has no host name
    /// for the server's certificate to carry.
    StartTlsOverUnix,
    /// The server sent bytes past the STARTTLS 220 reply.
    ///
    /// RFC 3207 §4 forbids them, so their presence means an attacker
    /// injected plaintext commands the server will replay inside the TLS
    /// session. The upgrade is refused rather than performed: this is
    /// [`SmtpStartTlsError::Injection`] lifted to the session.
    StartTlsInjection,
    /// Credentials were given for a mechanism this crate does not
    /// frame.
    ///
    /// io-sasl computes more mechanisms than SMTP wires up here; the
    /// ones left out are named rather than silently skipped, so a
    /// caller learns which of its credentials this crate cannot use.
    UnsupportedMechanism(SaslMechanism),
    /// The host failed to connect or to upgrade the stream to TLS.
    Net(NetError),
    /// The URL carries no host to connect to.
    #[cfg(feature = "url")]
    UrlMissingHost(String),
    /// The URL scheme is none of smtp, smtps and unix.
    #[cfg(feature = "url")]
    UrlUnsupportedScheme(String, String),
    /// The greeting coroutine failed.
    Greeting(SmtpGreetingGetError),
    /// The EHLO coroutine failed.
    Ehlo(SmtpEhloError),
    /// The STARTTLS coroutine failed.
    StartTls(SmtpStartTlsError),
    /// The AUTH ANONYMOUS coroutine failed.
    AuthAnonymous(SmtpAuthAnonymousError),
    /// The AUTH LOGIN coroutine failed.
    AuthLogin(SmtpAuthLoginError),
    /// The AUTH PLAIN coroutine failed.
    AuthPlain(SmtpAuthPlainError),
    /// The AUTH OAUTHBEARER coroutine failed.
    AuthOauthbearer(SmtpAuthOauthbearerError),
    /// The AUTH XOAUTH2 coroutine failed.
    AuthXoauth2(SmtpAuthXoauth2Error),
    /// The AUTH SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    AuthScramSha256(SmtpAuthScramSha256Error),
}

impl fmt::Display for SmtpSessionOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartTlsOverTls => f.write_str(
                "STARTTLS requested on an already-encrypted transport: TLS is active",
            ),
            Self::StartTlsOverUnix => f.write_str(
                "STARTTLS requested on a unix socket: no host name to verify the certificate against",
            ),
            Self::StartTlsInjection => f.write_str(
                "SMTP STARTTLS reply carried trailing bytes: refusing the TLS upgrade",
            ),
            Self::UnsupportedMechanism(mechanism) => write!(
                f,
                "{} SASL mechanism is not supported by this crate",
                mechanism.as_str()
            ),
            Self::Net(_) => f.write_str("SMTP session failed"),
            #[cfg(feature = "url")]
            Self::UrlMissingHost(url) => write!(f, "SMTP URL `{url}` has no host"),
            #[cfg(feature = "url")]
            Self::UrlUnsupportedScheme(url, scheme) => write!(
                f,
                "SMTP URL `{url}` has unsupported scheme `{scheme}` (expected `smtp`, `smtps` or `unix`)"
            ),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::AuthAnonymous(err) => fmt::Display::fmt(err, f),
            Self::AuthLogin(err) => fmt::Display::fmt(err, f),
            Self::AuthPlain(err) => fmt::Display::fmt(err, f),
            Self::AuthOauthbearer(err) => fmt::Display::fmt(err, f),
            Self::AuthXoauth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpSessionOpenError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::Greeting(err) => err.source(),
            Self::Ehlo(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::AuthAnonymous(err) => err.source(),
            Self::AuthLogin(err) => err.source(),
            Self::AuthPlain(err) => err.source(),
            Self::AuthOauthbearer(err) => err.source(),
            Self::AuthXoauth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.source(),
            _ => None,
        }
    }
}

impl From<NetError> for SmtpSessionOpenError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

impl From<SmtpGreetingGetError> for SmtpSessionOpenError {
    fn from(err: SmtpGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<SmtpEhloError> for SmtpSessionOpenError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl From<SmtpStartTlsError> for SmtpSessionOpenError {
    fn from(err: SmtpStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<SmtpAuthAnonymousError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthAnonymousError) -> Self {
        Self::AuthAnonymous(err)
    }
}

impl From<SmtpAuthLoginError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthLoginError) -> Self {
        Self::AuthLogin(err)
    }
}

impl From<SmtpAuthPlainError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthPlainError) -> Self {
        Self::AuthPlain(err)
    }
}

impl From<SmtpAuthOauthbearerError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthOauthbearerError) -> Self {
        Self::AuthOauthbearer(err)
    }
}

impl From<SmtpAuthXoauth2Error> for SmtpSessionOpenError {
    fn from(err: SmtpAuthXoauth2Error) -> Self {
        Self::AuthXoauth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<SmtpAuthScramSha256Error> for SmtpSessionOpenError {
    fn from(err: SmtpAuthScramSha256Error) -> Self {
        Self::AuthScramSha256(err)
    }
}

/// Lifts the failure of the mechanism to the session, each to its own
/// variant.
impl From<SmtpAuthenticateError> for SmtpSessionOpenError {
    fn from(err: SmtpAuthenticateError) -> Self {
        match err {
            SmtpAuthenticateError::UnsupportedMechanism(mechanism) => {
                Self::UnsupportedMechanism(mechanism)
            }
            SmtpAuthenticateError::Anonymous(err) => Self::AuthAnonymous(err),
            SmtpAuthenticateError::Login(err) => Self::AuthLogin(err),
            SmtpAuthenticateError::Plain(err) => Self::AuthPlain(err),
            SmtpAuthenticateError::Oauthbearer(err) => Self::AuthOauthbearer(err),
            SmtpAuthenticateError::Xoauth2(err) => Self::AuthXoauth2(err),
            #[cfg(feature = "scram")]
            SmtpAuthenticateError::ScramSha256(err) => Self::AuthScramSha256(err),
        }
    }
}

/// Where and how the connection is opened.
///
/// The scheme table that maps an SMTP URL onto one of these variants is
/// protocol knowledge, so it lives here rather than in the transport
/// layer; see [`SmtpSessionTransport::from_url`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmtpSessionTransport {
    /// Plain TCP, the `smtp://` scheme. Pair it with
    /// [`SmtpSessionOpenOptions::starttls`] to reach a TLS session.
    Tcp {
        /// The server host name.
        host: String,
        /// The server port, conventionally 25.
        port: u16,
    },
    /// Implicit TLS, the `smtps://` scheme.
    Tls {
        /// The server host name.
        host: String,
        /// The server port, conventionally 465.
        port: u16,
    },
    /// A local unix domain socket, the `unix://` scheme, typically a
    /// pre-authenticated socket proxy such as sirup.
    Unix(String),
}

#[cfg(feature = "url")]
impl SmtpSessionTransport {
    /// Reads the transport out of an SMTP URL.
    ///
    /// `smtp://` is plain TCP on port 25, `smtps://` is implicit TLS on
    /// port 465 and `unix://` is a local socket path; an explicit port
    /// in the URL wins over the default.
    pub fn from_url(url: &Url) -> Result<Self, SmtpSessionOpenError> {
        let scheme = url.scheme();

        if scheme.eq_ignore_ascii_case("unix") {
            return Ok(Self::Unix(String::from(url.path())));
        }

        // NOTE: host_str would keep the brackets of an IPv6 address
        let host = match url.host() {
            Some(Host::Domain(domain)) => String::from(domain),
            Some(Host::Ipv4(addr)) => addr.to_string(),
            Some(Host::Ipv6(addr)) => addr.to_string(),
            None => {
                let url = url_location(url);
                return Err(SmtpSessionOpenError::UrlMissingHost(url));
            }
        };

        let port = url.port().unwrap_or_else(|| default_port(scheme));

        if scheme.eq_ignore_ascii_case("smtp") {
            Ok(Self::Tcp { host, port })
        } else if scheme.eq_ignore_ascii_case("smtps") {
            Ok(Self::Tls { host, port })
        } else {
            let scheme = String::from(scheme);
            let url = url_location(url);
            Err(SmtpSessionOpenError::UrlUnsupportedScheme(url, scheme))
        }
    }
}

/// The scheme, host and port of `url`, all an error shows of it: its
/// userinfo, path and query may hold credentials.
///
/// A URL with no host shows its scheme only when it is an SMTP scheme: a
/// value written without one, `alice:secret@host`, parses with the
/// username as its scheme.
#[cfg(feature = "url")]
fn url_location(url: &Url) -> String {
    let scheme = url.scheme();

    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
        (Some(host), None) => format!("{scheme}://{host}"),
        (None, _) if matches!(scheme, "smtp" | "smtps" | "unix") => format!("{scheme}:"),
        (None, _) => String::from("without a `scheme://`"),
    }
}

/// Policy options for [`smtp_session_open`].
///
/// The default upgrades nothing, which is what an `smtps://` transport
/// and a local socket proxy both want unchanged.
#[derive(Clone, Debug, Default)]
pub struct SmtpSessionOpenOptions {
    /// Whether to upgrade the connection with `STARTTLS` after the
    /// first EHLO. Only valid on a cleartext transport, since
    /// [`SmtpSessionTransport::Tls`] is already encrypted.
    pub starttls: bool,
    /// The lowest iteration count a SCRAM exchange accepts from the
    /// server, `None` being the io-sasl default.
    pub scram_min_iterations: Option<u32>,
    /// The highest iteration count a SCRAM exchange accepts from the
    /// server, `None` being the io-sasl default.
    pub scram_max_iterations: Option<u32>,
    /// The application protocols offered through ALPN on the TLS
    /// session, implicit or after STARTTLS, none skipping ALPN (see
    /// [`default_alpn`] for the SMTP one).
    pub alpn: Vec<String>,
    /// The network settings the connection opens with, as the
    /// application numbers them; the host maps it to its TLS and proxy.
    pub profile: NetProfile,
}

/// An opened SMTP session.
#[derive(Clone, Debug)]
pub struct SmtpSessionOpenData {
    /// The capability lines reported by the last EHLO, the one sent
    /// over the final transport: after the STARTTLS upgrade when there
    /// was one, before authentication in every case.
    pub capabilities: Vec<Cow<'static, str>>,
}

/// Opens an SMTP session: connects as `transport` says, reads the
/// greeting, sends EHLO, upgrades with STARTTLS and sends EHLO again
/// when `opts.starttls`, then authenticates with `sasl`.
///
/// It runs [`smtp_session_connect`] then [`smtp_session_start`]. A
/// failure after the connection leaves its handle with the host: a host
/// kept alive after the failure runs the two itself and closes it.
pub async fn smtp_session_open<V: SmtpSessionIo>(
    io: Io<V>,
    transport: &SmtpSessionTransport,
    domain: &SmtpEhloDomain<'_>,
    sasl: Option<impl Into<Sasl>>,
    opts: &SmtpSessionOpenOptions,
) -> Result<(Handle, SmtpSessionOpenData), SmtpSessionOpenError> {
    let handle = smtp_session_connect(io, transport, opts).await?;
    let data = smtp_session_start(io, handle, transport, domain, sasl, opts).await?;

    Ok((handle, data))
}

/// Connects as `transport` says and returns the handle of the
/// connection.
///
/// The connect is a request like reads and writes: the host answers it
/// with its own sockets and inherits the ordering, with the settings of
/// `opts.profile`. An implicit TLS session offers `opts.alpn`. STARTTLS
/// asked of a transport that cannot take it is refused before connecting.
pub async fn smtp_session_connect<V: SmtpSessionIo>(
    io: Io<V>,
    transport: &SmtpSessionTransport,
    opts: &SmtpSessionOpenOptions,
) -> Result<Handle, SmtpSessionOpenError> {
    starttls_host(transport, opts)?;

    let endpoint = match transport {
        SmtpSessionTransport::Tcp { host, port } => NetEndpoint::Tcp {
            host: host.clone(),
            port: *port,
        },
        SmtpSessionTransport::Tls { host, port } => NetEndpoint::Tls {
            host: host.clone(),
            port: *port,
            alpn: opts.alpn.clone(),
        },
        SmtpSessionTransport::Unix(path) => NetEndpoint::Unix(path.clone()),
    };

    debug!("open connection");
    Ok(io.connect(endpoint, opts.profile).await?)
}

/// Starts a session on the connection `handle` to `transport`: reads the
/// greeting, sends EHLO, upgrades with STARTTLS and sends EHLO again
/// when `opts.starttls`, then authenticates with `sasl`.
///
/// The upgrade offers `opts.alpn` and names the transport host as the
/// one the certificate must carry, so a host shared by several protocols
/// and accounts needs no settings of its own per session. A unix socket
/// refuses STARTTLS, having no such name. EHLO is sent again over TLS
/// because RFC 3207 §4.2 invalidates the capabilities learnt before, and
/// the upgrade is refused when the server sent bytes past its 220 reply.
/// `sasl` of `None` stops after EHLO, which is what a pre-authenticated
/// socket proxy wants. A SCRAM exchange draws nothing: its nonce travels
/// with the credentials.
pub async fn smtp_session_start<V: SmtpSessionIo>(
    io: Io<V>,
    handle: Handle,
    transport: &SmtpSessionTransport,
    domain: &SmtpEhloDomain<'_>,
    sasl: Option<impl Into<Sasl>>,
    opts: &SmtpSessionOpenOptions,
) -> Result<SmtpSessionOpenData, SmtpSessionOpenError> {
    let starttls = starttls_host(transport, opts)?;

    debug!("read greeting");
    smtp_greeting_get(io, handle).await?;

    debug!("send ehlo");
    let mut capabilities = smtp_ehlo(io, handle, domain).await?;

    if let Some(host) = starttls {
        debug!("send starttls");

        match smtp_start_tls(io, handle).await {
            Err(SmtpStartTlsError::Injection) => {
                return Err(SmtpSessionOpenError::StartTlsInjection);
            }
            result => result?,
        }

        io.tls_upgrade(handle, host.clone(), opts.alpn.clone())
            .await?;

        debug!("send ehlo over tls");
        capabilities = smtp_ehlo(io, handle, domain).await?;
    }

    let Some(sasl) = sasl else {
        return Ok(SmtpSessionOpenData { capabilities });
    };

    auth(io, handle, sasl.into(), domain, opts).await?;

    Ok(SmtpSessionOpenData { capabilities })
}

/// The host STARTTLS upgrades to, when `opts.starttls`, refusing a
/// transport that cannot take it.
fn starttls_host<'a>(
    transport: &'a SmtpSessionTransport,
    opts: &SmtpSessionOpenOptions,
) -> Result<Option<&'a String>, SmtpSessionOpenError> {
    match transport {
        SmtpSessionTransport::Tcp { host, .. } if opts.starttls => Ok(Some(host)),
        SmtpSessionTransport::Tls { .. } if opts.starttls => {
            Err(SmtpSessionOpenError::StartTlsOverTls)
        }
        SmtpSessionTransport::Unix(_) if opts.starttls => {
            Err(SmtpSessionOpenError::StartTlsOverUnix)
        }
        _ => Ok(None),
    }
}

/// Runs the exchange of the mechanism the credentials name, with the
/// defaults of each mechanism but the SCRAM iteration bounds of `opts`.
#[cfg_attr(not(feature = "scram"), allow(unused_variables))]
async fn auth<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    sasl: Sasl,
    domain: &SmtpEhloDomain<'_>,
    opts: &SmtpSessionOpenOptions,
) -> Result<(), SmtpSessionOpenError> {
    let opts = SmtpAuthenticateOptions {
        #[cfg(feature = "scram")]
        scram: SaslScramOptions {
            min_iterations: opts.scram_min_iterations,
            max_iterations: opts.scram_max_iterations,
        },
        ..Default::default()
    };

    Ok(smtp_authenticate(io, handle, sasl, domain, &opts).await?)
}

/// Default ALPN identifier for SMTP submission over TLS ([RFC 7595]).
///
/// [RFC 7595]: https://www.rfc-editor.org/rfc/rfc7595
pub fn default_alpn() -> Vec<String> {
    vec![String::from("smtp")]
}

/// Default SMTP port for `scheme`: 465 for `smtps`, 25 otherwise.
pub fn default_port(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("smtps") {
        465
    } else {
        25
    }
}
