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
//!     rfc5321::SmtpEhloDomain,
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
//! let opts = SmtpSessionOpenOptions {
//!     allow_cleartext_auth: true,
//!     ..Default::default()
//! };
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
    rfc5321::{SmtpEhloDomain, ehlo::*, greeting::*},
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
    /// Credentials that a passive observer could reuse were about to
    /// travel over a cleartext connection.
    ///
    /// PLAIN and LOGIN send the password, OAUTHBEARER and XOAUTH2 send
    /// a bearer token, and RFC 4954 section 4 asks servers to carry a
    /// configuration refusing plaintext passwords without an encryption
    /// layer. This client carries it as its default; see
    /// [`SmtpSessionOpenOptions::allow_cleartext_auth`].
    CleartextAuth(SaslMechanism),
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
            Self::CleartextAuth(mechanism) => write!(
                f,
                "{} SASL mechanism refuses to travel over a cleartext connection",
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

impl SmtpSessionTransport {
    /// Whether the transport protects what travels over it before any
    /// upgrade.
    ///
    /// A local socket counts: it does not cross a network, and the
    /// proxy behind it is what the caller pointed at.
    fn is_protected(&self) -> bool {
        !matches!(self, Self::Tcp { .. })
    }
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
/// The default upgrades nothing and refuses to send a reusable
/// credential in the clear, which is what an `smtps://` transport and a
/// local socket proxy both want unchanged.
#[derive(Clone, Debug, Default)]
pub struct SmtpSessionOpenOptions {
    /// Whether to upgrade the connection with `STARTTLS` after the
    /// first EHLO. Only valid on a cleartext transport, since
    /// [`SmtpSessionTransport::Tls`] is already encrypted.
    pub starttls: bool,
    /// Whether a mechanism disclosing a reusable credential may run
    /// over a cleartext connection.
    ///
    /// PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 hand a passive observer
    /// something it can replay, so the session refuses them by default.
    /// SCRAM discloses no password and is unaffected, and so are
    /// ANONYMOUS and EXTERNAL, which send no credential at all.
    pub allow_cleartext_auth: bool,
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
/// socket proxy wants. A mechanism disclosing a reusable credential is
/// refused over plain TCP not upgraded, unless
/// `opts.allow_cleartext_auth`. A SCRAM exchange draws nothing: its nonce
/// travels with the credentials.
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

    let upgraded = starttls.is_some();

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

    let sasl = sasl.into();
    let mechanism = sasl.mechanism();
    let protected = upgraded || transport.is_protected();

    if !protected && !opts.allow_cleartext_auth && discloses_credential(mechanism) {
        return Err(SmtpSessionOpenError::CleartextAuth(mechanism));
    }

    auth(io, handle, sasl, domain, opts).await?;

    Ok(SmtpSessionOpenData { capabilities })
}

/// Whether `mechanism` hands a passive observer a credential it can
/// replay.
fn discloses_credential(mechanism: SaslMechanism) -> bool {
    matches!(
        mechanism,
        SaslMechanism::Plain
            | SaslMechanism::Login
            | SaslMechanism::OAuthBearer
            | SaslMechanism::XOAuth2
    )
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

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use io_sasl::{
        login::SaslLoginCreds, rfc4505::anonymous::SaslAnonymousCreds,
        rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
        xoauth2::SaslXoauth2Creds,
    };

    use crate::{
        coroutine::{
            Smtp,
            script::{Step, Step::*, script},
        },
        session::*,
    };
    use io_free::{
        io::Io,
        net::{NetEndpoint, NetError, NetProfile},
    };

    fn domain() -> SmtpEhloDomain<'static> {
        SmtpEhloDomain::try_from("client.example.org").unwrap()
    }

    #[test]
    fn tcp_transport_yields_tcp_connect_then_greeting_and_ehlo() {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 25,
        };

        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 25,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250-server.example.org\r\n250 STARTTLS\r\n"),
        ];

        let (_, data) = open(&transport, None::<Sasl>, &Default::default(), &steps).unwrap();
        assert_eq!(data.capabilities, vec![Cow::Borrowed("STARTTLS")]);
    }

    /// The connection asks the profile of the options, so the host opens
    /// it with the network settings of this session's own configuration.
    #[test]
    fn the_connect_names_the_profile_of_the_options() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        let opts = SmtpSessionOpenOptions {
            profile: NetProfile(3),
            ..Default::default()
        };

        let steps = [
            ConnectWith(NetEndpoint::Unix("/run/sirup.sock".into()), NetProfile(3)),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 server.example.org\r\n"),
        ];

        open(&transport, None::<Sasl>, &opts, &steps).unwrap();
    }

    #[test]
    fn unix_transport_yields_unix_connect() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());

        let steps = [
            Connect(NetEndpoint::Unix("/run/sirup.sock".into())),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 server.example.org\r\n"),
        ];

        open(&transport, None::<Sasl>, &Default::default(), &steps).unwrap();
    }

    #[test]
    fn tls_transport_offers_the_alpn_protocols_on_connect() {
        let transport = SmtpSessionTransport::Tls {
            host: "smtp.example.org".to_string(),
            port: 465,
        };

        let opts = SmtpSessionOpenOptions {
            alpn: default_alpn(),
            ..Default::default()
        };

        let steps = [
            Connect(NetEndpoint::Tls {
                host: "smtp.example.org".into(),
                port: 465,
                alpn: vec!["smtp".into()],
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 server.example.org\r\n"),
        ];

        open(&transport, None::<Sasl>, &opts, &steps).unwrap();
    }

    #[test]
    fn starttls_over_unix_fails_before_opening_a_socket() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };

        let err = open(&transport, None::<Sasl>, &opts, &[]).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::StartTlsOverUnix));
    }

    #[test]
    fn starttls_over_tls_fails_before_opening_a_socket() {
        let transport = SmtpSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 465,
        };

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };

        let err = open(&transport, None::<Sasl>, &opts, &[]).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::StartTlsOverTls));
    }

    #[test]
    fn starttls_reaches_the_upgrade_then_reissues_ehlo() {
        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 587,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250-server.example.org\r\n250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\n"),
            TlsUpgrade("localhost", &["smtp"]),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250-server.example.org\r\n250 AUTH PLAIN\r\n"),
        ];

        let (_, data) = starttls_open(&steps).unwrap();
        assert_eq!(data.capabilities, vec![Cow::Borrowed("AUTH PLAIN")]);
    }

    /// The injected NOOP rides in the same TCP segment as the 220 reply,
    /// so the server would replay it inside the TLS session.
    #[test]
    fn starttls_trailing_bytes_refuse_the_upgrade() {
        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 587,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\nNOOP\r\n"),
        ];

        let err = starttls_open(&steps).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::StartTlsInjection));
    }

    #[cfg(feature = "url")]
    #[test]
    fn urls_map_onto_transports() {
        let url = Url::parse("smtp://example.org").unwrap();
        let expected = SmtpSessionTransport::Tcp {
            host: "example.org".to_string(),
            port: 25,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("smtps://example.org:1465").unwrap();
        let expected = SmtpSessionTransport::Tls {
            host: "example.org".to_string(),
            port: 1465,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("unix:///run/sirup.sock").unwrap();
        let expected = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("http://example.org").unwrap();
        let err = SmtpSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            SmtpSessionOpenError::UrlUnsupportedScheme(_, _)
        ));
    }

    /// A URL error shows the scheme, host and port only, never the
    /// userinfo, path or query, nor a username parsed as a scheme.
    #[cfg(feature = "url")]
    #[test]
    fn url_errors_show_no_credential() {
        for url in [
            "http://alice:hunter2@example.org:8080/p?token=hunter2",
            "alice:hunter2@example.org",
            "smtp:alice:hunter2@example.org",
        ] {
            let url = Url::parse(url).unwrap();
            let err = SmtpSessionTransport::from_url(&url).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("alice"), "{shown}");
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn an_ipv6_url_host_loses_its_brackets() {
        let url = Url::parse("smtp://[2001:db8::25]:587").unwrap();
        let expected = SmtpSessionTransport::Tcp {
            host: "2001:db8::25".to_string(),
            port: 587,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("smtps://192.0.2.25").unwrap();
        let expected = SmtpSessionTransport::Tls {
            host: "192.0.2.25".to_string(),
            port: 465,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);
    }

    /// The challenge outgrows the 64 free bytes of the scripted host's
    /// first read, so it arrives in two reads.
    #[cfg(feature = "scram")]
    #[test]
    fn scram_iteration_bounds_follow_the_options() {
        use base64_codec::codec::Base64Codec;
        use io_sasl::{
            rfc5801::SaslGs2ChannelBinding,
            rfc5802::{SaslScramCreds, SaslScramError},
        };

        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 25,
        };

        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: "pencil".to_string().into(),
            nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let opts = SmtpSessionOpenOptions {
            scram_max_iterations: Some(4096),
            ..Default::default()
        };

        let server_first = "r=fyko+d2lbbFgONRv9qkxdawLServerExtra,s=QSXCR+Q6sek8bf92,i=4097";
        let mut payload = Vec::new();
        Base64Codec::default().encode_vec(server_first.as_bytes(), &mut payload);
        let challenge = [b"334 ", payload.as_slice(), b"\r\n"].concat();

        let (first, rest) = challenge.split_at(64);

        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 25,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 AUTH SCRAM-SHA-256\r\n"),
            Write(b"AUTH SCRAM-SHA-256 biwsbj11c2VyLHI9ZnlrbytkMmxiYkZnT05Sdjlxa3hkYXdM\r\n"),
            Read(first),
            Read(rest),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let sasl = Some(Sasl::ScramSha256(creds));
        let err = open(&transport, sasl, &opts, &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpSessionOpenError::AuthScramSha256(SmtpAuthScramSha256Error::Mechanism(
                SaslScramError::IterationCountTooHigh {
                    count: 4097,
                    max: 4096,
                }
            ))
        ));
    }

    #[test]
    fn a_refused_connect_fails_the_session() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        let steps = [Fail(NetError::Interrupted)];

        let err = open(&transport, None::<Sasl>, &Default::default(), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpSessionOpenError::Net(NetError::Interrupted)
        ));
    }

    #[test]
    fn a_failed_upgrade_fails_the_session() {
        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 587,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\n"),
            Fail(NetError::TimedOut),
        ];

        let err = starttls_open(&steps).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::Net(NetError::TimedOut)));
    }

    /// Opens a session over `transport` against `steps`.
    fn open(
        transport: &SmtpSessionTransport,
        sasl: Option<Sasl>,
        opts: &SmtpSessionOpenOptions,
        steps: &[Step<'_>],
    ) -> Result<(Handle, SmtpSessionOpenData), SmtpSessionOpenError> {
        let io = Io::<Smtp>::new();
        script(
            smtp_session_open(io, transport, &domain(), sasl, opts),
            steps,
        )
    }

    /// Opens a session over plain TCP on port 587, upgraded with
    /// STARTTLS, against `steps`.
    fn starttls_open(
        steps: &[Step<'_>],
    ) -> Result<(Handle, SmtpSessionOpenData), SmtpSessionOpenError> {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 587,
        };

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            alpn: default_alpn(),
            ..Default::default()
        };

        open(&transport, None, &opts, steps)
    }

    /// The credentials pick the exchange: each mechanism the session
    /// knows sends its own AUTH line, the credentials inside, and comes
    /// back rejected under its own error; the others are refused before
    /// any byte.
    #[test]
    fn the_credentials_pick_the_exchange() {
        use base64_codec::codec::Base64Codec;
        use io_sasl::rfc4422::external::SaslExternalCreds;

        fn line(prefix: &str, payload: &str) -> Vec<u8> {
            let mut encoded = Vec::new();
            Base64Codec::default().encode_vec(payload.as_bytes(), &mut encoded);
            [prefix.as_bytes(), &encoded, b"\r\n"].concat()
        }

        fn rejected(sasl: Sasl, exchange: &[Step<'_>]) -> SmtpSessionOpenError {
            let transport = SmtpSessionTransport::Tls {
                host: "localhost".to_string(),
                port: 465,
            };

            let hello = [
                Connect(NetEndpoint::Tls {
                    host: "localhost".into(),
                    port: 465,
                    alpn: Vec::new(),
                }),
                Read(b"220 server.example.org ready\r\n"),
                Write(b"EHLO client.example.org\r\n"),
                Read(b"250 AUTH ANONYMOUS PLAIN LOGIN OAUTHBEARER XOAUTH2 EXTERNAL\r\n"),
            ];

            let steps = [&hello[..], exchange].concat();
            let opts = SmtpSessionOpenOptions::default();
            open(&transport, Some(sasl), &opts, &steps).unwrap_err()
        }

        const NO: Step<'static> = Read(b"535 5.7.8 rejected\r\n");

        let anonymous = Sasl::Anonymous(SaslAnonymousCreds {
            message: Some("trace".to_string()),
        });
        let auth = line("AUTH ANONYMOUS ", "trace");
        let err = rejected(anonymous, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthAnonymous(SmtpAuthAnonymousError::Rejected {
                    code: 535,
                    ..
                })
            ),
            "{err:?}"
        );

        let plain = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "pencil".to_string().into(),
        });
        let auth = line("AUTH PLAIN ", "\0alice\0pencil");
        let err = rejected(plain, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthPlain(SmtpAuthPlainError::Rejected { code: 535, .. })
            ),
            "{err:?}"
        );

        let login = Sasl::Login(SaslLoginCreds {
            username: "alice".to_string(),
            password: "pencil".to_string().into(),
        });
        let username = line("", "alice");
        let password = line("", "pencil");
        let exchange = [
            Write(b"AUTH LOGIN\r\n"),
            Read(b"334 VXNlcm5hbWU6\r\n"),
            Write(&username),
            Read(b"334 UGFzc3dvcmQ6\r\n"),
            Write(&password),
            NO,
        ];
        let err = rejected(login, &exchange);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthLogin(SmtpAuthLoginError::Rejected { code: 535, .. })
            ),
            "{err:?}"
        );

        let oauthbearer = Sasl::Oauthbearer(SaslOauthbearerCreds {
            username: "alice".to_string(),
            host: "server.example.org".to_string(),
            port: 465,
            token: "token".to_string().into(),
        });
        let payload =
            "n,a=alice,\x01host=server.example.org\x01port=465\x01auth=Bearer token\x01\x01";
        let auth = line("AUTH OAUTHBEARER ", payload);
        let err = rejected(oauthbearer, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthOauthbearer(SmtpAuthOauthbearerError::Rejected {
                    code: 535,
                    ..
                })
            ),
            "{err:?}"
        );

        let xoauth2 = Sasl::Xoauth2(SaslXoauth2Creds {
            username: "alice".to_string(),
            token: "token".to_string().into(),
        });
        let auth = line("AUTH XOAUTH2 ", "user=alice\x01auth=Bearer token\x01\x01");
        let err = rejected(xoauth2, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthXoauth2(SmtpAuthXoauth2Error::Rejected { code: 535, .. })
            ),
            "{err:?}"
        );

        let external = Sasl::External(SaslExternalCreds { authzid: None });
        let err = rejected(external, &[]);
        assert!(
            matches!(err, SmtpSessionOpenError::UnsupportedMechanism(_)),
            "{err:?}"
        );
    }

    /// The AUTH PLAIN line of alice with password secret.
    const AUTH_PLAIN: &[u8] = b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n";

    fn plain() -> Sasl {
        Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "secret".to_string().into(),
        })
    }

    fn tcp() -> SmtpSessionTransport {
        SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 25,
        }
    }

    /// The connect, greeting and EHLO of a session over plain TCP.
    fn tcp_hello() -> [Step<'static>; 4] {
        [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 25,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 AUTH ANONYMOUS PLAIN LOGIN OAUTHBEARER XOAUTH2\r\n"),
        ]
    }

    #[test]
    fn plain_over_cleartext_is_refused_and_allowed_on_demand() {
        let err = open(&tcp(), Some(plain()), &Default::default(), &tcp_hello()).unwrap_err();

        assert!(
            matches!(
                err,
                SmtpSessionOpenError::CleartextAuth(SaslMechanism::Plain)
            ),
            "{err:?}"
        );

        let opts = SmtpSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let exchange = [Write(AUTH_PLAIN), Read(b"235 2.7.0 accepted\r\n")];
        let steps = [&tcp_hello()[..], &exchange].concat();

        open(&tcp(), Some(plain()), &opts, &steps).unwrap();
    }

    #[test]
    fn every_mechanism_disclosing_a_credential_is_refused_over_cleartext() {
        let replayable = [
            plain(),
            Sasl::Login(SaslLoginCreds {
                username: "alice".to_string(),
                password: "secret".to_string().into(),
            }),
            Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: "alice".to_string(),
                host: "localhost".to_string(),
                port: 25,
                token: "vF9dft4qmT".to_string().into(),
            }),
            Sasl::Xoauth2(SaslXoauth2Creds {
                username: "alice".to_string(),
                token: "vF9dft4qmT".to_string().into(),
            }),
        ];

        for sasl in replayable {
            let mechanism = sasl.mechanism();
            let err = open(&tcp(), Some(sasl), &Default::default(), &tcp_hello()).unwrap_err();

            assert!(
                matches!(err, SmtpSessionOpenError::CleartextAuth(refused) if refused == mechanism),
                "expected CleartextAuth for {mechanism:?}, got {err:?}"
            );
        }

        let anonymous = Sasl::Anonymous(SaslAnonymousCreds { message: None });
        let exchange = [
            Write(b"AUTH ANONYMOUS =\r\n"),
            Read(b"235 2.7.0 accepted\r\n"),
        ];
        let steps = [&tcp_hello()[..], &exchange].concat();

        open(&tcp(), Some(anonymous), &Default::default(), &steps)
            .expect("ANONYMOUS discloses nothing, so the session authenticates");
    }

    /// A local socket, implicit TLS and a connection upgraded with
    /// STARTTLS each carry PLAIN with the default options.
    #[test]
    fn a_protected_transport_carries_plain_without_asking() {
        let hello = [
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 AUTH PLAIN\r\n"),
        ];
        let exchange = [Write(AUTH_PLAIN), Read(b"235 2.7.0 accepted\r\n")];

        let unix = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        let connect = [Connect(NetEndpoint::Unix("/run/sirup.sock".into()))];
        let steps = [&connect[..], &hello, &exchange].concat();
        open(&unix, Some(plain()), &Default::default(), &steps).unwrap();

        let tls = SmtpSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 465,
        };
        let connect = [Connect(NetEndpoint::Tls {
            host: "localhost".into(),
            port: 465,
            alpn: Vec::new(),
        })];
        let steps = [&connect[..], &hello, &exchange].concat();
        open(&tls, Some(plain()), &Default::default(), &steps).unwrap();

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };
        let upgrade = [
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\n"),
            TlsUpgrade("localhost", &[]),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 AUTH PLAIN\r\n"),
        ];
        let connect = [Connect(NetEndpoint::Tcp {
            host: "localhost".into(),
            port: 25,
        })];
        let steps = [&connect[..], &upgrade, &exchange].concat();
        open(&tcp(), Some(plain()), &opts, &steps).unwrap();
    }

    /// A URL without a host, or of a scheme with IPv4 hosts that is not
    /// SMTP, opens nothing; the error keeps the scheme, never the path.
    #[cfg(feature = "url")]
    #[test]
    fn urls_without_an_smtp_host_are_refused() {
        let url = Url::parse("smtp:relay").unwrap();
        let err = SmtpSessionTransport::from_url(&url).unwrap_err();
        assert!(
            matches!(&err, SmtpSessionOpenError::UrlMissingHost(url) if url == "smtp:"),
            "{err:?}"
        );

        let url = Url::parse("http://192.0.2.25").unwrap();
        let err = SmtpSessionTransport::from_url(&url).unwrap_err();
        assert!(
            matches!(&err, SmtpSessionOpenError::UrlUnsupportedScheme(_, s) if s == "http"),
            "{err:?}"
        );
    }
}
