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
//!     session::{
//!         SmtpSessionOpenOptions, smtp_session_open, transport::SmtpSessionTransport,
//!     },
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

pub mod error;
pub mod transport;

use alloc::{borrow::Cow, string::String, vec::Vec};

use io_free::{
    io::Io,
    net::{Handle, NetEndpoint, NetProfile},
};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
use log::debug;

use crate::{
    coroutine::SmtpSessionIo,
    rfc3207::starttls::*,
    rfc4954::authenticate::*,
    rfc5321::{ehlo::*, ehlo_domain::SmtpEhloDomain, greeting::*},
    session::{error::SmtpSessionOpenError, transport::SmtpSessionTransport},
};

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
    ///
    /// [`default_alpn`]: crate::session::transport::default_alpn
    pub alpn: Vec<String>,
    /// The network settings the connection opens with, as the
    /// application numbers them; the host maps it to its TLS and proxy.
    pub profile: NetProfile,
}

impl SmtpSessionOpenOptions {
    /// The options of the AUTH exchange: the defaults of each mechanism
    /// but the SCRAM iteration bounds of these options.
    fn authenticate_options(&self) -> SmtpAuthenticateOptions {
        SmtpAuthenticateOptions {
            #[cfg(feature = "scram")]
            scram: SaslScramOptions {
                min_iterations: self.scram_min_iterations,
                max_iterations: self.scram_max_iterations,
            },
            ..Default::default()
        }
    }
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

    let auth = opts.authenticate_options();
    smtp_authenticate(io, handle, sasl.into(), domain, &auth).await?;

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
