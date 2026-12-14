//! # Session opening
//!
//! The composite coroutine from a bare address to an authenticated session:
//! transport, greeting, EHLO, STARTTLS and EHLO again, then SASL.
//!
//! The handshake's protocol knowledge lives in a coroutine so every runtime
//! shares it: [`smtp_session_open`] asks for connects and TLS upgrades beside
//! reads and writes, the caller answers with its own sockets and inherits the
//! order. SMTP has no PREAUTH: with no SASL given, nothing authenticates.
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield, connect::NetEndpoint};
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
//!                     let NetEndpoint::Tcp { host, port } = connect.endpoint else {
//!                         unreachable!("plain TCP");
//!                     };
//!
//!                     let tcp = TcpStream::connect((host.as_str(), port));
//!                     stream = Some(tcp.unwrap());
//!                     let connected = NetOutput::Connect(Ok(Handle(0)));
//!                     answer.reply(SmtpOutput::Net(connected));
//!                 }
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.as_mut().unwrap().write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.as_mut().unwrap().read(spare).unwrap();
//!                     answer.filled(params.handle, n);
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

use io_free::{buffer::Handle, io::Io};
use io_net::{
    NetAsk,
    connect::{NetEndpoint, NetProfile},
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
/// The default upgrades nothing, as an `smtps://` transport and a local socket
/// both want.
#[derive(Clone, Debug, Default)]
pub struct SmtpSessionOpenOptions {
    /// Upgrades with STARTTLS after the first EHLO; cleartext transports only.
    pub starttls: bool,
    /// Lowest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_min_iterations: Option<u32>,
    /// Highest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_max_iterations: Option<u32>,
    /// The protocols offered through ALPN on TLS, implicit or after STARTTLS.
    ///
    /// None skips ALPN; [`transport::default_alpn`] gives the SMTP one.
    pub alpn: Vec<String>,
    /// The application's numbering of the network settings (TLS, proxy).
    pub profile: NetProfile,
}

impl SmtpSessionOpenOptions {
    /// The AUTH options: each mechanism's defaults, the SCRAM bounds aside.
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
    /// The capability lines of the last EHLO, after any STARTTLS, before AUTH.
    pub capabilities: Vec<Cow<'static, str>>,
}

/// Opens an SMTP session: [`smtp_session_connect`] then [`smtp_session_start`].
///
/// A failure after the connect leaves its handle with the host: a host kept
/// alive after it runs the two itself and closes the handle.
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

/// Connects as `transport` says and returns the handle.
///
/// With the settings of `opts.profile`; an implicit TLS session offers
/// `opts.alpn`. STARTTLS asked of a transport that cannot take it is refused
/// before connecting.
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

/// Starts a session on `handle`: greeting, EHLO, STARTTLS, EHLO, then SASL.
///
/// The upgrade names the transport host, so a host shared by protocols needs
/// no per-session settings. EHLO goes again over TLS (RFC 3207 §4.2), and bytes
/// past the STARTTLS 220 refuse the upgrade. SCRAM credentials with an empty
/// client nonce get one drawn from the host's random bytes.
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

/// The host STARTTLS upgrades to, refusing a transport that cannot take it.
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

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use io_free::io::Io;
    use io_sasl::mechanism::Sasl;

    use crate::{
        coroutine::Smtp,
        rfc5321::ehlo_domain::SmtpEhloDomain,
        session::{SmtpSessionOpenOptions, smtp_session_open, transport::SmtpSessionTransport},
    };

    /// A session opens on a multi-thread runtime: its future is `Send`.
    #[test]
    fn a_session_opening_is_send() {
        fn send<T: Send>(_: &T) {}

        let transport = SmtpSessionTransport::Unix(String::from("/run/smtp.sock"));
        let domain = SmtpEhloDomain::try_from("localhost").unwrap();
        let opts = SmtpSessionOpenOptions::default();
        let sasl: Option<Sasl> = None;

        send(&smtp_session_open(
            Io::<Smtp>::new(),
            &transport,
            &domain,
            sasl,
            &opts,
        ));
    }
}
