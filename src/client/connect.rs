//! # SMTP client connect
//!
//! The part of a connect no runtime changes: the options, the URL read
//! into a transport, the ALPN lists reconciled, the SCRAM nonce drawn, the
//! session coroutine built. A runtime builds its host from what
//! [`SmtpClientConnectOptions::prepare`] returns and pumps the session.

use core::{future::Future, time::Duration};

use io_free::net::{Handle, NetProfile};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{proxy::Proxy, tls::Tls};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{IO, error::SmtpClientError},
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::{
        SmtpSessionOpenData, SmtpSessionOpenOptions, error::SmtpSessionOpenError,
        smtp_session_open, transport::SmtpSessionTransport,
    },
};

/// How long a read waits for the server, by default: 60 s, what the
/// streams of pimalaya-stream waited before.
///
/// It bounds the connect, the TLS handshake of a connect or an upgrade,
/// and each write to a server not reading as well.
pub const SMTP_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The output of [`smtp_session_open`].
type SessionOpen = Result<(Handle, SmtpSessionOpenData), SmtpSessionOpenError>;

/// Optional settings of a connect.
///
/// The default uses the TLS backend default, resolves the proxy from
/// the environment, skips authentication, follows the session defaults
/// and waits [`SMTP_READ_TIMEOUT`] at most for a read.
#[derive(Clone, Debug)]
pub struct SmtpClientConnectOptions {
    /// How the TLS transports are secured, by the provider the application
    /// enabled on pimalaya-stream.
    ///
    /// Its `rustls.alpn` stands in for an empty
    /// [`SmtpSessionOpenOptions::alpn`] (`["smtp"]` from `default_alpn`);
    /// both set and different fail with [`SmtpClientError::AlpnConflict`].
    pub tls: Tls,
    /// How the TCP and TLS transports reach the server.
    ///
    /// [`Proxy::System`] resolves it from the environment,
    /// [`Proxy::None`] connects directly. A local socket ignores it.
    pub proxy: Proxy,
    /// The SASL mechanism to authenticate with, `None` skipping
    /// authentication, since SMTP has no PREAUTH greeting to skip it
    /// for you.
    ///
    /// SCRAM credentials with an empty nonce get one drawn at connect
    /// time (RFC 5802 reads an empty nonce as none).
    pub sasl: Option<Sasl>,
    /// The protocol options handed to [`smtp_session_open`].
    pub session: SmtpSessionOpenOptions,
    /// How long a read waits for the server, `None` waiting for ever.
    ///
    /// Defaults to [`SMTP_READ_TIMEOUT`]. It bounds each socket operation
    /// of the connect, the TLS handshakes and each write as well; the
    /// name resolution and a Unix-domain connect wait for ever.
    pub read_timeout: Option<Duration>,
}

impl SmtpClientConnectOptions {
    /// Prepares a connect to `url`, sending `domain` in EHLO, before any
    /// socket opens.
    ///
    /// Fails with [`SmtpClientError::ProfileUnsupported`] when the session
    /// names a profile other than 0, the only one a host built from these
    /// options holds, and with [`SmtpClientError::AlpnConflict`] or a
    /// URL error of [`SmtpSessionTransport::from_url`].
    pub fn prepare<'a>(
        self,
        url: &Url,
        domain: SmtpEhloDomain<'a>,
    ) -> Result<SmtpClientConnect<impl Future<Output = SessionOpen> + use<'a>>, SmtpClientError>
    {
        let Self {
            tls,
            proxy,
            sasl,
            mut session,
            read_timeout,
        } = self;

        if session.profile != NetProfile::default() {
            return Err(SmtpClientError::ProfileUnsupported(session.profile));
        }

        if session.alpn.is_empty() {
            session.alpn = tls.rustls.alpn.clone();
        } else if !tls.rustls.alpn.is_empty() && tls.rustls.alpn != session.alpn {
            return Err(SmtpClientError::AlpnConflict {
                tls: tls.rustls.alpn,
                session: session.alpn,
            });
        }

        let transport = SmtpSessionTransport::from_url(url)?;
        let sasl = sasl.map(with_client_nonce);

        let open = async move { smtp_session_open(IO, &transport, &domain, sasl, &session).await };

        Ok(SmtpClientConnect {
            tls,
            proxy,
            read_timeout,
            open,
        })
    }
}

impl Default for SmtpClientConnectOptions {
    fn default() -> Self {
        Self {
            tls: Tls::default(),
            proxy: Proxy::default(),
            sasl: None,
            session: SmtpSessionOpenOptions::default(),
            read_timeout: Some(SMTP_READ_TIMEOUT),
        }
    }
}

/// What a connect opens with: the settings of the host, profile 0, and
/// the session to pump on it.
pub struct SmtpClientConnect<F> {
    /// How the TLS transports are secured.
    pub tls: Tls,
    /// How the TCP and TLS transports reach the server.
    pub proxy: Proxy,
    /// The read, connect and write timeout of the host.
    pub read_timeout: Option<Duration>,
    /// The [`smtp_session_open`] coroutine, returning the handle the
    /// commands run on and the capabilities of the last EHLO.
    pub open: F,
}

/// Draws the SCRAM-SHA-256 client nonce a caller left empty.
///
/// RFC 5802 asks for printable ASCII without commas, hence the
/// alphanumeric sample, and at least 18 bytes of randomness. The
/// coroutines take the nonce as an input so they stay free of randomness.
#[cfg(feature = "scram")]
fn with_client_nonce(sasl: Sasl) -> Sasl {
    match sasl {
        Sasl::ScramSha256(creds) if creds.nonce.is_empty() => {
            let nonce = rng().sample_iter(Alphanumeric).take(24).collect();
            Sasl::ScramSha256(SaslScramCreds { nonce, ..creds })
        }
        sasl => sasl,
    }
}

/// Stands in when the scram feature is off: no mechanism reads a nonce.
#[cfg(not(feature = "scram"))]
fn with_client_nonce(sasl: Sasl) -> Sasl {
    sasl
}
