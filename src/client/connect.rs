//! End-to-end connect for the std client.
//!
//! It holds [`SmtpClientStd::connect`] and the one decision the
//! coroutines cannot make for themselves: drawing a SCRAM client nonce
//! when the caller supplied none.

use core::time::Duration;

use alloc::{borrow::Cow, vec::Vec};

use io_free::net::NetProfile;
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{HANDLE, IO, SMTP_READ_TIMEOUT, SmtpClient, SmtpClientError, SmtpClientStd},
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::*,
};

/// Optional settings for [`SmtpClientStd::connect`].
///
/// The default uses the TLS backend default, resolves the proxy from
/// the environment, skips authentication, follows the session defaults
/// and waits [`SMTP_READ_TIMEOUT`] at most for a read.
#[derive(Clone, Debug)]
pub struct SmtpClientStdConnectOptions {
    /// How the TLS transports are secured, implicit or via STARTTLS
    /// (see [`SmtpSessionOpenOptions::starttls`]).
    ///
    /// It carries the rustls/native-tls options; the provider itself is
    /// one the application enabled on pimalaya-stream. The session asks
    /// its ALPN protocols from [`SmtpSessionOpenOptions::alpn`] (see
    /// [`SmtpClientStd::default_alpn`] for the SMTP-conformant
    /// `["smtp"]`); when that list is empty, the ALPN list of these
    /// options (`tls.rustls.alpn`) takes its place, and when both are set
    /// and differ, [`SmtpClientStd::connect`] fails with
    /// [`SmtpClientError::AlpnConflict`] before connecting.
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
    /// SCRAM credentials carrying an empty nonce are given one drawn at
    /// connect time, an empty nonce being no nonce at all as far as RFC
    /// 5802 is concerned; a caller wanting its own passes it in the
    /// credentials.
    pub sasl: Option<Sasl>,
    /// The protocol options handed to [`smtp_session_open`].
    pub session: SmtpSessionOpenOptions,
    /// How long a read waits for the server, `None` waiting for ever.
    ///
    /// Defaults to [`SMTP_READ_TIMEOUT`]: a server gone silent mid-reply,
    /// or a connection a middle-box dropped, fails the read rather than
    /// blocking it, and loses the connection. It bounds the connect too,
    /// through a proxy or not, the TLS handshake of the connect or of an
    /// upgrade, and each write to a server not reading, as the read,
    /// connect and write timeouts of pimalaya-stream's [`NetHost`]. Each
    /// socket operation has the whole timeout (the TCP connect to each
    /// resolved address, each handshake read or write), not the connect
    /// as a whole. The name resolution and the connect of a Unix-domain
    /// socket wait for ever.
    pub read_timeout: Option<Duration>,
}

impl Default for SmtpClientStdConnectOptions {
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

impl SmtpClientStd {
    /// End-to-end connect: TCP/TLS, greeting, EHLO, optional STARTTLS
    /// with a second EHLO, optional SASL.
    ///
    /// `smtp://` is plain TCP (25), `smtps://` is implicit TLS (465),
    /// `unix://` is a local socket reaching a proxy such as sirup.
    /// `opts.session.starttls = true` is only valid on a cleartext
    /// transport. `domain` is the client identifier sent in EHLO,
    /// typically the sending host name or an address literal.
    ///
    /// Every protocol decision belongs to [`smtp_session_open`]; this
    /// method builds a [`NetHost`] from the TLS and proxy options and
    /// runs the session through the client's own pump, which answers its
    /// requests with the host. The commands then run on the handle the
    /// session opened. A caller on another runtime pumps the same
    /// coroutine with its own sockets.
    ///
    /// The host holds the TLS and proxy options as network profile 0,
    /// its only one: session options naming another fail with
    /// [`SmtpClientError::ProfileUnsupported`] before any connection.
    ///
    /// Returns the authenticated client and the capability lines
    /// reported by the last EHLO.
    pub fn connect(
        url: &Url,
        domain: SmtpEhloDomain<'_>,
        opts: SmtpClientStdConnectOptions,
    ) -> Result<(Self, Vec<Cow<'static, str>>), SmtpClientError> {
        let SmtpClientStdConnectOptions {
            tls,
            proxy,
            sasl,
            mut session,
            read_timeout,
        } = opts;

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
        let mut host = NetHost::new(tls, proxy);
        host.set_read_timeout(read_timeout);
        host.set_connect_timeout(read_timeout);
        host.set_write_timeout(read_timeout);
        let mut client = Self::with_host(host, HANDLE);
        let open = smtp_session_open(IO, &transport, &domain, sasl, &session);
        let (handle, data) = client.run(open)?;
        client.handle = handle;
        Ok((client, data.capabilities))
    }
}

/// Draws the SCRAM-SHA-256 client nonce a caller left empty.
///
/// RFC 5802 asks for printable ASCII without commas, hence the
/// alphanumeric sample, and at least 18 bytes of randomness. The
/// coroutines take the nonce as an input so they stay free of
/// randomness; this is where the std client makes that decision.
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
