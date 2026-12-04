//! End-to-end connect for the std client, the half that needs a TLS
//! provider.
//!
//! The module is gated once where it is declared, so nothing inside
//! repeats the feature list. It holds [`SmtpClientStd::connect`] and the
//! one decision the coroutines cannot make for themselves: drawing a
//! SCRAM client nonce when the caller supplied none.

use core::pin::pin;

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

use std::io;

use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{
    proxy::Proxy,
    stream::{Stream, TcpConnectOptions, TlsConnectOptions, UnixConnectOptions},
    tls::Tls,
};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{
        self as client, HANDLE, IO, READ_BUFFER_LIMIT, READ_BUFFER_SIZE, SmtpClientError,
        SmtpClientStd, net,
    },
    coroutine::*,
    rfc5321::SmtpEhloDomain,
    session::*,
};
use pimalaya_coroutine::{buffer::*, net::*, pump::*};

/// Optional settings for [`SmtpClientStd::connect`].
///
/// The default uses the TLS backend default, resolves the proxy from
/// the environment, skips authentication and follows the session
/// defaults.
#[derive(Clone, Debug, Default)]
pub struct SmtpClientStdConnectOptions {
    /// How the TLS transports are secured, implicit or via STARTTLS
    /// (see [`SmtpSessionOpenOptions::starttls`]).
    ///
    /// It carries the rustls/native-tls options. The session asks its
    /// ALPN protocols from [`SmtpSessionOpenOptions::alpn`] (see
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
    /// method only answers its transport requests with [`Stream`].
    /// A caller on another runtime pumps the same coroutine with its
    /// own sockets.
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
        } = opts;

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
        let open = pin!(smtp_session_open(IO, &transport, &domain, sasl, &session));
        let mut buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
        let mut pump = Pump::<Smtp, _, _>::new(open, &mut buffer);
        let mut stream: Option<Stream> = None;
        let mut tcp_host = String::new();

        while let Some((ask, answer)) = pump.resume() {
            match ask {
                SmtpYield::Connect(endpoint) => {
                    let connected = match endpoint {
                        NetEndpoint::Tcp { host, port } => {
                            let opts = TcpConnectOptions {
                                proxy: proxy.clone(),
                                ..Default::default()
                            };

                            tcp_host = host.clone();
                            Stream::connect_tcp(host, port, opts)
                        }
                        NetEndpoint::Tls { host, port, alpn } => {
                            let mut tls = tls.clone();
                            tls.rustls.alpn = alpn;

                            let opts = TlsConnectOptions {
                                tls,
                                proxy: proxy.clone(),
                                ..Default::default()
                            };

                            Stream::connect_tls(host, port, opts)
                        }
                        NetEndpoint::Unix(path) => {
                            Stream::connect_unix(path, UnixConnectOptions::default())
                        }
                    };

                    match connected {
                        Ok(connected) => {
                            stream = Some(connected);
                            answer.reply(SmtpReply::Connect(Ok(HANDLE)));
                        }
                        Err(err) => answer.fail::<NetConnect>(net::failed(err)),
                    }
                }
                SmtpYield::TlsUpgrade((_, host, alpn)) => {
                    let mut tls = tls.clone();
                    tls.rustls.alpn = alpn;

                    let secure = match stream.take() {
                        Some(_) if host != tcp_host => Err(net::other_host(&host, &tcp_host)),
                        Some(plain) => plain.upgrade_tls(&tls).map_err(net::failed),
                        None => Err(not_connected()),
                    };

                    match secure {
                        Ok(secure) => {
                            stream = Some(secure);
                            answer.reply(SmtpReply::TlsUpgrade(Ok(())));
                        }
                        Err(err) => answer.fail::<NetTlsUpgrade>(err),
                    }
                }
                SmtpYield::Read((handle, timeout)) => match stream.as_mut() {
                    Some(stream) => {
                        client::read(answer, handle, |spare| net::read(stream, spare, timeout))
                    }
                    None => answer.fail::<NetRead>(not_connected()),
                },
                SmtpYield::Write((_, bytes)) => {
                    let written = match stream.as_mut() {
                        Some(stream) => client::write(stream, &bytes),
                        None => Err(not_connected()),
                    };

                    answer.reply(SmtpReply::Write(written));
                }
            }
        }

        let (_, data) = pump.output()?;
        let stream =
            stream.ok_or_else(|| SmtpClientError::Transport(Box::new(io_not_connected())))?;
        let mut client = Self::new(stream);
        client.buffer = buffer;
        Ok((client, data.capabilities))
    }
}

/// The session asked for I/O before connecting.
fn io_not_connected() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "SMTP session not connected")
}

fn not_connected() -> NetError {
    NetError::failed(io_not_connected())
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
