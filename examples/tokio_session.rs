//! Full tokio session: answer every request of [`smtp_session_open`] with
//! tokio sockets and tokio-rustls, then implement [`SmtpClientAsync`]
//! over the same socket so every command comes with it.
//!
//! This is the "any other runtime" case. No io-smtp TLS feature is
//! involved: the runtime, the sockets, the TLS stack and the read buffer
//! belong to the consumer. What stays in io-smtp is the protocol
//! thinking: which socket the URL scheme implies, that the greeting
//! precedes the first EHLO, that STARTTLS is only offered on a cleartext
//! transport, that EHLO is re-issued once the connection is encrypted,
//! and which SASL exchange the credentials call for. The loops below
//! answer requests, they decide nothing.
//!
//! Run with: `URL=smtps://smtp.example.org DOMAIN=client.example.org LOGIN=alice PASSWORD=secret cargo run --example tokio_session`
//!
//! `smtp://` opens plain TCP, `smtps://` implicit TLS and `unix://` a
//! local socket. Setting `STARTTLS=1` on an `smtp://` URL takes the
//! upgrade path. The password is refused over plain TCP not upgraded,
//! unless `ALLOW_CLEARTEXT_AUTH=1`. Omitting the credentials stops after
//! the EHLO exchange, which is what a pre-authenticated socket proxy
//! wants.

use std::{borrow::Cow, env, error::Error, io, pin::pin, sync::Arc};

use io_free::{buffer::*, net::*, pump::*};
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
use io_smtp::{
    client::{HANDLE, IO, SmtpClientAsync, SmtpClientError},
    coroutine::*,
    rfc5321::SmtpEhloDomain,
    session::*,
};
use rustls::{ClientConfig, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::Url;

/// Read buffer, sized for line-oriented protocol traffic; it grows when
/// a reply does not fit.
const READ_BUFFER_SIZE: usize = 16 * 1024;
const READ_BUFFER_LIMIT: usize = 128 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let starttls = env::var("STARTTLS").is_ok();
    let allow_cleartext_auth = env::var("ALLOW_CLEARTEXT_AUTH").is_ok();

    let domain = env::var("DOMAIN").unwrap_or_else(|_| "localhost".to_string());
    let domain = SmtpEhloDomain::try_from(domain.as_str())?;

    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let config = ClientConfig::with_platform_verifier()?;

    let sasl = env::var("LOGIN")
        .ok()
        .zip(env::var("PASSWORD").ok())
        .map(|(authcid, passwd)| SaslPlainCreds {
            authzid: None,
            authcid,
            passwd: passwd.into(),
        });

    let opts = SmtpSessionOpenOptions {
        starttls,
        allow_cleartext_auth,
        alpn: default_alpn(),
        ..Default::default()
    };

    let (mut client, capabilities) =
        SmtpClientTokio::connect(&url, &config, domain, sasl, opts).await?;

    for capability in &capabilities {
        println!("{capability}");
    }

    tokio::spawn(async move { client.noop().await }).await??;

    Ok(())
}

/// A tokio SMTP client: a socket and its read buffer, nothing else.
/// Every command comes from [`SmtpClientAsync`].
struct SmtpClientTokio {
    stream: TokioStream,
    buffer: ReadBuffer,
}

impl SmtpClientTokio {
    /// Opens an authenticated session at `url` by answering the
    /// coroutine's requests with tokio sockets.
    ///
    /// The connect and upgrade requests are the whole difference with a
    /// command pump. Ordering is the coroutine's business, so a caller
    /// that gets it wrong is never asked for the next step. A connect
    /// always comes before any read, write or upgrade.
    async fn connect(
        url: &Url,
        config: &ClientConfig,
        domain: SmtpEhloDomain<'_>,
        sasl: Option<impl Into<Sasl>>,
        opts: SmtpSessionOpenOptions,
    ) -> Result<(Self, Vec<Cow<'static, str>>), Box<dyn Error>> {
        let transport = SmtpSessionTransport::from_url(url)?;
        let open = pin!(smtp_session_open(IO, &transport, &domain, sasl, &opts));
        let mut buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
        let mut pump = Pump::<Smtp, _, _>::new(open, &mut buffer);
        let mut stream: Option<TokioStream> = None;

        let missing = || String::from("SMTP session yielded I/O before connecting");

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Net(NetYield::Connect(NetConnectTo {
                        endpoint: NetEndpoint::Tcp { host, port },
                        ..
                    })) => {
                        let sock = TcpStream::connect((host.as_str(), port)).await?;
                        stream = Some(TokioStream::Tcp(sock));
                        answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                    }
                    SmtpYield::Net(NetYield::Connect(NetConnectTo {
                        endpoint: NetEndpoint::Tls { host, port, alpn },
                        ..
                    })) => {
                        let mut config = config.clone();
                        config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
                        let connector = TlsConnector::from(Arc::new(config));
                        let name = ServerName::try_from(host.clone())?;
                        let sock = TcpStream::connect((host.as_str(), port)).await?;
                        let tls = connector.connect(name, sock).await?;
                        stream = Some(TokioStream::Tls(Box::new(tls)));
                        answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                    }
                    SmtpYield::Net(NetYield::Connect(NetConnectTo {
                        endpoint: NetEndpoint::Unix(path),
                        ..
                    })) => {
                        let sock = UnixStream::connect(path).await?;
                        stream = Some(TokioStream::Unix(sock));
                        answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                    }
                    SmtpYield::Net(NetYield::TlsUpgrade((_, host, alpn))) => {
                        let mut config = config.clone();
                        config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
                        let connector = TlsConnector::from(Arc::new(config));
                        let plain = stream.take().ok_or_else(missing)?;
                        stream = Some(plain.upgrade_tls(&connector, host).await?);
                        answer.reply(SmtpOutput::Net(NetOutput::TlsUpgrade(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read((handle, _))) => {
                        let stream = stream.as_mut().ok_or_else(missing)?;
                        let n = stream.read(answer.spare(handle)?).await?;
                        answer.filled(handle, n);
                    }
                    SmtpYield::Net(NetYield::Write((_, pieces))) => {
                        let stream = stream.as_mut().ok_or_else(missing)?;

                        stream.write_all(&pieces).await?;

                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Close(_)) => {
                        stream = None;
                        answer.reply(SmtpOutput::Net(NetOutput::Close(Ok(()))));
                    }
                },
                PumpState::Complete(output) => break output,
            }
        };

        let (_, data) = output?;
        let stream = stream.ok_or_else(missing)?;
        Ok((Self { stream, buffer }, data.capabilities))
    }
}

impl SmtpClientAsync for SmtpClientTokio {
    /// Kept as `impl Future + Send` rather than an `async fn`: a trait
    /// `async fn` cannot state that its future is Send, and that bound is
    /// what lets any command move onto a spawned task.
    #[allow(clippy::manual_async_fn)]
    fn run<F, T, E>(
        &mut self,
        coroutine: F,
    ) -> impl Future<Output = Result<T, SmtpClientError>> + Send
    where
        F: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: Send,
        SmtpClientError: From<E>,
    {
        async move {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Smtp, F, _>::new(coroutine, &mut self.buffer);

            let output = loop {
                match pump.resume() {
                    PumpState::Yielded {
                        request: ask,
                        mut answer,
                    } => match ask {
                        SmtpYield::Net(NetYield::Read((handle, _))) => {
                            let spare = match answer.spare(handle) {
                                Ok(spare) => spare,
                                Err(err) => {
                                    answer.fail::<NetRead>(err.into());
                                    continue;
                                }
                            };

                            match self.stream.read(spare).await {
                                Ok(n) => answer.filled(handle, n),
                                Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                            }
                        }
                        SmtpYield::Net(NetYield::Write((_, bytes))) => {
                            let written = self.stream.write_all(&bytes).await;
                            answer.reply(SmtpOutput::Net(NetOutput::Write(
                                written.map_err(NetError::failed),
                            )));
                        }
                        SmtpYield::Net(NetYield::Connect(_)) => {
                            answer.fail::<NetConnect>(other_transport())
                        }
                        SmtpYield::Net(NetYield::TlsUpgrade(_)) => {
                            answer.fail::<NetTlsUpgrade>(other_transport())
                        }
                        SmtpYield::Net(NetYield::Close(_)) => {
                            answer.fail::<NetClose>(other_transport())
                        }
                    },
                    PumpState::Complete(output) => break output,
                }
            };

            Ok(output?)
        }
    }
}

/// The sockets [`smtp_session_open`] can ask for, plus the TLS session a
/// STARTTLS upgrade swaps in.
enum TokioStream {
    /// Plain TCP, from an `smtp://` URL.
    Tcp(TcpStream),
    /// TLS, either from an `smtps://` URL or from a STARTTLS upgrade.
    ///
    /// Boxed because a rustls session is far bigger than a bare socket,
    /// and an enum is as wide as its widest variant.
    Tls(Box<TlsStream<TcpStream>>),
    /// A local unix socket, from a `unix://` URL.
    Unix(UnixStream),
}

impl TokioStream {
    /// Reads whatever the socket has.
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf).await,
            Self::Tls(stream) => stream.read(buf).await,
            Self::Unix(stream) => stream.read(buf).await,
        }
    }

    /// Writes a whole piece, then flushes it; a short write would
    /// desynchronise the exchange, and TLS bytes left in the session
    /// would keep the reply read next from ever coming.
    async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.write_all(bytes).await,
            Self::Tls(stream) => {
                stream.write_all(bytes).await?;
                stream.flush().await
            }
            Self::Unix(stream) => stream.write_all(bytes).await,
        }
    }

    /// Consumes the plaintext socket and hands it to rustls, the
    /// STARTTLS half the coroutine cannot perform itself, verifying the
    /// certificate against `host`, the one the session asked.
    async fn upgrade_tls(
        self,
        connector: &TlsConnector,
        host: String,
    ) -> Result<Self, Box<dyn Error>> {
        let Self::Tcp(sock) = self else {
            let err = String::from("SMTP STARTTLS upgrade on an already-encrypted transport");
            return Err(err.into());
        };

        let name = ServerName::try_from(host)?;
        let tls = connector.connect(name, sock).await?;

        Ok(Self::Tls(Box::new(tls)))
    }
}

/// A connected client answering a request for another transport.
fn other_transport() -> NetError {
    NetError::failed(io::Error::other("SMTP command asked for another transport"))
}
