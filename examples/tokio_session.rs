//! # Tokio session
//!
//! Opens a session and sends NOOP through [`SmtpRunAsync`], on an
//! `app_async!` catalogue whose net module answers with tokio sockets and
//! tokio-rustls, its random module with rustls' secure source.
//!
//! The runtime, sockets and TLS stack are the application's net module; the
//! protocol decisions (the socket a scheme implies, greeting before EHLO, a
//! second EHLO after STARTTLS, the SASL exchange) stay in io-smtp. The
//! module answers requests, it decides nothing.
//!
//! Run `cargo run --example tokio_session` with `URL`, `DOMAIN`, `LOGIN` and
//! `PASSWORD`. `STARTTLS=1` upgrades an `smtp://` URL (`smtps://` and
//! `unix://` work too). Without credentials it stops after EHLO, as a
//! pre-authenticated socket proxy wants.

use std::{env, error::Error, sync::Arc};

use io_free::{app_async, run::RunAsync};
use io_net::NetAsk;
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
use io_smtp::{
    client::SmtpRunAsync,
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::{
        SmtpSessionOpenOptions,
        transport::{SmtpSessionTransport, default_alpn},
    },
};
use rustls::{ClientConfig, crypto::ring};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::spawn;
use url::Url;

use crate::net_tokio::NetTokioView;

app_async! {
    net: crate::net_tokio;
    random: crate::random;
}

/// The application's configuration, projected onto each module's view:
/// the net one shared, so the catalogue borrows nothing of it.
struct Config {
    net: Arc<NetTokioView>,
}

impl AsRef<Arc<NetTokioView>> for Config {
    fn as_ref(&self) -> &Arc<NetTokioView> {
        &self.net
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let transport = SmtpSessionTransport::from_url(&url)?;
    let starttls = env::var("STARTTLS").is_ok();

    let domain = env::var("DOMAIN").unwrap_or_else(|_| "localhost".to_string());
    let domain = SmtpEhloDomain::try_from(domain.as_str())?;

    ring::default_provider().install_default().ok();

    let sasl = env::var("LOGIN")
        .ok()
        .zip(env::var("PASSWORD").ok())
        .map(|(authcid, passwd)| {
            Sasl::Plain(SaslPlainCreds {
                authzid: None,
                authcid,
                passwd: passwd.into(),
            })
        });

    let opts = SmtpSessionOpenOptions {
        starttls,
        alpn: default_alpn(),
        ..Default::default()
    };

    let tls = ClientConfig::with_platform_verifier()?;
    let config = Config {
        net: Arc::new(NetTokioView { tls }),
    };

    let mut app = App::new(&config);
    let opened = app.smtp_session_open(&transport, domain, sasl, &opts).await;
    let (mut session, data) = opened?;

    for capability in &data.capabilities {
        println!("{capability}");
    }

    let (mut app, mut session) = spawn(async move {
        let noop = app.smtp_noop(&mut session).await;
        noop.map(|()| (app, session))
    })
    .await??;

    app.smtp_quit(&mut session).await?;
    app.run(|io| io.close(session.handle)).await?;

    Ok(())
}

/// A net module over tokio sockets and tokio-rustls.
mod net_tokio {
    use std::{io, sync::Arc};

    use io_free::{
        app::{self, ServeAsync},
        buffer::{Handle, HostBuffers},
        pump::Answer,
        vocab::Yields,
    };
    use io_net::{
        Net, NetAnswer, NetClose, NetError, NetIo, NetRead, NetSlot, NetWrite, NetYield,
        connect::{NetConnect, NetEndpoint},
        tls::NetTlsUpgrade,
    };
    use rustls::{ClientConfig, pki_types::ServerName};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UnixStream},
    };
    use tokio_rustls::{TlsConnector, client::TlsStream};

    /// The settings the module is built from.
    pub struct NetTokioView {
        /// The TLS settings, ALPN aside: each stream offers its own.
        pub tls: ClientConfig,
    }

    /// The streams, each at the index of its handle.
    pub struct NetTokio {
        view: Arc<NetTokioView>,
        streams: Vec<Option<TokioStream>>,
    }

    impl NetTokio {
        /// A connector offering `alpn`.
        fn connector(&self, alpn: Vec<String>) -> TlsConnector {
            let mut config = self.view.tls.clone();
            config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
            TlsConnector::from(Arc::new(config))
        }

        /// Opens a stream to `endpoint`.
        async fn connect(&self, endpoint: NetEndpoint) -> io::Result<TokioStream> {
            match endpoint {
                NetEndpoint::Tcp { host, port } => {
                    let sock = TcpStream::connect((host.as_str(), port)).await?;
                    Ok(TokioStream::Tcp(sock))
                }
                NetEndpoint::Tls { host, port, alpn } => {
                    let connector = self.connector(alpn);
                    let sock = TcpStream::connect((host.as_str(), port)).await?;
                    let name = ServerName::try_from(host).map_err(io::Error::other)?;
                    let tls = connector.connect(name, sock).await?;
                    Ok(TokioStream::Tls(Box::new(tls)))
                }
                NetEndpoint::Unix(path) => {
                    let sock = UnixStream::connect(path).await?;
                    Ok(TokioStream::Unix(sock))
                }
            }
        }

        /// The open stream of `handle`.
        fn stream(&mut self, handle: Handle) -> io::Result<&mut TokioStream> {
            let stream = self.streams.get_mut(handle.0 as usize);
            let stream = stream.and_then(Option::as_mut);
            stream.ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
        }
    }

    impl app::Module<'_> for NetTokio {
        type Vocab = Net;
        type View = Arc<NetTokioView>;

        fn new(view: Arc<NetTokioView>) -> Self {
            Self {
                view,
                streams: Vec::new(),
            }
        }
    }

    impl<V: NetIo> ServeAsync<Net, V> for NetTokio {
        async fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
            match ask {
                NetYield::Connect(to) => match self.connect(to.endpoint).await {
                    Ok(stream) => {
                        let handle = Handle(self.streams.len() as u32);
                        self.streams.push(Some(stream));
                        answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
                    }
                    Err(err) => answer.fail::<NetConnect>(NetError::failed(err)),
                },
                NetYield::TlsUpgrade(params) => {
                    let connector = self.connector(params.alpn);
                    let index = params.handle.0 as usize;
                    let plain = self.streams.get_mut(index).and_then(Option::take);

                    match TokioStream::upgrade(plain, &connector, params.host).await {
                        Ok(tls) => {
                            self.streams[index] = Some(tls);
                            answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(())));
                        }
                        Err(err) => answer.fail::<NetTlsUpgrade>(NetError::failed(err)),
                    }
                }
                NetYield::Read(params) => {
                    let handle = params.handle;

                    let spare = match answer.spare(handle) {
                        Ok(spare) => spare,
                        Err(full) => return answer.fail::<NetRead>(full.into()),
                    };

                    let read = match self.stream(handle) {
                        Ok(stream) => stream.read(spare).await,
                        Err(err) => Err(err),
                    };

                    match read {
                        Ok(n) => answer.filled(handle, n),
                        Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                    }
                }
                NetYield::Write(params) => {
                    let written = match self.stream(params.handle) {
                        Ok(stream) => stream.write_all(&params.bytes).await,
                        Err(err) => Err(err),
                    };

                    let written = written.map_err(NetError::failed);
                    answer.reply(<V as Yields<NetWrite>>::reply(written));
                }
                NetYield::Close(handle) => {
                    if let Some(stream) = self.streams.get_mut(handle.0 as usize) {
                        *stream = None;
                    }

                    answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
                }
                _ => unimplemented!("a request SMTP never asks"),
            }
        }
    }

    /// The sockets an SMTP session can ask for, STARTTLS included.
    enum TokioStream {
        /// Plain TCP, from an `smtp://` URL.
        Tcp(TcpStream),
        /// TLS, from an `smtps://` URL or a STARTTLS upgrade.
        ///
        /// Boxed: a rustls session is far wider than a bare socket.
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

        /// Writes the bytes whole and flushes them.
        ///
        /// A short write would desynchronise the exchange, and TLS bytes left
        /// in the session would keep the next reply from ever coming.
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

        /// Hands a plaintext socket to rustls, checking the certificate
        /// against `host`, the name the session asked.
        async fn upgrade(
            plain: Option<Self>,
            connector: &TlsConnector,
            host: String,
        ) -> io::Result<Self> {
            let Some(Self::Tcp(sock)) = plain else {
                return Err(io::Error::other("STARTTLS upgrade of no plain TCP stream"));
            };

            let name = ServerName::try_from(host).map_err(io::Error::other)?;
            let tls = connector.connect(name, sock).await?;

            Ok(Self::Tls(Box::new(tls)))
        }
    }

    /// The module the catalogue reads.
    pub type Module<'a> = NetTokio;

    /// Its slot.
    pub type Slot = NetSlot;
}

/// The random module: the secure source of the TLS provider, for a SCRAM
/// client nonce left empty.
mod random {
    use io_free::{
        app::{self, ServeAsync},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };
    use io_random::{RandomBytes, RandomError, RandomSlot};

    /// Draws the random bytes the coroutines ask for.
    pub struct RandomTokio;

    impl app::Module<'_> for RandomTokio {
        type Vocab = RandomBytes;
        type View = ();

        fn new((): ()) -> Self {
            Self
        }
    }

    impl<V: Yields<RandomBytes>> ServeAsync<RandomBytes, V> for RandomTokio {
        async fn serve<B: HostBuffers>(&mut self, len: usize, answer: Answer<'_, V, B>) {
            let mut bytes = vec![0; len];
            let random = rustls::crypto::ring::default_provider().secure_random;
            let drawn = random.fill(&mut bytes).map(|()| bytes);
            answer.reply(V::reply(drawn.map_err(|_| RandomError::Unavailable)));
        }
    }

    pub type Module<'a> = RandomTokio;

    pub type Slot = RandomSlot;
}
