//! One scenario (greeting, EHLO, a message sent, QUIT) run by three hosts
//! against a local server on the loopback: a blocking std host, a tokio
//! current-thread host, and a tokio multi-thread host spawning each
//! command on its own task.

#![cfg(feature = "std")]

use std::{
    borrow::Cow,
    error::Error,
    io::{self, BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    pin::pin,
    thread,
};

use io_smtp::{
    client::{SmtpClient, SmtpClientAsync, SmtpClientError, SmtpClientStd},
    coroutine::{Smtp, SmtpReply, SmtpYield},
    message::SmtpMessageSendOptions,
    rfc3207::starttls::SmtpStartTlsError,
    rfc5321::{SmtpEhloDomain, SmtpForwardPath, SmtpMailbox, SmtpReversePath, noop::SmtpNoopError},
    send::SmtpCommandSendError,
};
use pimalaya_coroutine::{
    buffer::ReadBuffer,
    net::{NetConnect, NetError, NetRead, NetTlsUpgrade},
    pump::Pump,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MESSAGE: &[u8] = b"Subject: hi\r\n\r\nHello.\r\n";

/// Serves one connection on the loopback, replying by the first word of
/// each line, and returns what the client sent.
fn serve() -> (SocketAddr, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut received = Vec::new();
        let mut data = false;

        writer.write_all(b"220 localhost ESMTP\r\n").unwrap();

        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }

            if data {
                if line == ".\r\n" {
                    data = false;
                    writer.write_all(b"250 queued\r\n").unwrap();
                }
                continue;
            }

            received.push(line.trim_end().to_owned());
            data = line.starts_with("DATA");

            let reply: &[u8] = match line.get(..4).unwrap_or_default() {
                "EHLO" => b"250-localhost\r\n250 8BITMIME\r\n",
                "MAIL" | "RCPT" => b"250 ok\r\n",
                "DATA" => b"354 go\r\n",
                "QUIT" => b"221 bye\r\n",
                _ => b"500 what\r\n",
            };
            writer.write_all(reply).unwrap();

            if line.starts_with("QUIT") {
                break;
            }
        }

        received
    });

    (addr, server)
}

fn domain() -> SmtpEhloDomain<'static> {
    SmtpEhloDomain::try_from("localhost").unwrap()
}

fn from() -> SmtpReversePath<'static> {
    SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("alice@localhost").unwrap())
}

fn to() -> Vec<SmtpForwardPath<'static>> {
    vec![SmtpForwardPath(
        SmtpMailbox::try_from("bob@localhost").unwrap(),
    )]
}

/// What every host must have sent.
fn expected() -> Vec<String> {
    let lines = [
        "EHLO localhost",
        "MAIL FROM:<alice@localhost>",
        "RCPT TO:<bob@localhost>",
        "DATA",
        "QUIT",
    ];
    lines.map(String::from).to_vec()
}

#[test]
fn blocking_std_host() {
    let (addr, server) = serve();
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let mut client = SmtpClientStd::new(stream);

    client.greeting().unwrap();
    client.ehlo(domain()).unwrap();
    let options = SmtpMessageSendOptions::default();
    let refused = client.send(from(), to(), MESSAGE, options).unwrap();
    assert!(refused.is_empty());
    client.quit().unwrap();

    assert_eq!(server.join().unwrap(), expected());
}

/// The addresses a caller holds, as an application reads them from its
/// own envelope.
struct Envelope {
    domain: String,
    from: String,
    to: Vec<String>,
}

impl Envelope {
    fn new() -> Self {
        Self {
            domain: String::from("localhost"),
            from: String::from("alice@localhost"),
            to: vec![String::from("bob@localhost")],
        }
    }

    fn domain(&self) -> SmtpEhloDomain<'_> {
        SmtpEhloDomain::try_from(self.domain.as_str()).unwrap()
    }

    fn from(&self) -> SmtpReversePath<'_> {
        SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from(self.from.as_str()).unwrap())
    }

    fn to(&self) -> Vec<SmtpForwardPath<'_>> {
        let to = self.to.iter().map(|to| SmtpMailbox::try_from(to.as_str()));
        to.map(|to| SmtpForwardPath(to.unwrap())).collect()
    }
}

/// The commands borrow their arguments for the length of the call: a
/// caller sends with paths parsed from its own strings, without making
/// them `'static`.
#[test]
fn blocking_std_host_with_borrowed_paths() {
    let (addr, server) = serve();
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let mut client = SmtpClientStd::new(stream);
    let envelope = Envelope::new();

    client.greeting().unwrap();
    client.ehlo(envelope.domain()).unwrap();
    let options = SmtpMessageSendOptions::default();
    let refused = client.send(envelope.from(), envelope.to(), MESSAGE, options);
    assert!(refused.unwrap().is_empty());
    client.quit().unwrap();
    drop(envelope);

    assert_eq!(server.join().unwrap(), expected());
}

/// A tokio client: the same coroutines, answered with tokio sockets.
struct SmtpClientTokio {
    stream: TcpStream,
    buffer: ReadBuffer,
}

impl SmtpClientTokio {
    async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            buffer: ReadBuffer::new(1024, 128 * 1024),
        }
    }
}

impl SmtpClientAsync for SmtpClientTokio {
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

            while let Some((ask, mut answer)) = pump.resume() {
                match ask {
                    SmtpYield::Read((handle, _)) => {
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
                    SmtpYield::Write((_, bytes)) => {
                        let written = self.stream.write_all(&bytes).await;
                        answer.reply(SmtpReply::Write(written.map_err(NetError::failed)));
                    }
                    SmtpYield::Connect(_) => answer.fail::<NetConnect>(other_transport()),
                    SmtpYield::TlsUpgrade(_) => answer.fail::<NetTlsUpgrade>(other_transport()),
                }
            }

            Ok(pump.output()?)
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_current_thread_host() {
    let (addr, server) = serve();
    let mut client = SmtpClientTokio::connect(addr).await;

    client.greeting().await.unwrap();
    client.ehlo(domain()).await.unwrap();
    let options = SmtpMessageSendOptions::default();
    let refused = client.send(from(), to(), MESSAGE, options).await.unwrap();
    assert!(refused.is_empty());
    client.quit().await.unwrap();

    assert_eq!(server.join().unwrap(), expected());
}

/// The async twin borrows the same way: the command future holds the
/// caller's paths, not copies of them.
#[tokio::test(flavor = "current_thread")]
async fn tokio_current_thread_host_with_borrowed_paths() {
    let (addr, server) = serve();
    let mut client = SmtpClientTokio::connect(addr).await;
    let envelope = Envelope::new();

    client.greeting().await.unwrap();
    client.ehlo(envelope.domain()).await.unwrap();
    let options = SmtpMessageSendOptions::default();
    let refused = client.send(envelope.from(), envelope.to(), MESSAGE, options);
    assert!(refused.await.unwrap().is_empty());
    client.quit().await.unwrap();
    drop(envelope);

    assert_eq!(server.join().unwrap(), expected());
}

/// Each command moves the client onto a task of its own and back: the
/// command futures must be `Send` and `'static`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_multi_thread_host_spawning_each_command() {
    let (addr, server) = serve();
    let client = SmtpClientTokio::connect(addr).await;

    let client = tokio::spawn(async move {
        let mut client = client;
        client.greeting().await.unwrap();
        client
    });
    let client = client.await.unwrap();

    let client = tokio::spawn(async move {
        let mut client = client;
        let capabilities: Vec<Cow<'static, str>> = client.ehlo(domain()).await.unwrap();
        assert!(capabilities.iter().any(|c| c == "8BITMIME"));
        client
    });
    let client = client.await.unwrap();

    let client = tokio::spawn(async move {
        let mut client = client;
        let options = SmtpMessageSendOptions::default();
        let refused = client.send(from(), to(), MESSAGE, options).await.unwrap();
        assert!(refused.is_empty());
        client
    });
    let client = client.await.unwrap();

    tokio::spawn(async move {
        let mut client = client;
        client.quit().await.unwrap();
    })
    .await
    .unwrap();

    assert_eq!(server.join().unwrap(), expected());
}

/// A connected client answering a request for another transport.
fn other_transport() -> NetError {
    NetError::failed(io::Error::other("SMTP command asked for another transport"))
}

/// A stream whose writes succeed and whose reads fail.
struct Reset;

impl io::Read for Reset {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::ConnectionReset, "peer reset"))
    }
}

impl Write for Reset {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The host answers the failed read to the coroutine, which returns it
/// in its own error, the stream's error whole.
#[test]
fn a_failed_read_comes_back_in_the_command_error() {
    let mut client = SmtpClientStd::new(Reset);
    let err = client.noop().unwrap_err();

    let SmtpClientError::Noop(SmtpNoopError::Send(SmtpCommandSendError::Net(net))) = &err else {
        panic!("expected a network error, got {err:?}");
    };

    let host = net.source().and_then(|err| err.downcast_ref::<io::Error>());
    assert_eq!(
        host.map(io::Error::kind),
        Some(io::ErrorKind::ConnectionReset)
    );
}

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
pimalaya_coroutine::vocab! {
    Bytes, BytesYield, BytesReply {
        Net(group pimalaya_coroutine::net_group),
    }
}

/// The shared host verifies the certificate against the host a stream
/// connected to, so it refuses an upgrade naming another one rather than
/// verifying the wrong name.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
#[test]
fn the_shared_host_refuses_an_upgrade_naming_another_host() {
    use io_smtp::client::NetHost;
    use pimalaya_coroutine::{
        io::Io,
        net::{NetEndpoint, NetError},
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let coroutine = pin!(async {
        let io = Io::<Bytes>::new();
        let endpoint = NetEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port,
        };
        let handle = io.connect(endpoint).await?;
        let alpn = vec![String::from("smtp")];
        io.tls_upgrade(handle, "smtp.example.org".into(), alpn)
            .await
    });

    let mut pump = Pump::<Bytes, _, _>::new(coroutine, ReadBuffer::new(64, 64));
    let mut net = NetHost::default();

    while let Some((BytesYield::Net(ask), answer)) = pump.resume() {
        net.answer(ask, answer);
    }

    let err = pump.output().unwrap_err();
    let NetError::Failed(host) = &err else {
        panic!("expected a host error, got {err:?}");
    };

    let host = host.downcast_ref::<io::Error>().map(io::Error::kind);
    assert_eq!(host, Some(io::ErrorKind::InvalidInput));
}

/// An ALPN list set on the TLS options only still reaches the server: the
/// std client offers it on the session's behalf. The loopback server reads
/// the ClientHello and hangs up, so the connect fails after it.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
#[test]
fn an_alpn_list_set_on_the_tls_options_is_offered() {
    use std::io::Read;

    use io_smtp::client::SmtpClientStdConnectOptions;
    use pimalaya_stream::{
        proxy::Proxy,
        tls::{Rustls, Tls, TlsProvider},
    };
    use url::Url;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).unwrap();
        let len = u16::from_be_bytes([header[3], header[4]]);
        let mut hello = vec![0; usize::from(len)];
        stream.read_exact(&mut hello).unwrap();
        hello
    });

    let tls = Tls {
        provider: Some(TlsProvider::Rustls),
        rustls: Rustls {
            alpn: vec![String::from("smtp")],
            ..Default::default()
        },
        ..Default::default()
    };

    let opts = SmtpClientStdConnectOptions {
        tls,
        proxy: Proxy::None,
        ..Default::default()
    };

    let url = Url::parse(&format!("smtps://127.0.0.1:{port}")).unwrap();
    assert!(SmtpClientStd::connect(&url, domain(), opts).is_err());

    let hello = server.join().unwrap();
    let offered = hello.windows(5).any(|window| window == b"\x04smtp");
    assert!(offered, "no smtp ALPN in the ClientHello");
}

/// ALPN lists set both on the TLS options and on the session, and
/// different, fail the connect before any socket opens.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
#[test]
fn conflicting_alpn_lists_fail_before_connecting() {
    use io_smtp::{client::SmtpClientStdConnectOptions, session::SmtpSessionOpenOptions};
    use pimalaya_stream::tls::{Rustls, Tls};
    use url::Url;

    let tls = Tls {
        rustls: Rustls {
            alpn: vec![String::from("smtp")],
            ..Default::default()
        },
        ..Default::default()
    };

    let session = SmtpSessionOpenOptions {
        alpn: vec![String::from("lmtp")],
        ..Default::default()
    };

    let opts = SmtpClientStdConnectOptions {
        tls,
        session,
        ..Default::default()
    };

    let url = Url::parse("smtps://127.0.0.1:1").unwrap();
    let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

    let SmtpClientError::AlpnConflict { tls, session } = err else {
        panic!("expected an ALPN conflict, got {err:?}");
    };

    assert_eq!((tls, session), (vec!["smtp".into()], vec!["lmtp".into()]));
}

/// A stream reading canned bytes, swallowing writes.
struct Canned(io::Cursor<Vec<u8>>);

impl Canned {
    fn new(bytes: &[u8]) -> Self {
        Self(io::Cursor::new(bytes.to_vec()))
    }
}

impl io::Read for Canned {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut self.0, buf)
    }
}

impl Write for Canned {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Plaintext sent past the 220 reply to STARTTLS fails the command, so no
/// caller upgrades the stream past it, and the stream swap after it drops
/// the plaintext left in the client's buffer: the reply read next is the
/// new stream's.
#[test]
fn starttls_plaintext_is_never_read_from_the_next_stream() {
    let mut client = SmtpClientStd::new(Canned::new(b"220 ready\r\n500 injected\r\n"));
    let err = client.starttls().unwrap_err();

    assert!(
        matches!(err, SmtpClientError::StartTls(SmtpStartTlsError::Injection)),
        "expected a STARTTLS injection, got {err:?}"
    );

    client.set_stream(Canned::new(b"250 over tls\r\n"));
    client.noop().expect("NOOP answered by the plaintext reply");
}

/// A loopback socket whose writes wait in a buffer until flushed, as
/// they do in a TLS session or behind a `BufWriter`.
struct Buffered {
    reader: std::net::TcpStream,
    writer: io::BufWriter<std::net::TcpStream>,
}

impl io::Read for Buffered {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.reader.read(bytes)
    }
}

impl Write for Buffered {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writer.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// A write the host answers has reached the peer: the reply read next
/// comes, instead of the read waiting for a command still buffered.
#[test]
fn a_write_answered_has_reached_the_peer() {
    let (addr, server) = serve();
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let timeout = Some(std::time::Duration::from_secs(2));
    stream.set_read_timeout(timeout).unwrap();
    let writer = io::BufWriter::new(stream.try_clone().unwrap());
    let reader = stream;
    let mut client = SmtpClientStd::new(Buffered { reader, writer });

    client.greeting().unwrap();
    client.ehlo(domain()).unwrap();
    let options = SmtpMessageSendOptions::default();
    let refused = client.send(from(), to(), MESSAGE, options).unwrap();
    assert!(refused.is_empty());
    client.quit().unwrap();

    assert_eq!(server.join().unwrap(), expected());
}
