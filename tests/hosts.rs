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

/// A coroutine asking for a transport the connected client does not
/// own gets a failure, never a socket of the client's own choosing.
#[test]
fn a_connected_client_refuses_another_transport() {
    use io_sasl::mechanism::Sasl;
    use io_smtp::{
        client::IO,
        session::{
            SmtpSessionOpenError, SmtpSessionOpenOptions, SmtpSessionTransport, smtp_session_open,
        },
    };

    let mut client = SmtpClientStd::new(Reset);
    let transport = SmtpSessionTransport::Unix("/nowhere".into());
    let opts = SmtpSessionOpenOptions::default();
    let domain = domain();
    let open = smtp_session_open(IO, &transport, &domain, None::<Sasl>, &opts);

    let err = client.run(open).unwrap_err();
    let SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(net)) = &err else {
        panic!("expected a network error, got {err:?}");
    };

    let host = net.source().and_then(|err| err.downcast_ref::<io::Error>());
    assert_eq!(host.map(io::Error::kind), Some(io::ErrorKind::Other));
}

/// A connected client upgrades no stream itself: a coroutine asking it
/// to gets a failure, its caller upgrading and swapping the stream.
#[test]
fn a_connected_client_refuses_to_upgrade() {
    use io_smtp::{
        client::{HANDLE, IO},
        session::SmtpSessionOpenError,
    };

    let mut client = SmtpClientStd::new(Reset);
    let upgrade = async {
        let upgraded = IO.tls_upgrade(HANDLE, "localhost".into(), Vec::new()).await;
        upgraded.map_err(SmtpSessionOpenError::from)
    };

    let err = client.run(upgrade).unwrap_err();
    assert!(
        matches!(
            err,
            SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(NetError::Failed(_)))
        ),
        "{err:?}"
    );
}

/// The ALPN token of RFC 7595, and the port each scheme defaults to,
/// whatever the scheme's case.
#[test]
fn defaults_follow_the_scheme() {
    assert_eq!(SmtpClientStd::default_alpn(), ["smtp"]);
    assert_eq!(SmtpClientStd::default_port("smtps"), 465);
    assert_eq!(SmtpClientStd::default_port("SMTPS"), 465);
    assert_eq!(SmtpClientStd::default_port("smtp"), 25);
    assert_eq!(SmtpClientStd::default_port("unix"), 25);
}

/// The bytes a server injected past its STARTTLS reply fail the command
/// and stay unread in the client's buffer; swapping in the upgraded stream
/// drops them, so the next reply is read from the new stream alone, which
/// `stream_mut` lends to check it was read to its end.
#[test]
fn a_swapped_stream_drops_the_bytes_injected_before_it() {
    /// A stream handing one canned chunk per read.
    struct Replay(Vec<&'static [u8]>);

    impl io::Read for Replay {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let chunk = if self.0.is_empty() {
                &b""[..]
            } else {
                self.0.remove(0)
            };
            buf[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        }
    }

    impl Write for Replay {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let old = Replay(vec![b"220 old\r\n", b"220 go\r\n250 injected\r\n"]);
    let mut client = SmtpClientStd::new(old);
    client.greeting().unwrap();
    let err = client.starttls().unwrap_err();
    assert!(
        matches!(err, SmtpClientError::StartTls(SmtpStartTlsError::Injection)),
        "{err:?}"
    );

    client.set_stream(Replay(vec![b"250 fresh\r\n"]));
    client.noop().unwrap();

    let stream = client.stream_mut().as_any_mut();
    let stream = stream.downcast_mut::<Replay>().unwrap();
    assert!(stream.0.is_empty());
    assert_eq!(format!("{client:?}"), "SmtpClientStd { .. }");
}

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
mod connect {
    use std::{
        env,
        error::Error,
        fs,
        io::{self, BufRead, BufReader, Read, Write},
        net::TcpListener,
        os::unix::net::UnixListener,
        path::PathBuf,
        process, thread,
    };

    use io_sasl::mechanism::Sasl;
    use io_smtp::{
        client::{SmtpClient, SmtpClientError, SmtpClientStd, SmtpClientStdConnectOptions},
        rfc5321::{ehlo::SmtpEhloError, greeting::SmtpGreetingGetError},
        session::{SmtpSessionOpenError, SmtpSessionOpenOptions},
    };
    use pimalaya_coroutine::net::NetError;
    use pimalaya_stream::{
        proxy::Proxy,
        tls::{Tls, TlsServer},
    };
    use url::Url;

    use crate::domain;

    /// Replies by the first word of each line until QUIT or EOF, and
    /// returns the lines received.
    fn talk(reader: impl Read, mut writer: impl Write) -> Vec<String> {
        let mut reader = BufReader::new(reader);
        let mut received = Vec::new();

        writer.write_all(b"220 localhost ESMTP\r\n").unwrap();

        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }

            received.push(line.trim_end().to_owned());

            let reply: &[u8] = match line.get(..4).unwrap_or_default() {
                "EHLO" => b"250-localhost\r\n250 AUTH SCRAM-SHA-256\r\n",
                "QUIT" => b"221 bye\r\n",
                _ => b"535 no\r\n",
            };
            writer.write_all(reply).unwrap();

            if line.starts_with("QUIT") {
                break;
            }
        }

        received
    }

    fn options(sasl: Option<Sasl>) -> SmtpClientStdConnectOptions {
        SmtpClientStdConnectOptions {
            proxy: Proxy::None,
            sasl,
            ..Default::default()
        }
    }

    /// A plain session over the loopback: greeting, EHLO, then a client
    /// holding the stream for the next commands.
    #[test]
    fn connect_opens_a_session_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            talk(stream.try_clone().unwrap(), stream)
        });

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let (mut client, capabilities) =
            SmtpClientStd::connect(&url, domain(), options(None)).unwrap();
        assert_eq!(capabilities, ["AUTH SCRAM-SHA-256"]);
        client.quit().unwrap();

        assert_eq!(server.join().unwrap(), ["EHLO localhost", "QUIT"]);
    }

    /// A local socket reached by its path.
    #[test]
    fn connect_opens_a_session_over_a_unix_socket() {
        let path = socket_path("unix");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            talk(stream.try_clone().unwrap(), stream)
        });

        let url = Url::parse(&format!("unix://{}", path.display())).unwrap();
        let (mut client, _) = SmtpClientStd::connect(&url, domain(), options(None)).unwrap();
        client.quit().unwrap();

        assert_eq!(server.join().unwrap(), ["EHLO localhost", "QUIT"]);
        let _ = fs::remove_file(path);
    }

    /// An empty SCRAM nonce is drawn at connect time, a fresh one each
    /// time; a nonce the caller gave is sent as is.
    #[cfg(feature = "scram")]
    #[test]
    fn an_empty_scram_nonce_is_drawn_and_a_given_one_kept() {
        use base64_codec::codec::Base64Codec;
        use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

        fn scram(nonce: &[u8]) -> Sasl {
            Sasl::ScramSha256(SaslScramCreds {
                username: "user".into(),
                password: "pencil".to_string().into(),
                nonce: nonce.to_vec(),
                channel_binding: SaslGs2ChannelBinding::Unsupported,
            })
        }

        /// The client nonce of the SCRAM client-first message an AUTH
        /// line carries.
        fn nonce_of(auth: &str) -> String {
            let encoded = auth.rsplit(' ').next().unwrap();
            let mut decoded = Vec::new();
            assert!(Base64Codec::default().decode_vec(encoded.as_bytes(), &mut decoded));
            let first = String::from_utf8(decoded).unwrap();
            first.rsplit("r=").next().unwrap().to_owned()
        }

        let mut nonces = Vec::new();

        for nonce in [&b""[..], b"", b"fyko+d2lbbFgONRv9qkxdawL"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                talk(stream.try_clone().unwrap(), stream)
            });

            let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
            let refused = SmtpClientStd::connect(&url, domain(), options(Some(scram(nonce))));
            assert!(refused.is_err());

            let received = server.join().unwrap();
            nonces.push(nonce_of(&received[1]));
        }

        for drawn in &nonces[..2] {
            assert_eq!(drawn.len(), 24, "{drawn}");
            assert!(drawn.bytes().all(|b| b.is_ascii_alphanumeric()), "{drawn}");
        }
        assert_ne!(nonces[0], nonces[1]);
        assert_eq!(nonces[2], "fyko+d2lbbFgONRv9qkxdawL");
    }

    /// A peer speaking plaintext where TLS is expected: it greets, or
    /// accepts STARTTLS when `starttls`, then answers the handshake with
    /// plaintext.
    fn plaintext_peer(starttls: bool) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            if starttls {
                let mut line = String::new();
                writer.write_all(b"220 localhost ESMTP\r\n").unwrap();
                reader.read_line(&mut line).unwrap();
                writer
                    .write_all(b"250-localhost\r\n250 STARTTLS\r\n")
                    .unwrap();
                line.clear();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, "STARTTLS\r\n");
                writer.write_all(b"220 go ahead\r\n").unwrap();
            }

            let mut hello = [0; 5];
            let _ = reader.read(&mut hello);
            let _ = writer.write_all(b"220 not a handshake\r\n");
        });

        (port, server)
    }

    fn tls_options(starttls: bool, tls: Tls) -> SmtpClientStdConnectOptions {
        SmtpClientStdConnectOptions {
            tls,
            session: SmtpSessionOpenOptions {
                starttls,
                ..Default::default()
            },
            ..options(None)
        }
    }

    /// The handshake runs at the first byte over TLS: against a peer
    /// speaking plaintext, the greeting fails under implicit TLS, the
    /// second EHLO after STARTTLS, each with the stream's error.
    #[test]
    fn a_plaintext_peer_fails_the_first_exchange_over_tls() {
        for starttls in [false, true] {
            let (port, server) = plaintext_peer(starttls);
            let scheme = if starttls { "smtp" } else { "smtps" };
            let url = Url::parse(&format!("{scheme}://127.0.0.1:{port}")).unwrap();
            let opts = tls_options(starttls, Tls::default());
            let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

            let net = match &err {
                SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(
                    SmtpGreetingGetError::Net(net),
                )) if !starttls => net,
                SmtpClientError::SessionOpen(SmtpSessionOpenError::Ehlo(SmtpEhloError::Net(
                    net,
                ))) if starttls => net,
                _ => panic!("starttls {starttls}: {err:?}"),
            };

            let source = net.source().unwrap();
            let io = source.downcast_ref::<io::Error>().unwrap();
            assert_eq!(io.kind(), io::ErrorKind::InvalidData);
            server.join().unwrap();
        }
    }

    /// A TLS setting that cannot be loaded fails the connect, or the
    /// upgrade after STARTTLS, before any byte is sent over TLS.
    #[test]
    fn an_unreadable_certificate_fails_the_connect_and_the_upgrade() {
        let tls = Tls {
            server: Some(TlsServer {
                cert: PathBuf::from("/nonexistent/io-smtp-test.pem"),
            }),
            ..Default::default()
        };

        for starttls in [false, true] {
            let (port, server) = plaintext_peer(starttls);
            let scheme = if starttls { "smtp" } else { "smtps" };
            let url = Url::parse(&format!("{scheme}://127.0.0.1:{port}")).unwrap();
            let opts = tls_options(starttls, tls.clone());
            let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

            assert!(
                matches!(
                    err,
                    SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(NetError::Failed(_)))
                ),
                "starttls {starttls}: {err:?}"
            );
            server.join().unwrap();
        }
    }

    /// A refused connect fails with the stream's own error.
    #[test]
    fn a_refused_connect_fails_with_the_stream_error() {
        let url = Url::parse(&format!("unix://{}", socket_path("absent").display())).unwrap();
        let err = SmtpClientStd::connect(&url, domain(), options(None)).unwrap_err();
        let SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(net)) = &err else {
            panic!("expected a network error, got {err:?}");
        };
        assert!(net.source().is_some(), "{net:?}");
    }

    fn socket_path(name: &str) -> PathBuf {
        let dir = env::temp_dir();
        dir.join(format!("io-smtp-{}-{name}.sock", process::id()))
    }

    mod net_host {
        use std::{
            error::Error,
            io::{self, Write},
            net::TcpListener,
            path::PathBuf,
            pin::pin,
            thread,
        };

        use io_smtp::client::NetHost;
        use pimalaya_coroutine::{
            buffer::ReadBuffers,
            io::Io,
            net::{Handle, NetEndpoint, NetError},
            pump::Pump,
        };
        use pimalaya_stream::tls::{Tls, TlsServer};

        use crate::{Bytes, BytesYield};

        fn run<F: Future>(coroutine: F, limit: usize) -> F::Output {
            run_with(NetHost::default(), coroutine, limit)
        }

        fn run_with<F: Future>(mut net: NetHost, coroutine: F, limit: usize) -> F::Output {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Bytes, _, _>::new(coroutine, ReadBuffers::new(limit, limit));

            while let Some((BytesYield::Net(ask), answer)) = pump.resume() {
                net.answer(ask, answer);
            }

            pump.output()
        }

        fn kind(err: &NetError) -> Option<io::ErrorKind> {
            let source = err.source()?;
            source.downcast_ref::<io::Error>().map(io::Error::kind)
        }

        /// An upgrade only swaps the stream: the handshake runs at its
        /// first byte, so a peer speaking plaintext fails that write,
        /// and nothing is written in the clear.
        #[test]
        fn an_upgraded_stream_handshakes_on_its_first_byte() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut hello = [0; 5];
                let n = io::Read::read(&mut stream, &mut hello).unwrap();
                let _ = stream.write_all(b"220 not a handshake\r\n");
                hello[..n].to_vec()
            });

            let io = Io::<Bytes>::new();
            let coroutine = async move {
                let endpoint = NetEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                };
                let handle = io.connect(endpoint).await.unwrap();
                let upgrade = io.tls_upgrade(handle, "127.0.0.1".into(), Vec::new()).await;
                let write = io.write(handle, &[b"EHLO a\r\n"]).await;
                (upgrade, write)
            };

            let (upgrade, write) = run(coroutine, 64);
            assert!(upgrade.is_ok(), "{upgrade:?}");
            assert_eq!(kind(&write.unwrap_err()), Some(io::ErrorKind::InvalidData));

            let hello = server.join().unwrap();
            assert_eq!(hello[0], 0x16, "a TLS handshake record, not plaintext");
        }

        /// One stream through every request, then each request on the
        /// stream once closed, which the host no longer knows.
        #[test]
        fn every_request_on_a_stream_then_on_it_closed() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.write_all(b"220 ready\r\n").unwrap();
                let mut received = Vec::new();
                io::Read::read_to_end(&mut stream, &mut received).unwrap();
                received
            });

            let io = Io::<Bytes>::new();
            let coroutine = async move {
                let endpoint = NetEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                };
                let handle = io.connect(endpoint).await.unwrap();
                let greeting = io
                    .read_until(handle, |mut view| {
                        let data = view.data();
                        let end = data.windows(2).position(|w| w == b"\r\n")? + 2;
                        view.consume(end);
                        Some(data[..end].to_vec())
                    })
                    .await
                    .unwrap();
                io.write(handle, &[b"QUIT\r\n"]).await.unwrap();
                io.close(handle).await.unwrap();

                let after = [
                    io.read(handle, |_| ()).await.err(),
                    io.write(handle, &[b"x"]).await.err(),
                    io.tls_upgrade(handle, "127.0.0.1".into(), Vec::new())
                        .await
                        .err(),
                    io.close(handle).await.err(),
                ];
                (handle, greeting, after)
            };

            let (handle, greeting, after) = run(coroutine, 64);
            assert_eq!(handle, Handle(0));
            assert_eq!(greeting, b"220 ready\r\n");
            for err in after {
                assert_eq!(kind(&err.unwrap()), Some(io::ErrorKind::NotFound));
            }
            assert_eq!(server.join().unwrap(), b"QUIT\r\n");
        }

        /// Bytes the coroutine never consumes fill its buffer: the next
        /// read fails, the stream is not read past the limit.
        #[test]
        fn unconsumed_bytes_past_the_limit_fail_the_read() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.write_all(&[b'x'; 64]).unwrap();
            });

            let io = Io::<Bytes>::new();
            let coroutine = async move {
                let endpoint = NetEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                };
                let handle = io.connect(endpoint).await.unwrap();
                loop {
                    if let Err(err) = io.read(handle, |_| ()).await {
                        return err;
                    }
                }
            };

            assert!(matches!(run(coroutine, 8), NetError::BufferFull(_)));
            server.join().unwrap();
        }

        /// With a TLS setting that cannot be loaded, a TLS connect and a
        /// unix connect to nowhere fail and spend no handle, and a failed
        /// upgrade drops its stream rather than leave it in plaintext.
        #[test]
        fn failed_connects_spend_no_handle_and_a_failed_upgrade_drops_its_stream() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                [(); 2].map(|()| {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut received = Vec::new();
                    let _ = io::Read::read_to_end(&mut stream, &mut received);
                    received
                })
            });

            let io = Io::<Bytes>::new();
            let coroutine = async move {
                let host = String::from("127.0.0.1");
                let tls = NetEndpoint::Tls {
                    host: host.clone(),
                    port,
                    alpn: Vec::new(),
                };
                let unix = NetEndpoint::Unix(String::from("/nonexistent/io-smtp.sock"));
                let refused = [io.connect(tls).await, io.connect(unix).await];

                let handle = io.connect(NetEndpoint::Tcp { host, port }).await.unwrap();
                let upgrade = io.tls_upgrade(handle, "127.0.0.1".into(), Vec::new()).await;
                let write = io.write(handle, &[b"plaintext\r\n"]).await;
                (refused, handle, upgrade, write)
            };

            let tls = Tls {
                server: Some(TlsServer {
                    cert: PathBuf::from("/nonexistent/io-smtp-test.pem"),
                }),
                ..Default::default()
            };
            let (refused, handle, upgrade, write) = run_with(NetHost::new(tls), coroutine, 8);

            for connect in refused {
                let err = connect.unwrap_err();
                assert!(matches!(err, NetError::Failed(_)), "{err:?}");
            }
            assert_eq!(handle, Handle(0));
            assert!(matches!(upgrade, Err(NetError::Failed(_))), "{upgrade:?}");
            assert_eq!(kind(&write.unwrap_err()), Some(io::ErrorKind::NotFound));
            assert_eq!(server.join().unwrap(), [b"", b""]);
        }
    }
}
