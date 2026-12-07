//! One scenario (greeting, EHLO, a message sent, QUIT) run by three hosts
//! against a local server on the loopback: a blocking std host, a tokio
//! current-thread host, and a tokio multi-thread host spawning each
//! command on its own task.

#![cfg(feature = "std")]

mod scripted;

use std::{
    borrow::Cow,
    error::Error,
    io::{self, BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    pin::pin,
    thread,
};

use io_free::{
    buffer::ReadBuffer,
    net::{Handle, NetClose, NetConnect, NetError, NetOutput, NetRead, NetTlsUpgrade, NetYield},
    pump::{Pump, PumpState},
};
use io_smtp::{
    client::{
        SmtpClient, SmtpClientAsync, SmtpClientError, SmtpClientStd, SmtpClientStdConnectOptions,
    },
    coroutine::{Smtp, SmtpOutput, SmtpYield},
    message::SmtpMessageSendOptions,
    rfc3207::starttls::SmtpStartTlsError,
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
    send::{SmtpCommandError, SmtpCommandFailure, SmtpCommandSendError},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use url::Url;

use crate::scripted::Replies;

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

/// Serves one connection on the loopback: the greeting, a reply to EHLO,
/// then `then` with the stream, its reader and its writer, the
/// connection kept open until the client closes it.
fn serve_then<F>(then: F) -> SocketAddr
where
    F: FnOnce(&std::net::TcpStream, &mut BufReader<std::net::TcpStream>, &mut std::net::TcpStream)
        + Send
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        writer.write_all(b"220 localhost ESMTP\r\n").unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writer.write_all(b"250 localhost\r\n").unwrap();

        then(&stream, &mut reader, &mut writer);

        let mut rest = Vec::new();
        let _ = io::Read::read_to_end(&mut reader, &mut rest);
    });

    addr
}

/// Connects the std client to the server at `addr`, greeting it with
/// `domain`.
fn connect(addr: SocketAddr, domain: SmtpEhloDomain<'_>) -> SmtpClientStd {
    let url = Url::parse(&format!("smtp://{addr}")).unwrap();
    let opts = SmtpClientStdConnectOptions::default();
    SmtpClientStd::connect(&url, domain, opts).unwrap().0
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
    let mut client = connect(addr, domain());

    let options = SmtpMessageSendOptions::default();
    let refused = client.message_send(from(), to(), MESSAGE, options).unwrap();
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
    let envelope = Envelope::new();
    let mut client = connect(addr, envelope.domain());

    let options = SmtpMessageSendOptions::default();
    let refused = client.message_send(envelope.from(), envelope.to(), MESSAGE, options);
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

#[tokio::test(flavor = "current_thread")]
async fn tokio_current_thread_host() {
    let (addr, server) = serve();
    let mut client = SmtpClientTokio::connect(addr).await;

    client.greeting().await.unwrap();
    client.ehlo(domain()).await.unwrap();
    let options = SmtpMessageSendOptions::default();
    let refused = client
        .message_send(from(), to(), MESSAGE, options)
        .await
        .unwrap();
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
    let refused = client.message_send(envelope.from(), envelope.to(), MESSAGE, options);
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
        let refused = client
            .message_send(from(), to(), MESSAGE, options)
            .await
            .unwrap();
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

/// A client tracking the handle its session opened, answering every read
/// with `250 ok` and recording the handle each request names.
struct Tracked {
    handle: Handle,
    buffer: ReadBuffer,
    asked: Vec<Handle>,
}

impl Tracked {
    fn new(handle: Handle) -> Self {
        Self {
            handle,
            buffer: ReadBuffer::new(64, 1024),
            asked: Vec::new(),
        }
    }

    fn pump<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Smtp, F, _>::new(coroutine, &mut self.buffer);

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Net(NetYield::Read((handle, _))) => {
                        self.asked.push(handle);
                        let reply = b"250 ok\r\n";
                        let spare = answer.spare(handle).unwrap();
                        spare[..reply.len()].copy_from_slice(reply);
                        answer.filled(handle, reply.len());
                    }
                    SmtpYield::Net(NetYield::Write((handle, _))) => {
                        self.asked.push(handle);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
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

impl SmtpClient for Tracked {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        self.pump(coroutine)
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

impl SmtpClientAsync for Tracked {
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
        async move { self.pump(coroutine) }
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

/// Every command runs on the handle the client tracks, not on `HANDLE`.
#[test]
fn commands_run_on_the_handle_the_client_tracks() {
    let mut client = Tracked::new(Handle(3));
    SmtpClient::noop(&mut client).unwrap();
    assert_eq!(client.asked, [Handle(3), Handle(3)]);
}

/// The async twin runs on the tracked handle too.
#[tokio::test(flavor = "current_thread")]
async fn async_commands_run_on_the_handle_the_client_tracks() {
    let mut client = Tracked::new(Handle(3));
    SmtpClientAsync::noop(&mut client).await.unwrap();
    assert_eq!(client.asked, [Handle(3), Handle(3)]);
}

/// The host answers the failed read to the coroutine, which returns it
/// in its own error, the stream's error whole.
#[test]
fn a_failed_read_comes_back_in_the_command_error() {
    let mut client = Replies::new([]);
    let err = client.noop().unwrap_err();

    let SmtpClientError::Command(SmtpCommandError {
        command: "NOOP",
        failure: SmtpCommandFailure::Send(SmtpCommandSendError::Net(net)),
    }) = &err
    else {
        panic!("expected a network error, got {err:?}");
    };

    let host = net.source().and_then(|err| err.downcast_ref::<io::Error>());
    assert_eq!(
        host.map(io::Error::kind),
        Some(io::ErrorKind::ConnectionReset)
    );
}

/// An ALPN list set on the TLS options only still reaches the server: the
/// std client offers it on the session's behalf. The loopback server reads
/// the ClientHello and hangs up, so the connect fails after it.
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

/// Plaintext sent past the 220 reply to STARTTLS fails the command and
/// loses the connection, so the client refuses the upgrade asked next on
/// its stream. The bytes stay in the client's buffer, which outlives the
/// command: an upgrade asked after them, in the same run, is refused for
/// those bytes before its host sees it, so none passes for a byte read
/// over TLS.
#[test]
fn starttls_plaintext_blocks_the_upgrade_after_it() {
    use io_free::net::TlsUpgradeUnread;
    use io_smtp::{client::IO, rfc3207::starttls::smtp_start_tls, session::SmtpSessionOpenError};

    fn serve_injection() -> SocketAddr {
        serve_then(|_, reader, writer| {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            writer.write_all(b"220 ready\r\n500 injected\r\n").unwrap();
        })
    }

    let mut client = connect(serve_injection(), domain());
    let err = client.starttls().unwrap_err();

    assert!(
        matches!(err, SmtpClientError::StartTls(SmtpStartTlsError::Injection)),
        "expected a STARTTLS injection, got {err:?}"
    );

    let handle = client.handle();
    let upgrade = async move {
        let upgraded = IO.tls_upgrade(handle, "localhost".into(), Vec::new()).await;
        upgraded.map_err(SmtpSessionOpenError::from)
    };

    let refused = client.run(upgrade);
    assert!(
        matches!(refused, Err(SmtpClientError::ConnectionLost)),
        "{refused:?}"
    );

    let mut client = connect(serve_injection(), domain());
    let handle = client.handle();
    let upgrade = async move {
        let injection = smtp_start_tls(IO, handle).await;
        assert!(
            matches!(injection, Err(SmtpStartTlsError::Injection)),
            "expected a STARTTLS injection, got {injection:?}"
        );

        let upgraded = IO.tls_upgrade(handle, "localhost".into(), Vec::new()).await;
        upgraded.map_err(SmtpSessionOpenError::from)
    };

    let err = client.run(upgrade).unwrap_err();
    let SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(net)) = &err else {
        panic!("expected a network error, got {err:?}");
    };

    let unread = net.source().and_then(|err| err.downcast_ref());
    assert_eq!(unread, Some(&TlsUpgradeUnread(b"500 injected\r\n".len())));
    assert_eq!(format!("{client:?}"), "SmtpClientStd { .. }");
}

/// Bytes a coroutine never consumes fill the client's buffer: the read
/// after it fails with `BufferFull`, the stream not read past the limit.
#[test]
fn unconsumed_bytes_past_the_buffer_limit_fail_the_read() {
    use io_smtp::{client::IO, send::SMTP_MAX_REPLY_LEN, session::SmtpSessionOpenError};

    let flood = vec![b'x'; 4 * SMTP_MAX_REPLY_LEN];
    let addr = serve_then(move |_, _, writer| {
        let _ = writer.write_all(&flood);
    });
    let mut client = connect(addr, domain());
    let handle = client.handle();
    let fill = async move {
        loop {
            if let Err(err) = IO.read(handle, |_| ()).await {
                return Err::<(), _>(SmtpSessionOpenError::from(err));
            }
        }
    };

    let err = client.run(fill).unwrap_err();
    assert!(
        matches!(
            err,
            SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(NetError::BufferFull(_)))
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

/// Only a failure that may leave a reply, or part of one, on the stream
/// loses the connection: a refusal read whole does not.
#[test]
fn the_connection_is_lost_mid_reply_only() {
    use io_smtp::{
        message::SmtpMessageSendError,
        rfc4954::{auth_data::SmtpAuthChallengeError, authenticate::SmtpAuthenticateError},
        rfc5321::{data::SmtpDataError, greeting::SmtpGreetingGetError},
        sasl::auth_login::SmtpAuthLoginError,
        session::SmtpSessionOpenError,
    };

    let noop = |failure| {
        SmtpClientError::from(SmtpCommandError {
            command: "NOOP",
            failure,
        })
    };
    let refused = || SmtpCommandFailure::Rejected {
        code: 550,
        message: String::from("no"),
    };

    let lost = [
        noop(SmtpCommandFailure::Send(SmtpCommandSendError::Eof)),
        noop(SmtpCommandFailure::Send(SmtpCommandSendError::Net(
            NetError::TimedOut,
        ))),
        SmtpClientError::Data(SmtpDataError::Unconfirmed(SmtpCommandSendError::Eof)),
        SmtpClientError::MessageSend(SmtpMessageSendError::Data(SmtpDataError::Send(
            SmtpCommandSendError::TooLarge(1),
        ))),
        SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(SmtpGreetingGetError::Send(
            SmtpCommandSendError::Net(NetError::TimedOut),
        ))),
        SmtpClientError::SessionOpen(SmtpSessionOpenError::StartTlsInjection),
        SmtpClientError::StartTls(SmtpStartTlsError::Injection),
        SmtpClientError::Authenticate(SmtpAuthenticateError::Login(SmtpAuthLoginError::Challenge(
            SmtpAuthChallengeError::Base64,
        ))),
        SmtpClientError::Transport("gone".into()),
        SmtpClientError::ConnectionLost,
    ];

    for err in lost {
        assert!(err.is_connection_lost(), "{err:?}");
    }

    let kept = [
        noop(refused()),
        SmtpClientError::Data(SmtpDataError::BodyRejected {
            code: 554,
            message: String::from("no"),
        }),
        SmtpClientError::MessageSend(SmtpMessageSendError::NoRecipient(Vec::new())),
        SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(
            SmtpGreetingGetError::Rejected {
                code: 554,
                message: String::from("no"),
            },
        )),
        SmtpClientError::SessionOpen(SmtpSessionOpenError::StartTlsOverTls),
        SmtpClientError::Authenticate(SmtpAuthenticateError::Login(SmtpAuthLoginError::Rejected {
            code: 535,
            message: String::from("no"),
        })),
        SmtpClientError::AlpnConflict {
            tls: Vec::new(),
            session: Vec::new(),
        },
    ];

    for err in kept {
        assert!(!err.is_connection_lost(), "{err:?}");
    }
}

/// A server closing the connection answers 421 (RFC 5321 section 3.8):
/// whatever the command, its error loses the connection. Another 4xx or
/// a 5xx, read whole, refuses the command and loses nothing.
#[test]
fn a_421_reply_loses_the_connection_whatever_the_command() {
    use io_sasl::{
        login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
        rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
        xoauth2::SaslXoauth2Creds,
    };
    use io_smtp::{
        client::{HANDLE, IO},
        rfc5321::domain::SmtpDomain,
        session::{SmtpSessionOpenOptions, SmtpSessionTransport, smtp_session_start},
    };

    type Command = fn(&mut Replies) -> Result<(), SmtpClientError>;

    const READY: &[u8] = b"220 localhost ESMTP\r\n";
    const OK: &[u8] = b"250 ok\r\n";
    const GO: &[u8] = b"354 go\r\n";

    fn plain() -> Sasl {
        Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: "alice".into(),
            passwd: String::from("pencil").into(),
        })
    }

    fn start(
        client: &mut Replies,
        sasl: Option<Sasl>,
        starttls: bool,
    ) -> Result<(), SmtpClientError> {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".into(),
            port: 587,
        };
        let opts = SmtpSessionOpenOptions {
            starttls,
            ..Default::default()
        };
        let domain = domain();
        let started = smtp_session_start(IO, HANDLE, &transport, &domain, sasl, &opts);

        client.run(started).map(drop)
    }

    let send: Command = |c| {
        let opts = SmtpMessageSendOptions::default();
        c.message_send(from(), to(), MESSAGE, opts).map(drop)
    };

    let commands: Vec<(&str, &[&[u8]], Command)> = vec![
        ("greeting", &[], |c| c.greeting().map(drop)),
        ("ehlo", &[], |c| c.ehlo(domain()).map(drop)),
        ("helo", &[], |c| {
            c.helo(SmtpDomain::try_from("localhost").unwrap())
        }),
        ("starttls", &[], |c| c.starttls()),
        ("auth anonymous", &[], |c| {
            let sasl = Sasl::Anonymous(SaslAnonymousCreds { message: None });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("auth login", &[], |c| {
            let sasl = Sasl::Login(SaslLoginCreds {
                username: "alice".into(),
                password: String::from("pencil").into(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("auth plain", &[], |c| {
            c.authenticate(plain(), domain(), Default::default())
        }),
        ("auth oauthbearer", &[], |c| {
            let sasl = Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: "alice".into(),
                host: "localhost".into(),
                port: 587,
                token: String::from("token").into(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("auth xoauth2", &[], |c| {
            let sasl = Sasl::Xoauth2(SaslXoauth2Creds {
                username: "alice".into(),
                token: String::from("token").into(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("mail", &[], |c| c.mail(from(), Vec::new())),
        ("rcpt", &[], |c| c.rcpt(to().remove(0), Vec::new())),
        ("data", &[], |c| c.data(MESSAGE)),
        ("data body", &[GO], |c| c.data(MESSAGE)),
        ("rset", &[], |c| c.rset()),
        ("noop", &[], |c| c.noop()),
        ("quit", &[], |c| c.quit()),
        ("send at mail", &[], send),
        ("send at rcpt", &[OK], send),
        ("send at data", &[OK, OK], send),
        ("send at body", &[OK, OK, GO], send),
        ("session at greeting", &[], |c| start(c, None, false)),
        ("session at ehlo", &[READY], |c| start(c, None, false)),
        ("session at starttls", &[READY, OK], |c| {
            start(c, None, true)
        }),
        ("session at auth", &[READY, OK], |c| {
            start(c, Some(plain()), false)
        }),
        #[cfg(feature = "scram")]
        ("auth scram", &[], |c| {
            use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

            let sasl = Sasl::ScramSha256(SaslScramCreds {
                username: "alice".into(),
                password: String::from("pencil").into(),
                nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
                channel_binding: SaslGs2ChannelBinding::Unsupported,
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
    ];

    let refusals: [(&[u8], bool); 3] = [
        (b"421 4.3.2 closing\r\n", true),
        (b"450 4.2.0 busy\r\n", false),
        (b"550 5.7.1 no\r\n", false),
    ];

    for (name, accepted, command) in commands {
        for (refusal, lost) in refusals {
            let replies = accepted.iter().copied().chain([refusal, OK]);
            let mut client = Replies::new(replies);
            let err = command(&mut client).unwrap_err();
            let refusal = String::from_utf8_lossy(refusal);

            assert_eq!(
                err.is_connection_lost(),
                lost,
                "{name} answered {refusal:?}: {err:?}"
            );
        }
    }
}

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

    use io_free::net::NetError;
    use io_sasl::mechanism::Sasl;
    use io_smtp::{
        client::{IO, SmtpClient, SmtpClientError, SmtpClientStd, SmtpClientStdConnectOptions},
        rfc5321::greeting::SmtpGreetingGetError,
        send::{SmtpCommandError, SmtpCommandFailure, SmtpCommandSendError},
        session::{SmtpSessionOpenError, SmtpSessionOpenOptions},
    };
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

    /// The std client holds the settings of network profile 0 only: session
    /// options naming another fail the connect before any socket opens.
    #[test]
    fn a_profile_other_than_the_default_fails_the_connect_unopened() {
        use io_free::net::NetProfile;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let opts = SmtpClientStdConnectOptions {
            session: SmtpSessionOpenOptions {
                profile: NetProfile(3),
                ..Default::default()
            },
            ..options(None)
        };
        let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

        assert!(
            matches!(err, SmtpClientError::ProfileUnsupported(NetProfile(3))),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "SMTP network profile 3 unsupported: the std client connects with profile 0 only"
        );
        assert!(!err.is_connection_lost());

        let accepted = listener.accept().map(drop);
        assert!(
            matches!(&accepted, Err(err) if err.kind() == std::io::ErrorKind::WouldBlock),
            "{accepted:?}"
        );
    }

    /// The vocabulary embeds io-free's whole network group, so the host
    /// answers a close as it answers the commands, and the stream is gone
    /// for the next one.
    #[test]
    fn a_connected_client_closes_its_stream_through_run() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            talk(stream.try_clone().unwrap(), stream)
        });

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let (mut client, _) = SmtpClientStd::connect(&url, domain(), options(None)).unwrap();
        let handle = client.handle();

        client
            .run(async move {
                let close = IO.close(handle).await;
                close.map_err(SmtpSessionOpenError::from)
            })
            .unwrap();
        assert_eq!(server.join().unwrap(), ["EHLO localhost"]);

        let err = client.noop().unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");
    }

    /// A read asking a timeout gets it from the client's host: against a
    /// peer saying nothing past the session, it times out at the timeout
    /// instead of waiting for the peer.
    #[test]
    fn a_read_asking_a_timeout_times_out_at_it() {
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (hang_up, hung_up) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            writer.write_all(b"220 localhost ESMTP\r\n").unwrap();
            reader.read_line(&mut line).unwrap();
            writer.write_all(b"250 localhost\r\n").unwrap();
            let _ = hung_up.recv();
        });

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let (mut client, _) = SmtpClientStd::connect(&url, domain(), options(None)).unwrap();
        let timeout = Duration::from_millis(200);
        let (done, seen) = mpsc::channel();

        thread::spawn(move || {
            let handle = client.handle();
            let read = async move {
                let read = IO.read_timeout(handle, timeout, |view| view.data().len());
                read.await.map_err(SmtpSessionOpenError::from)
            };

            let start = Instant::now();
            let read = client.run(read);
            done.send((read, start.elapsed())).unwrap();
        });

        let seen = seen.recv_timeout(Duration::from_secs(10));
        let (read, elapsed) = seen.expect("read answered within 10 s");
        hang_up.send(()).unwrap();
        server.join().unwrap();

        assert!(
            matches!(
                read,
                Err(SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(
                    NetError::TimedOut
                )))
            ),
            "{read:?}"
        );
        assert!(elapsed >= timeout, "{elapsed:?}");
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

    /// The handshake runs inside the connect under implicit TLS and inside
    /// the upgrade after STARTTLS: against a peer speaking plaintext, each
    /// fails the session with the stream's error before any command goes
    /// over TLS.
    #[test]
    fn a_plaintext_peer_fails_the_handshake() {
        for starttls in [false, true] {
            let (port, server) = plaintext_peer(starttls);
            let scheme = if starttls { "smtp" } else { "smtps" };
            let url = Url::parse(&format!("{scheme}://127.0.0.1:{port}")).unwrap();
            let opts = tls_options(starttls, Tls::default());
            let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

            let SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(net)) = &err else {
                panic!("starttls {starttls}: {err:?}");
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

    /// The read deadline the deadline tests give a client.
    const DEADLINE: std::time::Duration = std::time::Duration::from_millis(200);

    /// Runs `f` on its own thread and gives what it answered and how long
    /// it took, failing the test when it is still running 10 s later.
    fn within<T: Send + 'static>(
        f: impl FnOnce() -> T + Send + 'static,
    ) -> (T, std::time::Duration) {
        use std::{sync::mpsc, time::Instant};

        let (done, wait) = mpsc::channel();
        let start = Instant::now();

        thread::spawn(move || {
            let _ = done.send(f());
        });

        match wait.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(out) => (out, start.elapsed()),
            Err(_) => panic!("still blocked 10 s past a read deadline of {DEADLINE:?}"),
        }
    }

    /// Options connecting directly with a read deadline of [`DEADLINE`].
    fn bounded() -> SmtpClientStdConnectOptions {
        SmtpClientStdConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(DEADLINE),
            ..Default::default()
        }
    }

    /// A server accepting the connection and never greeting fails the
    /// connect at the read deadline, the connection lost.
    #[test]
    fn a_silent_server_fails_the_connect_at_its_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            thread::sleep(std::time::Duration::from_secs(12));
            drop(stream);
        });

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let (connect, elapsed) =
            within(move || SmtpClientStd::connect(&url, domain(), bounded()).map(|(_, caps)| caps));

        let err = connect.unwrap_err();
        let SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(greeting)) = &err else {
            panic!("expected a greeting failure, got {err:?}");
        };
        assert!(
            matches!(
                greeting,
                SmtpGreetingGetError::Send(SmtpCommandSendError::Net(NetError::TimedOut))
            ),
            "{greeting:?}"
        );
        assert!(err.is_connection_lost(), "{err:?}");
        assert!(elapsed >= DEADLINE, "{elapsed:?}");
        drop(server);
    }

    /// A server going silent after a command fails it at the read
    /// deadline; the next command is refused unwritten, though the late
    /// reply came in the meantime and would have answered it.
    #[test]
    fn a_command_after_a_lost_connection_is_refused_unwritten() {
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (timed_out, wait_timed_out) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();

            writer.write_all(b"220 localhost ESMTP\r\n").unwrap();
            reader.read_line(&mut line).unwrap();
            writer.write_all(b"250 localhost\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "NOOP\r\n");

            let _ = wait_timed_out.recv();
            writer.write_all(b"250 late\r\n").unwrap();

            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest);
            rest
        });

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let (mut client, _) = SmtpClientStd::connect(&url, domain(), bounded()).unwrap();

        let ((noop, client), elapsed) = within(move || (client.noop(), client));
        let mut client = client;
        let err = noop.unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");
        assert!(elapsed >= DEADLINE, "{elapsed:?}");

        timed_out.send(()).unwrap();
        thread::sleep(std::time::Duration::from_millis(100));

        let again = client.noop();
        assert!(
            matches!(again, Err(SmtpClientError::ConnectionLost)),
            "{again:?}"
        );

        drop(client);
        let rest = server.join().unwrap();
        assert!(
            rest.is_empty(),
            "written after the connection was lost: {}",
            String::from_utf8_lossy(&rest)
        );
    }

    /// A server answering 421 is closing the connection: the next command
    /// is refused unwritten, where it would have gone to a dead stream.
    #[test]
    fn a_command_after_a_421_reply_is_refused_unwritten() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();

            writer.write_all(b"220 localhost ESMTP\r\n").unwrap();
            reader.read_line(&mut line).unwrap();
            writer.write_all(b"250 localhost\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "NOOP\r\n");
            writer.write_all(b"421 4.3.2 closing\r\n").unwrap();

            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest);
            rest
        });

        let url = Url::parse(&format!("smtp://127.0.0.1:{port}")).unwrap();
        let (mut client, _) = SmtpClientStd::connect(&url, domain(), bounded()).unwrap();

        let err = client.noop().unwrap_err();
        assert!(
            matches!(
                err,
                SmtpClientError::Command(SmtpCommandError {
                    command: "NOOP",
                    failure: SmtpCommandFailure::Rejected { code: 421, .. },
                })
            ),
            "{err:?}"
        );

        let again = client.noop();
        assert!(
            matches!(again, Err(SmtpClientError::ConnectionLost)),
            "{again:?}"
        );

        drop(client);
        let rest = server.join().unwrap();
        assert!(
            rest.is_empty(),
            "written after the 421: {}",
            String::from_utf8_lossy(&rest)
        );
        assert!(err.is_connection_lost(), "{err:?}");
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
}
