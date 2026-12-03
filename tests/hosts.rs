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
