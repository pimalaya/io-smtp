//! # io-pim backend
//!
//! The io-pim backend against a loopback server, as an application runs it:
//! its own catalogue, secret sources and backend enum, the network answered
//! by plain loopback streams, programs and random bytes by a script.

#![cfg(feature = "pim")]

use std::{
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    slice,
    sync::{Arc, Mutex},
    thread,
};

use io_free::run::Run;
use io_pim::{
    error::PimError,
    mail::send::{PimMailSendOutput, PimMailSendParams, pim_mail_send},
    pim::Pim,
    pim_backend, pim_secret,
    secret::{
        command::PimSecretCommand,
        memo::{PimSecretMemo, PimSecretMemoCommand},
        raw::PimSecretRaw,
    },
};
use io_smtp::{
    message::SmtpMessageSendError,
    pim::{SmtpPimBackend, SmtpPimConfig, sasl::SmtpPimSasl},
    rfc5321::ehlo_domain::SmtpEhloDomain,
    send::{SmtpCommandError, SmtpCommandFailure},
    session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
};

use crate::catalogue::{App, AppVocab};

const PASSWORD: &str = "s3cret";

/// A test catalogue: loopback streams, a scripted program and random bytes.
mod catalogue {
    use io_free::app;

    app! {
        net: crate::loopback;
        process: crate::exec;
        random: crate::random;
    }
}

/// The loopback streams of a test catalogue, plain TCP only.
mod loopback {
    use std::{
        io::{self, Read, Write},
        net::TcpStream,
        time::Duration,
    };

    use io_free::{
        app::{self, Serve},
        buffer::{Handle, HostBuffers},
        pump::Answer,
        vocab::Yields,
    };
    use io_net::{
        Net, NetAnswer, NetClose, NetError, NetIo, NetRead, NetSlot, NetWrite, NetYield,
        connect::{NetConnect, NetEndpoint},
    };

    /// The streams, each at the index of its handle, and what was closed.
    #[derive(Debug, Default)]
    pub struct NetLoopback {
        streams: Vec<Option<TcpStream>>,
        /// Bounds each read asking no timeout, `None` waiting for ever.
        pub read_timeout: Option<Duration>,
        /// How many streams were closed.
        pub closed: usize,
    }

    impl NetLoopback {
        fn stream(&mut self, handle: Handle) -> &mut TcpStream {
            let stream = self.streams.get_mut(handle.0 as usize);
            stream.and_then(Option::as_mut).expect("open stream")
        }
    }

    impl app::Module<'_> for NetLoopback {
        type Vocab = Net;
        type View = ();

        fn new((): ()) -> Self {
            Self::default()
        }
    }

    impl<V: NetIo> Serve<Net, V> for NetLoopback {
        fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
            match ask {
                NetYield::Connect(to) => {
                    let NetEndpoint::Tcp { host, port } = to.endpoint else {
                        panic!("plain TCP only");
                    };

                    match TcpStream::connect((host.as_str(), port)) {
                        Ok(stream) => {
                            let handle = Handle(self.streams.len() as u32);
                            self.streams.push(Some(stream));
                            answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
                        }
                        Err(err) => answer.fail::<NetConnect>(NetError::failed(err)),
                    }
                }
                NetYield::Write(params) => {
                    let written = self.stream(params.handle).write_all(&params.bytes);
                    let written = written.map_err(NetError::failed);
                    answer.reply(<V as Yields<NetWrite>>::reply(written));
                }
                NetYield::Read(params) => {
                    let handle = params.handle;
                    let timeout = params.timeout.or(self.read_timeout);
                    let now = timeout.is_some_and(|timeout| timeout.is_zero());
                    let stream = self.stream(handle);
                    stream.set_nonblocking(now).unwrap();

                    if !now {
                        stream.set_read_timeout(timeout).unwrap();
                    }

                    let spare = match answer.spare(handle) {
                        Ok(spare) => spare,
                        Err(full) => return answer.fail::<NetRead>(full.into()),
                    };

                    match stream.read(spare) {
                        Ok(n) => answer.filled(handle, n),
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            answer.fail::<NetRead>(NetError::TimedOut)
                        }
                        Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                    }
                }
                NetYield::Close(handle) => {
                    self.streams[handle.0 as usize] = None;
                    self.closed += 1;
                    answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
                }
                _ => panic!("unexpected stream request"),
            }
        }
    }

    /// The module the catalogue reads.
    pub type Module<'a> = NetLoopback;

    /// Its slot.
    pub type Slot = NetSlot;
}

/// A program printing the password, counting its runs.
mod exec {
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };
    use io_process::{ProcessCommand, ProcessExec, ProcessOutput, ProcessSlot};

    use crate::PASSWORD;

    /// How many programs ran.
    #[derive(Debug, Default)]
    pub struct ProcessPass {
        pub runs: usize,
    }

    impl app::Module<'_> for ProcessPass {
        type Vocab = ProcessExec;
        type View = ();

        fn new((): ()) -> Self {
            Self::default()
        }
    }

    impl<V: Yields<ProcessExec>> Serve<ProcessExec, V> for ProcessPass {
        fn serve<B: HostBuffers>(&mut self, _: ProcessCommand, answer: Answer<'_, V, B>) {
            self.runs += 1;
            answer.reply(<V as Yields<ProcessExec>>::reply(ProcessOutput {
                status: Some(0),
                stdout: format!("{PASSWORD}\n").into_bytes(),
                stderr: Vec::new(),
            }));
        }
    }

    /// The module the catalogue reads.
    pub type Module<'a> = ProcessPass;

    /// Its slot.
    pub type Slot = ProcessSlot;
}

/// Random bytes answered as set, each length asked kept.
mod random {
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };
    use io_random::{RandomBytes, RandomError, RandomSlot};

    /// What each request of random bytes gets, and their lengths.
    #[derive(Debug)]
    pub struct RandomScripted {
        pub bytes: Result<Vec<u8>, RandomError>,
        pub asked: Vec<usize>,
    }

    impl app::Module<'_> for RandomScripted {
        type Vocab = RandomBytes;
        type View = ();

        fn new((): ()) -> Self {
            Self {
                bytes: Err(RandomError::Unavailable),
                asked: Vec::new(),
            }
        }
    }

    impl<V: Yields<RandomBytes>> Serve<RandomBytes, V> for RandomScripted {
        fn serve<B: HostBuffers>(&mut self, len: usize, answer: Answer<'_, V, B>) {
            self.asked.push(len);
            answer.reply(<V as Yields<RandomBytes>>::reply(self.bytes.clone()));
        }
    }

    /// The module the catalogue reads.
    pub type Module<'a> = RandomScripted;

    /// Its slot.
    pub type Slot = RandomSlot;
}

pim_secret! {
    /// The secret sources of the test application.
    enum AppSecret {
        Raw(PimSecretRaw),
        Command(PimSecretMemoCommand),
    }
}

pim_backend! {
    /// The backends of the test application.
    enum AppBackend {
        Smtp(SmtpPimBackend<AppSecret, AppVocab>),
    }
}

/// How the local server behaves.
#[derive(Clone, Copy, Default)]
struct Script {
    /// Close the first connection once its first message is queued.
    drop_after_first: bool,
    /// Answer the first connection's first `MAIL FROM` with 421, then close.
    closing_at_first_mail: bool,
}

/// What the server received, one list of lines per connection.
type Received = Arc<Mutex<Vec<Vec<String>>>>;

/// Serves each loopback connection on its own thread, replying by first word.
fn serve(script: Script) -> (SocketAddr, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Received::default();
    let all = received.clone();

    thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(stream) = stream else { break };
            let index = {
                let mut all = all.lock().unwrap();
                all.push(Vec::new());
                all.len() - 1
            };
            let all = all.clone();
            let drop_after_data = script.drop_after_first && n == 0;
            let closing_at_mail = script.closing_at_first_mail && n == 0;

            thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut data = false;

                writer.write_all(b"220 localhost ESMTP\r\n").unwrap();

                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }

                    if data {
                        if line == ".\r\n" {
                            data = false;
                            writer.write_all(b"250 queued\r\n").unwrap();
                            if drop_after_data {
                                break;
                            }
                        }
                        continue;
                    }

                    all.lock().unwrap()[index].push(line.trim_end().to_owned());
                    data = line.starts_with("DATA");

                    if line.starts_with("MAIL") && closing_at_mail {
                        writer.write_all(b"421 4.3.2 closing\r\n").unwrap();
                        break;
                    }

                    let reply: &[u8] = match line.get(..4).unwrap_or_default() {
                        "EHLO" => b"250-localhost\r\n250 AUTH PLAIN\r\n",
                        "AUTH" => b"235 ok\r\n",
                        "MAIL" | "RCPT" | "RSET" => b"250 ok\r\n",
                        "DATA" => b"354 go\r\n",
                        "QUIT" => b"221 bye\r\n",
                        _ => b"500 what\r\n",
                    };
                    writer.write_all(reply).unwrap();

                    if line.starts_with("QUIT") {
                        break;
                    }
                }
            });
        }
    });

    (addr, received)
}

/// The lines of every connection, each cut to its command word.
fn commands(received: &Received) -> Vec<Vec<String>> {
    let received = received.lock().unwrap();
    received
        .iter()
        .map(|lines| {
            lines
                .iter()
                .map(|line| line.split([' ', ':']).next().unwrap().to_owned())
                .collect()
        })
        .collect()
}

/// A PLAIN backend of `addr`, its password printed by `pass`, kept in `memo`.
fn backend(addr: SocketAddr, memo: &Arc<PimSecretMemo>) -> AppBackend {
    let sasl = SmtpPimSasl::Plain {
        authzid: None,
        authcid: String::from("alice"),
        passwd: password(memo),
    };

    backend_with(addr, sasl)
}

/// The program printing the password.
fn pass() -> Vec<String> {
    vec!["pass".into(), "show".into(), "smtp".into()]
}

/// The password printed by `pass` and kept in `memo`.
fn password(memo: &Arc<PimSecretMemo>) -> AppSecret {
    AppSecret::Command(PimSecretMemoCommand {
        memo: memo.clone(),
        command: PimSecretCommand { argv: pass() },
    })
}

/// An SMTP backend of `addr` authenticating with `sasl`.
fn backend_with(addr: SocketAddr, sasl: SmtpPimSasl<AppSecret>) -> AppBackend {
    AppBackend::Smtp(SmtpPimBackend::new(SmtpPimConfig {
        transport: SmtpSessionTransport::Tcp {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        domain: SmtpEhloDomain::try_from("localhost").unwrap(),
        session: SmtpSessionOpenOptions::default(),
        sasl: Some(sasl),
    }))
}

fn body(n: usize) -> Vec<u8> {
    format!("Subject: {n}\r\n\r\nHello.\r\n").into_bytes()
}

fn message(n: usize, body: &[u8]) -> PimMailSendParams<'_> {
    PimMailSendParams {
        from: String::from("alice@localhost"),
        rcpts: vec![format!("bob{n}@localhost")],
        message: body,
        copy: None,
    }
}

/// The catalogue of one backend instance.
fn host() -> App<'static> {
    App::new(&())
}

/// Submits message `n` through `backend`.
fn send(
    host: &mut App<'static>,
    backend: &mut AppBackend,
    n: usize,
) -> Result<PimMailSendOutput, PimError> {
    let body = body(n);
    let message = message(n, &body);
    host.run(|_| pim_mail_send(slice::from_mut(backend), &message))
}

fn assert_send<T: Send>(value: T) -> T {
    value
}

#[test]
fn two_submissions_share_one_session_and_one_password_run() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();

    let body = body(1);
    let message = message(1, &body);
    let sent = host.run(|_| assert_send(pim_mail_send(slice::from_mut(&mut backend), &message)));
    assert!(matches!(sent, Ok(PimMailSendOutput::Sent)));
    assert!(matches!(
        send(&mut host, &mut backend, 2),
        Ok(PimMailSendOutput::Sent)
    ));
    host.run(|_| backend.close());

    let expected = [
        "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "RSET", "MAIL", "RCPT", "DATA", "QUIT",
    ];
    assert_eq!(commands(&received), [expected.map(String::from).to_vec()]);
    assert_eq!(host.modules.process.runs, 1);
    assert_eq!(host.modules.net.closed, 1);
}

#[test]
fn a_session_the_server_dropped_is_reopened() {
    let script = Script {
        drop_after_first: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();

    send(&mut host, &mut backend, 1).unwrap();
    send(&mut host, &mut backend, 2).unwrap();

    let commands = commands(&received);
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0], ["EHLO", "AUTH", "MAIL", "RCPT", "DATA"]);
    assert_eq!(commands[1], ["EHLO", "AUTH", "MAIL", "RCPT", "DATA"]);
    assert_eq!(host.modules.process.runs, 1);
}

/// A 421 fails the submission, and the next one opens another session.
#[test]
fn a_session_the_server_is_closing_is_not_kept() {
    let script = Script {
        closing_at_first_mail: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();

    let err = send(&mut host, &mut backend, 1).unwrap_err();
    let cause = err.backend().and_then(|err| err.downcast_ref());
    assert!(
        matches!(
            cause,
            Some(SmtpMessageSendError::MailFrom(SmtpCommandError {
                command: "MAIL FROM",
                failure: SmtpCommandFailure::Rejected { code: 421, .. },
            }))
        ),
        "{err:?}"
    );
    assert_eq!(host.modules.net.closed, 1);

    send(&mut host, &mut backend, 2).unwrap();

    let commands = commands(&received);
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0], ["EHLO", "AUTH", "MAIL"]);
    assert_eq!(commands[1], ["EHLO", "AUTH", "MAIL", "RCPT", "DATA"]);
    assert_eq!(host.modules.process.runs, 1);
}
