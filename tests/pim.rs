//! The io-pim backend against a local server on the loopback, as an
//! application runs it: its own vocabulary, secret sources and enum of
//! backends, and a host answering the network with pimalaya-stream's
//! `NetHost` and the program runs from a script.

#![cfg(all(feature = "pim", feature = "std"))]

use std::{
    collections::VecDeque,
    future::Future,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    pin::pin,
    slice,
    sync::{Arc, Mutex},
    thread,
};

use io_free::{
    buffer::ReadBuffers,
    net::NetYield,
    process::{ProcessExec, ProcessOutput},
    pump::{Pump, PumpState},
    vocab,
};
use io_pim::{
    capability::MAIL_SUBMIT,
    error::PimError,
    mail::send::{PimMailSendOutput, PimMailSendParams, pim_mail_send},
    pim::Pim,
    pim_backend, pim_secret,
    pool::PimPool,
    secret::{
        command::PimSecretCommand,
        memo::{PimSecretMemo, PimSecretMemoCommand},
        raw::PimSecretRaw,
    },
};
use io_smtp::{
    pim::{SmtpPimBackend, SmtpPimConfig, SmtpPimSasl},
    rfc5321::SmtpEhloDomain,
    session::{SmtpSessionOpenOptions, SmtpSessionTransport},
};
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};

vocab! {
    App, AppYield, AppOutput {
        Net(group io_free::net_group),
        Exec(ProcessExec),
    }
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
        Smtp(SmtpPimBackend<AppSecret, App>),
    }
}

const PASSWORD: &str = "s3cret";

/// How the local server behaves.
#[derive(Clone, Copy, Default)]
struct Script {
    /// Refuse every authentication.
    refuse_auth: bool,
    /// Close the first connection once its first message is queued.
    drop_after_first: bool,
}

/// What the server received, one list of lines per connection.
type Received = Arc<Mutex<Vec<Vec<String>>>>;

/// Serves every connection on the loopback, each on its own thread,
/// replying by the first word of each line.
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

                    let reply: &[u8] = match line.get(..4).unwrap_or_default() {
                        "EHLO" => b"250-localhost\r\n250 AUTH PLAIN\r\n",
                        "AUTH" if script.refuse_auth => b"535 refused\r\n",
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

/// An SMTP backend of `addr` authenticating with PLAIN, its password
/// printed by `pass` and kept in `memo`.
fn backend(addr: SocketAddr, memo: &Arc<PimSecretMemo>) -> AppBackend {
    let passwd = AppSecret::Command(PimSecretMemoCommand {
        memo: memo.clone(),
        command: PimSecretCommand {
            argv: vec!["pass".into(), "show".into(), "smtp".into()],
        },
    });

    AppBackend::Smtp(SmtpPimBackend::new(SmtpPimConfig {
        transport: SmtpSessionTransport::Tcp {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        domain: SmtpEhloDomain::try_from("localhost").unwrap(),
        session: SmtpSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        },
        sasl: Some(SmtpPimSasl::Plain {
            authzid: None,
            authcid: String::from("alice"),
            passwd,
        }),
    }))
}

fn message(n: usize) -> PimMailSendParams {
    PimMailSendParams {
        from: String::from("alice@localhost"),
        rcpts: vec![format!("bob{n}@localhost")],
        message: format!("Subject: {n}\r\n\r\nHello.\r\n").into_bytes(),
        copy: None,
    }
}

/// The host of one backend instance: its sockets, the read buffers they
/// fill, the program runs and the streams it closed.
struct Host {
    net: NetHost,
    buffers: ReadBuffers,
    runs: usize,
    closed: usize,
}

impl Host {
    fn new() -> Self {
        Self {
            net: NetHost::new(Tls::default(), Proxy::None),
            buffers: ReadBuffers::new(1024, 64 * 1024),
            runs: 0,
            closed: 0,
        }
    }

    /// Runs `coroutine`, answering its network requests and printing the
    /// password for each program run.
    fn run<F: Future>(&mut self, coroutine: F) -> F::Output {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<App, _, _>::new(coroutine, &mut self.buffers);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    answer,
                } => match ask {
                    AppYield::Net(ask) => {
                        if matches!(ask, NetYield::Close(_)) {
                            self.closed += 1;
                        }
                        self.net.answer(ask, answer);
                    }
                    AppYield::Exec(_) => {
                        self.runs += 1;
                        answer.reply(AppOutput::Exec(ProcessOutput {
                            status: Some(0),
                            stdout: format!("{PASSWORD}\n").into_bytes(),
                            stderr: Vec::new(),
                        }));
                    }
                },
                PumpState::Complete(output) => break output,
            }
        }
    }

    fn send(&mut self, backend: &mut AppBackend, n: usize) -> Result<PimMailSendOutput, PimError> {
        self.run(pim_mail_send(slice::from_mut(backend), &message(n)))
    }
}

fn assert_send<T: Send>(value: T) -> T {
    value
}

#[test]
fn the_backend_states_submission_only() {
    let memo = Arc::new(PimSecretMemo::default());
    let backend = backend("127.0.0.1:1".parse().unwrap(), &memo);
    assert_eq!(backend.capabilities(), [MAIL_SUBMIT]);
}

#[test]
fn two_submissions_share_one_session_and_one_password_run() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    let sent = host.run(assert_send(pim_mail_send(
        slice::from_mut(&mut backend),
        &message(1),
    )));
    assert!(matches!(sent, Ok(PimMailSendOutput::Sent)));
    assert!(matches!(
        host.send(&mut backend, 2),
        Ok(PimMailSendOutput::Sent)
    ));
    host.run(backend.close());

    let expected = [
        "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "RSET", "MAIL", "RCPT", "DATA", "QUIT",
    ];
    assert_eq!(commands(&received), [expected.map(String::from).to_vec()]);
    assert_eq!(host.runs, 1);
    assert_eq!(host.closed, 1);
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
    let mut host = Host::new();

    host.send(&mut backend, 1).unwrap();
    host.send(&mut backend, 2).unwrap();

    let commands = commands(&received);
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0], ["EHLO", "AUTH", "MAIL", "RCPT", "DATA"]);
    assert_eq!(commands[1], ["EHLO", "AUTH", "MAIL", "RCPT", "DATA"]);
    assert_eq!(host.runs, 1);
}

#[test]
fn a_session_failing_to_start_closes_its_handle_and_forgets_the_password() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    assert!(matches!(
        host.send(&mut backend, 1),
        Err(PimError::Failed(_))
    ));
    assert_eq!(host.closed, 1);
    assert!(
        memo.get(&["pass".into(), "show".into(), "smtp".into()])
            .is_none()
    );

    assert!(host.send(&mut backend, 2).is_err());
    assert_eq!(host.runs, 2);
    assert_eq!(commands(&received).len(), 2);
}

#[test]
fn a_password_command_two_backends_name_runs_once() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut first = backend(addr, &memo);
    let mut second = backend(addr, &memo);
    let mut host = Host::new();

    host.send(&mut first, 1).unwrap();
    host.send(&mut second, 2).unwrap();

    assert_eq!(host.runs, 1);
    assert_eq!(commands(&received).len(), 2);
}

/// An instance of the backend with its own host, since a session's
/// stream is its host's.
struct Hosted {
    backend: AppBackend,
    host: Host,
}

/// Sends `jobs` messages through a pool of at most `max` instances, as
/// an application running jobs on threads would: one instance first,
/// then as many as the pool gives, each thread pulling the next job from
/// one queue.
fn send_pooled(addr: SocketAddr, max: usize, jobs: usize) -> Vec<Result<usize, PimError>> {
    let memo = Arc::new(PimSecretMemo::default());
    let mut pool = PimPool::<Hosted>::new(max);
    let make = || -> Result<Hosted, ()> {
        Ok(Hosted {
            backend: backend(addr, &memo),
            host: Host::new(),
        })
    };
    let queue = Mutex::new((0..jobs).collect::<VecDeque<_>>());
    let results = Mutex::new(Vec::new());
    let mut warmed = false;

    while !queue.lock().unwrap().is_empty() {
        let pending = queue.lock().unwrap().len();
        let instances = pool.take(pending, &make).unwrap();
        let one_job = !warmed;

        let done: Vec<(Hosted, bool)> = thread::scope(|scope| {
            let threads: Vec<_> = instances
                .into_iter()
                .map(|mut hosted| {
                    let queue = &queue;
                    let results = &results;
                    scope.spawn(move || {
                        let mut warm = false;
                        loop {
                            let Some(n) = queue.lock().unwrap().pop_front() else {
                                break;
                            };
                            let sent = hosted.host.send(&mut hosted.backend, n);
                            let failed = sent.is_err();
                            warm |= !failed;
                            results.lock().unwrap().push(sent.map(|_| n));
                            if failed {
                                queue.lock().unwrap().clear();
                                break;
                            }
                            if one_job {
                                break;
                            }
                        }
                        (hosted, warm)
                    })
                })
                .collect();

            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });

        for (hosted, warm) in done {
            warmed |= warm;
            if let Some(mut excess) = pool.put(hosted, warm) {
                excess.host.run(excess.backend.close());
            }
        }

        if results.lock().unwrap().iter().any(Result::is_err) {
            break;
        }
    }

    for mut hosted in pool.drain() {
        hosted.host.run(hosted.backend.close());
    }

    results.into_inner().unwrap()
}

#[test]
fn three_instances_on_three_threads_send_every_message_once() {
    let (addr, received) = serve(Script::default());

    let results = send_pooled(addr, 3, 10);
    let mut sent: Vec<usize> = results.into_iter().map(Result::unwrap).collect();
    sent.sort();
    assert_eq!(sent, (0..10).collect::<Vec<_>>());

    let commands = commands(&received);
    let auths = commands.iter().flatten().filter(|c| *c == "AUTH").count();
    let mails = commands.iter().flatten().filter(|c| *c == "MAIL").count();
    assert_eq!(mails, 10);
    assert_eq!(auths, commands.len());
    assert!(commands.len() <= 3);
    assert!(
        commands
            .iter()
            .all(|c| c.first().map(String::as_str) == Some("EHLO"))
    );
}

#[test]
fn a_first_authentication_failing_stops_the_batch() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);

    let results = send_pooled(addr, 3, 10);

    assert_eq!(results.len(), 1);
    assert!(results[0].is_err());
    assert_eq!(commands(&received).len(), 1);
}
