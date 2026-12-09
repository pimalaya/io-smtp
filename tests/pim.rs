//! # io-pim backend
//!
//! The io-pim backend against a loopback server, as an application runs it:
//! its own catalogue, secret sources and backend enum, the network answered
//! by plain loopback streams, programs and random bytes by a script.

#![cfg(feature = "pim")]

use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    slice,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use base64_codec::codec::Base64Codec;
#[cfg(feature = "scram")]
use io_free::random::RandomError;
use io_free::{net::NetError, run::Run};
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
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramError;
#[cfg(feature = "scram")]
use io_smtp::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;
use io_smtp::{
    message::SmtpMessageSendError,
    pim::{SmtpPimBackend, SmtpPimConfig, sasl::SmtpPimSasl},
    rfc5321::ehlo_domain::SmtpEhloDomain,
    sasl::auth_plain::SmtpAuthPlainError,
    send::{SmtpCommandError, SmtpCommandFailure, SmtpCommandSendError},
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, transport::SmtpSessionTransport,
    },
};
#[cfg(feature = "scram")]
use secrecy::SecretString;

use crate::catalogue::{App, AppVocab};

const PASSWORD: &str = "s3cret";

/// A test catalogue: loopback streams, a scripted program and random bytes.
mod catalogue {
    io_free::app! {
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
        buffer::HostBuffers,
        net::{
            Handle, Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
            connect::{NetConnect, NetEndpoint},
        },
        pump::Answer,
        slot,
        vocab::Yields,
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
                    answer.buffers().remove(handle);
                    answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
                }
                _ => panic!("unexpected stream request"),
            }
        }
    }

    /// The module the catalogue reads.
    pub type Module<'a> = NetLoopback;

    /// Its slot.
    pub type Slot = slot::Net;
}

/// A program printing the password, counting its runs.
mod exec {
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        process::{ProcessCommand, ProcessExec, ProcessOutput},
        pump::Answer,
        slot,
        vocab::Yields,
    };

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
    pub type Slot = slot::Process;
}

/// Random bytes answered as set, each length asked kept.
mod random {
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        random::{RandomBytes, RandomError},
        slot,
        vocab::Yields,
    };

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
    pub type Slot = slot::Random;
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
    /// Refuse every authentication.
    refuse_auth: bool,
    /// Close the connection at an authentication, unanswered.
    close_at_auth: bool,
    /// Leave every authentication unanswered.
    mute_at_auth: bool,
    /// Close the first connection once its first message is queued.
    drop_after_first: bool,
    /// Answer the first connection's first `MAIL FROM` with 421, then close.
    closing_at_first_mail: bool,
    /// End every SCRAM exchange on a server-final-message with this error.
    scram_error: Option<&'static str>,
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

                    if line.starts_with("AUTH") && script.close_at_auth {
                        break;
                    }

                    if line.starts_with("AUTH") && script.mute_at_auth {
                        continue;
                    }

                    if line.starts_with("MAIL") && closing_at_mail {
                        writer.write_all(b"421 4.3.2 closing\r\n").unwrap();
                        break;
                    }

                    if let Some(error) = script.scram_error
                        && let Some(first) = line.strip_prefix("AUTH SCRAM-SHA-256 ")
                    {
                        let mut client_first = Vec::new();
                        let first = first.trim_end().as_bytes();
                        assert!(Base64Codec::default().decode_vec(first, &mut client_first));
                        let client_first = String::from_utf8(client_first).unwrap();
                        let nonce = client_first.rsplit("r=").next().unwrap();

                        let server_first = format!("r={nonce}server,s=QSXCR+Q6sek8bf92,i=4096");
                        writer.write_all(&challenge(&server_first)).unwrap();
                        line.clear();
                        reader.read_line(&mut line).unwrap();

                        let server_final = format!("e={error}");
                        writer.write_all(&challenge(&server_final)).unwrap();
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                        assert_eq!(line, "*\r\n");

                        writer.write_all(b"501 5.7.0 cancelled\r\n").unwrap();
                        continue;
                    }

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

/// The 334 reply carrying `message` as its challenge.
fn challenge(message: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    Base64Codec::default().encode_vec(message.as_bytes(), &mut payload);
    [b"334 ", payload.as_slice(), b"\r\n"].concat()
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

/// A SCRAM-SHA-256 backend of `addr`, its password from `pass`, in `memo`.
#[cfg(feature = "scram")]
fn scram_backend(addr: SocketAddr, memo: &Arc<PimSecretMemo>) -> AppBackend {
    let sasl = SmtpPimSasl::ScramSha256 {
        username: String::from("alice"),
        password: password(memo),
    };

    backend_with(addr, sasl)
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

#[test]
fn a_session_failing_to_start_closes_its_handle_and_forgets_the_password() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();

    assert!(matches!(
        send(&mut host, &mut backend, 1),
        Err(PimError::Failed(_))
    ));
    assert_eq!(host.modules.net.closed, 1);
    assert!(memo.get(&pass()).is_none());

    assert!(send(&mut host, &mut backend, 2).is_err());
    assert_eq!(host.modules.process.runs, 2);
    assert_eq!(commands(&received).len(), 2);
}

/// The connection ends mid-authentication: the next session runs no program.
#[test]
fn an_authentication_cut_by_the_end_of_the_stream_keeps_the_password() {
    let script = Script {
        close_at_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();

    for n in 1..=2 {
        let err = send(&mut host, &mut backend, n).unwrap_err();
        let cause = err.backend().and_then(|err| err.downcast_ref());
        assert!(
            matches!(
                cause,
                Some(SmtpSessionOpenError::AuthPlain(SmtpAuthPlainError::Send(
                    SmtpCommandSendError::Eof
                )))
            ),
            "{err:?}"
        );
    }

    assert_eq!(host.modules.process.runs, 1);
    assert_eq!(host.modules.net.closed, 2);
    assert_eq!(commands(&received), [["EHLO", "AUTH"], ["EHLO", "AUTH"]]);
}

/// The server says nothing to an authentication, the read timing out.
#[test]
fn an_authentication_cut_by_a_timeout_keeps_the_password() {
    let script = Script {
        mute_at_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();
    host.modules.net.read_timeout = Some(Duration::from_millis(200));

    for n in 1..=2 {
        let err = send(&mut host, &mut backend, n).unwrap_err();
        let cause = err.backend().and_then(|err| err.downcast_ref());
        assert!(
            matches!(
                cause,
                Some(SmtpSessionOpenError::AuthPlain(SmtpAuthPlainError::Send(
                    SmtpCommandSendError::Net(NetError::TimedOut)
                )))
            ),
            "{err:?}"
        );
    }

    assert_eq!(host.modules.process.runs, 1);
    assert_eq!(host.modules.net.closed, 2);
    assert_eq!(commands(&received).len(), 2);
}

/// The password runs over two submissions failing on a SCRAM `error`.
///
/// The server ends each exchange on a server-final-message reporting it.
#[cfg(feature = "scram")]
fn scram_password_runs(error: &'static str) -> usize {
    let script = Script {
        scram_error: Some(error),
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = scram_backend(addr, &memo);
    let mut host = host();
    host.modules.random.bytes = Ok((0..18).collect());

    for n in 1..=2 {
        let err = send(&mut host, &mut backend, n).unwrap_err();
        let cause = err.backend().and_then(|err| err.downcast_ref());
        assert!(
            matches!(
                cause,
                Some(SmtpSessionOpenError::AuthScramSha256(
                    SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerError(reported))
                )) if reported == error
            ),
            "{err:?}"
        );
    }

    assert_eq!(host.modules.net.closed, 2);
    assert_eq!(commands(&received).len(), 2);

    host.modules.process.runs
}

/// `invalid-proof` or `unknown-user` (RFC 5802 §7) refuses the password.
///
/// The next session runs the program again.
#[cfg(feature = "scram")]
#[test]
fn a_scram_server_refusing_the_credentials_forgets_the_password() {
    assert_eq!(scram_password_runs("invalid-proof"), 2);
    assert_eq!(scram_password_runs("unknown-user"), 2);
}

/// Another SCRAM error says nothing of the password.
#[cfg(feature = "scram")]
#[test]
fn another_scram_server_error_keeps_the_password() {
    assert_eq!(scram_password_runs("other-error"), 1);
    assert_eq!(scram_password_runs("no-resources"), 1);
}

#[test]
fn a_plain_submission_asks_no_random_bytes() {
    let (addr, _) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = host();

    send(&mut host, &mut backend, 1).unwrap();

    assert!(host.modules.random.asked.is_empty());
}

/// The client-first-message carries the 18 bytes the host drew, in base64.
#[cfg(feature = "scram")]
#[test]
fn a_scram_nonce_is_the_random_bytes_of_the_host() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = scram_backend(addr, &memo);
    let mut host = host();
    host.modules.random.bytes = Ok((0..18).collect());

    assert!(send(&mut host, &mut backend, 1).is_err());
    assert_eq!(host.modules.random.asked, [18]);

    let received = received.lock().unwrap();
    let initial_response = received[0][1].strip_prefix("AUTH SCRAM-SHA-256 ");

    let mut client_first = Vec::new();
    let initial_response = initial_response.unwrap().as_bytes();
    assert!(Base64Codec::default().decode_vec(initial_response, &mut client_first));
    assert_eq!(
        String::from_utf8(client_first).unwrap(),
        "n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR"
    );
}

/// It fails before the password is asked and before any connection.
///
/// The password the memo holds is kept.
#[cfg(feature = "scram")]
#[test]
fn a_scram_submission_fails_on_a_host_without_random_bytes() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = scram_backend(addr, &memo);
    let mut host = host();

    let Err(PimError::Failed(err)) = send(&mut host, &mut backend, 1) else {
        panic!("expected a failed submission");
    };
    assert!(matches!(
        err.downcast_ref::<RandomError>(),
        Some(RandomError::Unavailable)
    ));
    assert_eq!(host.modules.random.asked, [18]);
    assert_eq!(host.modules.process.runs, 0);

    memo.insert(pass(), SecretString::from(PASSWORD));
    assert!(matches!(
        send(&mut host, &mut backend, 2),
        Err(PimError::Failed(_))
    ));
    assert!(memo.get(&pass()).is_some());
    assert_eq!(host.modules.net.closed, 0);
    assert!(received.lock().unwrap().is_empty());
}

#[test]
fn a_password_command_two_backends_name_runs_once() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut first = backend(addr, &memo);
    let mut second = backend(addr, &memo);
    let mut host = host();

    send(&mut host, &mut first, 1).unwrap();
    send(&mut host, &mut second, 2).unwrap();

    assert_eq!(host.modules.process.runs, 1);
    assert_eq!(commands(&received).len(), 2);
}

/// A backend instance with its own host, a session's stream being the host's.
struct Hosted {
    backend: AppBackend,
    host: App<'static>,
}

/// Sends `jobs` messages through a pool of at most `max` instances.
///
/// As an application running jobs on threads would: one instance first, then
/// as many as the pool gives, each thread pulling from one queue.
fn send_pooled(addr: SocketAddr, max: usize, jobs: usize) -> Vec<Result<usize, PimError>> {
    let memo = Arc::new(PimSecretMemo::default());
    let mut pool = PimPool::<Hosted>::new(max);
    let make = || -> Result<Hosted, ()> {
        Ok(Hosted {
            backend: backend(addr, &memo),
            host: host(),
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
                            let sent = send(&mut hosted.host, &mut hosted.backend, n);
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
                excess.host.run(|_| excess.backend.close());
            }
        }

        if results.lock().unwrap().iter().any(Result::is_err) {
            break;
        }
    }

    for mut hosted in pool.drain() {
        hosted.host.run(|_| hosted.backend.close());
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
