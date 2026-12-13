//! # Commands
//!
//! The commands of `SmtpRun` and `SmtpRunAsync` on test catalogues over
//! scripted net modules: a session opened then lent from command to
//! command, blocking, async and spawned; the handle of the session; the
//! lost-connection rule; and a session failing to start, closed.

#![cfg(feature = "client")]

mod scripted;

use std::{
    error::Error,
    future::Future,
    io,
    panic::{self, AssertUnwindSafe},
    pin::pin,
    task::{Context, Poll, Waker},
};

use io_free::{
    buffer::Handle,
    run::{Run, RunAsync},
};
use io_net::{NetAsk, NetError, NetOutOfStep, connect::NetEndpoint};
use io_smtp::{
    client::{SmtpRun, SmtpRunAsync, SmtpSession, error::SmtpClientError},
    message::SmtpMessageSendOptions,
    rfc3207::starttls::SmtpStartTlsError,
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        greeting::SmtpGreetingGetError,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
    send::{SmtpCommandError, SmtpCommandFailure, SmtpCommandSendError},
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, transport::SmtpSessionTransport,
    },
};

use crate::scripted::{HANDLE, Script, Step, Step::*};

const MESSAGE: &[u8] = b"Subject: hi\r\n\r\nHello.\r\n";

/// The exchange of a whole message after its connect: open, send, quit.
const EXCHANGE: [Step<'static>; 14] = [
    Read(b"220 localhost ESMTP\r\n"),
    Write(b"EHLO localhost\r\n"),
    Read(b"250-localhost\r\n250 8BITMIME\r\n"),
    Write(b"MAIL FROM:<alice@localhost>\r\n"),
    Read(b"250 ok\r\n"),
    Write(b"RCPT TO:<bob@localhost>\r\n"),
    Read(b"250 ok\r\n"),
    Write(b"DATA\r\n"),
    Read(b"354 go\r\n"),
    Write(b"Subject: hi\r\n\r\nHello.\r\n.\r\n"),
    Read(b"250 queued\r\n"),
    Write(b"QUIT\r\n"),
    Read(b"221 bye\r\n"),
    Close(HANDLE),
];

mod blocking {
    io_free::app! {
        net: crate::scripted::net;
        random: crate::scripted::random;
    }
}

mod futures {
    io_free::app_async! {
        net: crate::scripted::net;
        random: crate::scripted::random;
    }
}

mod replying {
    io_free::app! {
        net: crate::scripted::replies;
        random: crate::scripted::random;
    }
}

fn tcp() -> SmtpSessionTransport {
    SmtpSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 25,
    }
}

/// The exchange of a whole message, after the connect to [`tcp`].
fn exchange() -> Vec<Step<'static>> {
    let connect = Connect(NetEndpoint::Tcp {
        host: String::from("localhost"),
        port: 25,
    });

    let mut steps = vec![connect];
    steps.extend(EXCHANGE);
    steps
}

/// A catalogue answering `steps` in order.
fn scripting(steps: &[Step<'static>]) -> blocking::App<'static> {
    let mut app = blocking::App::new(&());
    app.modules.net.script = Script::new(steps);
    app
}

/// A session on `handle`, not lost.
fn session(handle: Handle) -> SmtpSession {
    SmtpSession {
        handle,
        lost: false,
    }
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

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// The addresses a caller holds, as an application reads them.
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

/// A session opened, lent to a send and a QUIT, then closed.
///
/// The commands borrow their arguments for the length of the call: paths
/// parsed from the caller's own strings, never `'static`.
#[test]
fn a_session_runs_on_a_blocking_catalogue() {
    let mut app = scripting(&exchange());
    let envelope = Envelope::new();
    let opts = SmtpSessionOpenOptions::default();

    let (mut session, data) = app
        .smtp_session_open(&tcp(), envelope.domain(), None, &opts)
        .unwrap();
    assert_eq!(session.handle, HANDLE);
    assert_eq!(data.capabilities, ["8BITMIME"]);

    let options = SmtpMessageSendOptions::default();
    let refused = app.smtp_message_send(
        &mut session,
        envelope.from(),
        envelope.to(),
        MESSAGE,
        options,
    );
    assert!(refused.unwrap().is_empty());
    app.smtp_quit(&mut session).unwrap();
    drop(envelope);

    app.run(|io| io.close(session.handle)).unwrap();
    app.modules.net.script.done();
}

/// The async twin, its futures holding the caller's paths.
#[test]
fn a_session_runs_on_an_async_catalogue() {
    let mut app = futures::App::new(&());
    app.modules.net.script = Script::new(&exchange());
    let envelope = Envelope::new();
    let opts = SmtpSessionOpenOptions::default();

    let transport = tcp();
    let opened = app.smtp_session_open(&transport, envelope.domain(), None, &opts);
    let (mut session, _) = block_on(opened).unwrap();

    let options = SmtpMessageSendOptions::default();
    let refused = app.smtp_message_send(
        &mut session,
        envelope.from(),
        envelope.to(),
        MESSAGE,
        options,
    );
    assert!(block_on(refused).unwrap().is_empty());
    block_on(app.smtp_quit(&mut session)).unwrap();
    drop(envelope);

    block_on(app.run(|io| io.close(session.handle))).unwrap();
    app.modules.net.script.done();
}

/// Each command moves the catalogue and its session onto a task of their
/// own and back: the command futures are `Send`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_command_runs_on_a_task_of_its_own() {
    let mut app = futures::App::new(&());
    app.modules.net.script = Script::new(&exchange());

    let (app, session) = tokio::spawn(async move {
        let opts = SmtpSessionOpenOptions::default();
        let opened = app.smtp_session_open(&tcp(), domain(), None, &opts).await;
        (app, opened.unwrap().0)
    })
    .await
    .unwrap();

    let (app, session) = tokio::spawn(async move {
        let (mut app, mut session) = (app, session);
        let options = SmtpMessageSendOptions::default();
        let refused = app.smtp_message_send(&mut session, from(), to(), MESSAGE, options);
        assert!(refused.await.unwrap().is_empty());
        (app, session)
    })
    .await
    .unwrap();

    let app = tokio::spawn(async move {
        let (mut app, mut session) = (app, session);
        app.smtp_quit(&mut session).await.unwrap();
        app.run(|io| io.close(session.handle)).await.unwrap();
        app
    })
    .await
    .unwrap();

    app.modules.net.script.done();
}

/// Every command runs on the handle of its session.
#[test]
fn commands_run_on_the_handle_of_their_session() {
    let mut app = scripting(&[Write(b"NOOP\r\n"), Read(b"250 ok\r\n")]);

    app.smtp_noop(&mut session(Handle(3))).unwrap();

    assert_eq!(app.modules.net.script.handles, [Handle(3), Handle(3)]);
}

/// The failed read comes back in the command error, the host's error whole.
#[test]
fn a_failed_read_comes_back_in_the_command_error() {
    let mut app = replying::App::new(&());
    let err = app.smtp_noop(&mut session(HANDLE)).unwrap_err();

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

/// Plaintext past the 220 to STARTTLS fails it and loses the session.
///
/// The bytes stay in the catalogue's buffer, which outlives the command: an
/// upgrade asked after them, in another run or the same, is refused before
/// the net module sees it, so none passes for a byte read over TLS.
#[test]
fn starttls_plaintext_blocks_the_upgrade_after_it() {
    use io_net::tls::TlsUpgradeUnread;
    use io_smtp::rfc3207::starttls::smtp_start_tls;

    let injection = [
        Write(b"STARTTLS\r\n"),
        Read(b"220 ready\r\n500 injected\r\n"),
    ];
    let unread = |err: &NetError| err.source().and_then(|err| err.downcast_ref()).cloned();

    let mut app = scripting(&injection);
    let mut session = session(HANDLE);
    let err = app.smtp_start_tls(&mut session).unwrap_err();

    assert!(
        matches!(err, SmtpClientError::StartTls(SmtpStartTlsError::Injection)),
        "expected a STARTTLS injection, got {err:?}"
    );
    assert!(session.lost);

    let upgraded = app.run(|io| io.tls_upgrade(HANDLE, "localhost".into(), Vec::new()));
    let err = upgraded.unwrap_err();
    assert_eq!(
        unread(&err),
        Some(TlsUpgradeUnread(b"500 injected\r\n".len()))
    );

    let mut app = scripting(&injection);
    let upgraded = app.run(|io| async move {
        let injection = smtp_start_tls(io, HANDLE).await;
        assert!(
            matches!(injection, Err(SmtpStartTlsError::Injection)),
            "expected a STARTTLS injection, got {injection:?}"
        );

        io.tls_upgrade(HANDLE, "localhost".into(), Vec::new()).await
    });

    let err = upgraded.unwrap_err();
    assert_eq!(
        unread(&err),
        Some(TlsUpgradeUnread(b"500 injected\r\n".len()))
    );
    app.modules.net.script.done();
}

/// A server silent past the read deadline fails the command and loses the
/// session: the next command is refused unwritten, though a late reply
/// would have answered it.
#[test]
fn a_command_after_a_lost_connection_is_refused_unwritten() {
    let mut app = scripting(&[Write(b"NOOP\r\n"), Fail(NetError::TimedOut)]);
    let mut session = session(HANDLE);

    let err = app.smtp_noop(&mut session).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");
    assert!(session.lost);

    let again = app.smtp_noop(&mut session);
    assert!(
        matches!(again, Err(SmtpClientError::ConnectionLost)),
        "{again:?}"
    );
    app.modules.net.script.done();
}

/// A 421 means the server is closing the connection: the next command is
/// refused unwritten, not sent to a dead stream.
#[test]
fn a_command_after_a_421_reply_is_refused_unwritten() {
    let mut app = scripting(&[Write(b"NOOP\r\n"), Read(b"421 4.3.2 closing\r\n")]);
    let mut session = session(HANDLE);

    let err = app.smtp_noop(&mut session).unwrap_err();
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

    let again = app.smtp_noop(&mut session);
    assert!(
        matches!(again, Err(SmtpClientError::ConnectionLost)),
        "{again:?}"
    );
    app.modules.net.script.done();
}

/// A run dropped mid-command leaves its stream out of step: the next
/// command is refused unwritten and loses the session, and the one after
/// is refused as lost.
#[test]
fn a_command_after_a_dropped_run_is_refused_and_loses_the_session() {
    let mut app = scripting(&[Write(b"NOOP\r\n")]);
    let mut session = session(HANDLE);

    let dropped = panic::catch_unwind(AssertUnwindSafe(|| app.smtp_noop(&mut session)));
    assert!(dropped.is_err());
    assert!(!session.lost);

    let err = app.smtp_noop(&mut session).unwrap_err();
    let SmtpClientError::Command(SmtpCommandError {
        failure: SmtpCommandFailure::Send(SmtpCommandSendError::Net(net)),
        ..
    }) = &err
    else {
        panic!("expected a refusal, got {err:?}");
    };
    assert!(net.source().is_some_and(|err| err.is::<NetOutOfStep>()));
    assert!(session.lost);

    let again = app.smtp_noop(&mut session);
    assert!(
        matches!(again, Err(SmtpClientError::ConnectionLost)),
        "{again:?}"
    );
    app.modules.net.script.done();
}

/// A refused connect fails with the stream's own error, nothing to close.
#[test]
fn a_refused_connect_fails_with_the_stream_error() {
    let mut app = replying::App::new(&());
    let opts = SmtpSessionOpenOptions::default();

    let err = app
        .smtp_session_open(&tcp(), domain(), None, &opts)
        .unwrap_err();

    let SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(net)) = &err else {
        panic!("expected a network error, got {err:?}");
    };
    assert!(net.source().is_some(), "{net:?}");
}

/// SCRAM credentials without a client nonce open a session with one drawn
/// from the catalogue's random module: 18 bytes in base64, carried by the
/// client-first-message.
#[cfg(feature = "scram")]
#[test]
fn a_scram_session_without_a_nonce_draws_it_from_the_random_module() {
    let command = scram_command();
    let mut steps = exchange();
    steps.truncate(4);
    steps.extend([Write(command), Read(b"535 5.7.8 denied\r\n"), Close(HANDLE)]);

    let mut app = scripting(&steps);
    let opts = SmtpSessionOpenOptions::default();
    let err = app
        .smtp_session_open(&tcp(), domain(), Some(scram()), &opts)
        .unwrap_err();

    assert!(
        matches!(
            err,
            SmtpClientError::SessionOpen(SmtpSessionOpenError::AuthScramSha256(_))
        ),
        "{err:?}"
    );
    assert_eq!(app.modules.random.asked, [18]);
    app.modules.net.script.done();
}

/// The same, run by `smtp_authenticate` on an opened session.
#[cfg(feature = "scram")]
#[test]
fn smtp_authenticate_draws_an_empty_scram_nonce() {
    let command = scram_command();
    let mut steps = exchange();
    steps.truncate(4);
    steps.extend([Write(command), Read(b"535 5.7.8 denied\r\n")]);

    let mut app = scripting(&steps);
    let opts = SmtpSessionOpenOptions::default();
    let (mut session, _) = app
        .smtp_session_open(&tcp(), domain(), None, &opts)
        .unwrap();
    let authenticated = app.smtp_authenticate(&mut session, scram(), domain(), Default::default());

    assert!(authenticated.is_err(), "{authenticated:?}");
    assert_eq!(app.modules.random.asked, [18]);
    app.modules.net.script.done();
}

/// A random module failing fails the session after EHLO, before AUTH is
/// written, and loses nothing.
#[cfg(feature = "scram")]
#[test]
fn a_random_module_failing_writes_no_auth() {
    use io_random::RandomError;
    use io_smtp::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;

    let mut steps = exchange();
    steps.truncate(4);
    steps.push(Close(HANDLE));

    let mut app = scripting(&steps);
    app.modules.random.unavailable = true;
    let opts = SmtpSessionOpenOptions::default();
    let err = app
        .smtp_session_open(&tcp(), domain(), Some(scram()), &opts)
        .unwrap_err();

    assert!(
        matches!(
            err,
            SmtpClientError::SessionOpen(SmtpSessionOpenError::AuthScramSha256(
                SmtpAuthScramSha256Error::Random(RandomError::Unavailable)
            ))
        ),
        "{err:?}"
    );
    assert!(!err.is_connection_lost());
    app.modules.net.script.done();
}

/// SCRAM-SHA-256 credentials with no client nonce.
#[cfg(feature = "scram")]
fn scram() -> io_sasl::mechanism::Sasl {
    use io_sasl::{mechanism::Sasl, rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    Sasl::ScramSha256(SaslScramCreds {
        username: String::from("alice"),
        password: String::from("pencil").into(),
        nonce: Vec::new(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    })
}

/// The AUTH of [`scram`], its nonce drawn from the bytes 0 to 17.
#[cfg(feature = "scram")]
fn scram_command() -> &'static [u8] {
    use base64_codec::codec::Base64Codec;

    let mut client_first = Vec::new();
    let bare = b"n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR";
    Base64Codec::default().encode_vec(bare, &mut client_first);
    let client_first = String::from_utf8(client_first).unwrap();

    format!("AUTH SCRAM-SHA-256 {client_first}\r\n")
        .leak()
        .as_bytes()
}

/// A session failing after its connect closes the stream it opened, which
/// its caller never sees.
#[test]
fn a_session_failing_to_start_closes_its_stream() {
    let mut steps = exchange();
    steps.truncate(2);
    steps[1] = Read(b"554 no service\r\n");
    steps.push(Close(HANDLE));

    let mut app = scripting(&steps);
    let opts = SmtpSessionOpenOptions::default();
    let err = app
        .smtp_session_open(&tcp(), domain(), None, &opts)
        .unwrap_err();

    assert!(
        matches!(
            err,
            SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(
                SmtpGreetingGetError::Rejected { code: 554, .. }
            ))
        ),
        "{err:?}"
    );
    app.modules.net.script.done();
}

/// Only a failure that may leave a reply on the stream loses the connection.
///
/// A refusal read whole does not, a reply half read does.
#[test]
fn the_connection_is_lost_mid_reply_only() {
    use io_smtp::{
        message::SmtpMessageSendError,
        rfc4954::{auth_data::SmtpAuthChallengeError, authenticate::SmtpAuthenticateError},
        rfc5321::data::SmtpDataError,
        sasl::auth_login::SmtpAuthLoginError,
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
    ];

    for err in kept {
        assert!(!err.is_connection_lost(), "{err:?}");
    }
}

/// A 421 (RFC 5321 §3.8) loses the connection, whatever the command.
///
/// Another 4xx or a 5xx, read whole, refuses the command and loses nothing.
#[test]
fn a_421_reply_loses_the_connection_whatever_the_command() {
    use io_sasl::{
        login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
        rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
        xoauth2::SaslXoauth2Creds,
    };
    use io_smtp::{rfc5321::domain::SmtpDomain, session::smtp_session_start};

    type App = replying::App<'static>;
    type Command = fn(&mut App, &mut SmtpSession) -> Result<(), SmtpClientError>;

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

    fn start(app: &mut App, sasl: Option<Sasl>, starttls: bool) -> Result<(), SmtpClientError> {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".into(),
            port: 587,
        };
        let opts = SmtpSessionOpenOptions {
            starttls,
            ..Default::default()
        };

        app.run(|io| async move {
            let domain = domain();
            let started = smtp_session_start(io, HANDLE, &transport, &domain, sasl, &opts).await;
            started.map(drop).map_err(SmtpClientError::from)
        })
    }

    let send: Command = |a, s| {
        let opts = SmtpMessageSendOptions::default();
        a.smtp_message_send(s, from(), to(), MESSAGE, opts)
            .map(drop)
    };

    let commands: Vec<(&str, &[&[u8]], Command)> = vec![
        ("greeting", &[], |a, s| a.smtp_greeting_get(s).map(drop)),
        ("ehlo", &[], |a, s| a.smtp_ehlo(s, domain()).map(drop)),
        ("helo", &[], |a, s| {
            a.smtp_helo(s, SmtpDomain::try_from("localhost").unwrap())
        }),
        ("starttls", &[], |a, s| a.smtp_start_tls(s)),
        ("auth anonymous", &[], |a, s| {
            let sasl = Sasl::Anonymous(SaslAnonymousCreds { message: None });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("auth login", &[], |a, s| {
            let sasl = Sasl::Login(SaslLoginCreds {
                username: "alice".into(),
                password: String::from("pencil").into(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("auth plain", &[], |a, s| {
            a.smtp_authenticate(s, plain(), domain(), Default::default())
        }),
        ("auth oauthbearer", &[], |a, s| {
            let sasl = Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: "alice".into(),
                host: "localhost".into(),
                port: 587,
                token: String::from("token").into(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("auth xoauth2", &[], |a, s| {
            let sasl = Sasl::Xoauth2(SaslXoauth2Creds {
                username: "alice".into(),
                token: String::from("token").into(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("mail", &[], |a, s| a.smtp_mail(s, from(), Vec::new())),
        ("rcpt", &[], |a, s| {
            a.smtp_rcpt(s, to().remove(0), Vec::new())
        }),
        ("data", &[], |a, s| a.smtp_data(s, MESSAGE)),
        ("data body", &[GO], |a, s| a.smtp_data(s, MESSAGE)),
        ("rset", &[], |a, s| a.smtp_rset(s)),
        ("noop", &[], |a, s| a.smtp_noop(s)),
        ("quit", &[], |a, s| a.smtp_quit(s)),
        ("send at mail", &[], send),
        ("send at rcpt", &[OK], send),
        ("send at data", &[OK, OK], send),
        ("send at body", &[OK, OK, GO], send),
        ("session at greeting", &[], |a, _| start(a, None, false)),
        ("session at ehlo", &[READY], |a, _| start(a, None, false)),
        ("session at starttls", &[READY, OK], |a, _| {
            start(a, None, true)
        }),
        ("session at auth", &[READY, OK], |a, _| {
            start(a, Some(plain()), false)
        }),
        #[cfg(feature = "scram")]
        ("auth scram", &[], |a, s| {
            use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

            let sasl = Sasl::ScramSha256(SaslScramCreds {
                username: "alice".into(),
                password: String::from("pencil").into(),
                nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
                channel_binding: SaslGs2ChannelBinding::Unsupported,
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
    ];

    let refusals: [(&[u8], bool); 3] = [
        (b"421 4.3.2 closing\r\n", true),
        (b"450 4.2.0 busy\r\n", false),
        (b"550 5.7.1 no\r\n", false),
    ];

    for (name, accepted, command) in commands {
        for (refusal, lost) in refusals {
            let mut app = replying::App::new(&());
            let replies = accepted.iter().copied().chain([refusal, OK]);
            app.modules.net.reply(replies);
            let err = command(&mut app, &mut session(HANDLE)).unwrap_err();
            let refusal = String::from_utf8_lossy(refusal);

            assert_eq!(
                err.is_connection_lost(),
                lost,
                "{name} answered {refusal:?}: {err:?}"
            );
        }
    }
}
