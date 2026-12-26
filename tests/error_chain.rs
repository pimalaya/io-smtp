//! # Error chains
//!
//! How a failed command reads as a chain, the way an application prints it
//! (anyhow's `Caused by:`, a JSON `sources` array): each link names its own
//! context, and its cause once, as its source; and whether the failure
//! loses the connection. Each coroutine runs by hand, its error wrapped
//! into [`SmtpClientError`] as the commands of `SmtpRun` wrap it.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use core::error::Error;

use io_free::io::Io;
use io_net::NetError;
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
use io_smtp::{
    client::error::SmtpClientError,
    coroutine::Smtp,
    message::{SmtpMessageSendOptions, smtp_message_send},
    rfc3207::starttls::smtp_start_tls,
    rfc4954::authenticate::smtp_authenticate,
    rfc5321::{
        data::smtp_data,
        domain::SmtpDomain,
        ehlo::smtp_ehlo,
        ehlo_domain::SmtpEhloDomain,
        greeting::smtp_greeting_get,
        helo::smtp_helo,
        mail::smtp_mail,
        mailbox::SmtpMailbox,
        noop::smtp_noop,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::smtp_quit,
        raw::smtp_raw,
        rcpt::smtp_rcpt,
        rset::smtp_rset,
    },
    session::{SmtpSessionOpenOptions, smtp_session_start, transport::SmtpSessionTransport},
};
use secrecy::SecretString;

use crate::scripted::{HANDLE, Step, Step::*, replying, script};

const IO: Io<Smtp> = Io::new();

const MESSAGE: &[u8] = b"Subject: hi\r\n\r\nHello.\r\n";

/// A command run by hand against replies, its error as `SmtpRun` gives it.
type Command = fn(&[&[u8]]) -> Result<(), SmtpClientError>;

/// Every message of the chain, outermost first.
fn chain(err: &(dyn Error + 'static)) -> Vec<String> {
    let mut messages = vec![err.to_string()];
    let mut source = err.source();

    while let Some(err) = source {
        messages.push(err.to_string());
        source = err.source();
    }

    messages
}

/// The chain of `err` when a link prints the message of its source.
fn repeated_cause(err: &SmtpClientError) -> Option<Vec<String>> {
    let messages = chain(err);
    let repeats = messages.windows(2).any(|pair| pair[0].contains(&pair[1]));
    repeats.then_some(messages)
}

fn domain() -> SmtpEhloDomain<'static> {
    SmtpEhloDomain::try_from("localhost").unwrap()
}

fn mailbox(addr: &'static str) -> SmtpMailbox<'static> {
    SmtpMailbox::try_from(addr).unwrap()
}

fn from() -> SmtpReversePath<'static> {
    SmtpReversePath::SmtpMailbox(mailbox("a@localhost"))
}

fn to() -> Vec<SmtpForwardPath<'static>> {
    vec![SmtpForwardPath(mailbox("b@localhost"))]
}

fn password() -> SecretString {
    SecretString::from("pencil".to_owned())
}

fn plain() -> Sasl {
    Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: "user".to_owned(),
        passwd: password(),
    })
}

/// Runs AUTH for `sasl` against `replies`.
fn authenticate(sasl: Sasl, replies: &[&[u8]]) -> Result<(), SmtpClientError> {
    let (domain, opts) = (domain(), Default::default());
    let auth = smtp_authenticate(IO, HANDLE, sasl, &domain, &opts);
    replying(auth, replies).map_err(SmtpClientError::from)
}

/// Sends the message to [`to`] against `replies`.
fn send(replies: &[&[u8]]) -> Result<(), SmtpClientError> {
    let opts = SmtpMessageSendOptions::default();
    let (from, to) = (from(), to());
    let send = smtp_message_send(IO, HANDLE, &from, &to, MESSAGE, &opts);
    replying(send, replies)
        .map(drop)
        .map_err(SmtpClientError::from)
}

/// Every command, its result dropped.
fn commands() -> Vec<(&'static str, Command)> {
    let commands: Vec<(&'static str, Command)> = vec![
        ("greeting", |r| {
            let greeting = smtp_greeting_get(IO, HANDLE);
            replying(greeting, r).map(drop).map_err(From::from)
        }),
        ("ehlo", |r| {
            let domain = domain();
            let ehlo = smtp_ehlo(IO, HANDLE, &domain);
            replying(ehlo, r).map(drop).map_err(From::from)
        }),
        ("helo", |r| {
            let domain = SmtpDomain::try_from("localhost").unwrap();
            replying(smtp_helo(IO, HANDLE, &domain), r).map_err(From::from)
        }),
        ("starttls", |r| {
            replying(smtp_start_tls(IO, HANDLE), r).map_err(From::from)
        }),
        ("quit", |r| {
            replying(smtp_quit(IO, HANDLE), r).map_err(From::from)
        }),
        ("authenticate anonymous", |r| {
            let sasl = Sasl::Anonymous(SaslAnonymousCreds { message: None });
            authenticate(sasl, r)
        }),
        ("authenticate login", |r| {
            let sasl = Sasl::Login(SaslLoginCreds {
                username: "user".to_owned(),
                password: password(),
            });
            authenticate(sasl, r)
        }),
        ("authenticate plain", |r| authenticate(plain(), r)),
        ("authenticate oauthbearer", |r| {
            let sasl = Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: "user".to_owned(),
                host: "localhost".to_owned(),
                port: 587,
                token: password(),
            });
            authenticate(sasl, r)
        }),
        ("authenticate xoauth2", |r| {
            let sasl = Sasl::Xoauth2(SaslXoauth2Creds {
                username: "user".to_owned(),
                token: password(),
            });
            authenticate(sasl, r)
        }),
        ("mail", |r| {
            let from = from();
            replying(smtp_mail(IO, HANDLE, &from, &[]), r).map_err(From::from)
        }),
        ("rcpt", |r| {
            let to = to();
            let rcpt = smtp_rcpt(IO, HANDLE, &to[0], &[]);
            replying(rcpt, r).map_err(From::from)
        }),
        ("data", |r| {
            replying(smtp_data(IO, HANDLE, MESSAGE), r).map_err(From::from)
        }),
        ("rset", |r| {
            replying(smtp_rset(IO, HANDLE), r).map_err(From::from)
        }),
        ("noop", |r| {
            replying(smtp_noop(IO, HANDLE), r).map_err(From::from)
        }),
        ("raw", |r| {
            let raw = smtp_raw(IO, HANDLE, "VRFY bob");
            replying(raw, r).map(drop).map_err(From::from)
        }),
        ("message_send", send),
    ];

    #[cfg(feature = "scram")]
    let commands = {
        let mut commands = commands;
        commands.push(("authenticate scram-sha-256", auth_scram_sha256));
        commands
    };

    commands
}

#[cfg(feature = "scram")]
fn auth_scram_sha256(replies: &[&[u8]]) -> Result<(), SmtpClientError> {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    let creds = SaslScramCreds {
        username: "user".to_owned(),
        password: password(),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    authenticate(Sasl::ScramSha256(creds), replies)
}

/// Runs every command against `replies`, naming each that repeats a cause.
fn run_every_command(replies: &[&[u8]]) {
    let mut repeats = Vec::new();

    for (name, command) in commands() {
        let Err(err) = command(replies) else {
            continue;
        };

        if let Some(messages) = repeated_cause(&err) {
            repeats.push(format!("{name}: {messages:?}"));
        }
    }

    assert!(repeats.is_empty(), "{}", repeats.join("\n"));
}

/// The connection resets on the first read, under every command.
#[test]
fn a_failed_read_names_each_cause_once() {
    run_every_command(&[]);
}

/// A read failing under NOOP reads as four links, each its own level.
#[test]
fn a_failed_read_under_a_command_reads_link_by_link() {
    let err = replying(smtp_noop(IO, HANDLE), &[]).unwrap_err();
    let err = SmtpClientError::from(err);

    let expected = [
        "SMTP NOOP failed",
        "SMTP command failed",
        "Network request failed",
        "peer reset",
    ];

    assert_eq!(chain(&err), expected);
}

/// The failed recipient comes first, then its RCPT TO step.
#[test]
fn a_failed_recipient_gives_its_step_as_source() {
    let err = send(&[b"250 OK\r\n"]).unwrap_err();

    let expected = [
        "Recipient <b@localhost>",
        "SMTP RCPT TO failed",
        "SMTP command failed",
        "Network request failed",
        "peer reset",
    ];

    assert_eq!(chain(&err), expected);
}

/// A challenge that is not base64, second for LOGIN, which skips the first.
#[test]
fn an_invalid_challenge_names_each_cause_once() {
    run_every_command(&[b"334 not!base64\r\n", b"501 cancelled\r\n"]);
    run_every_command(&[
        b"334 VXNlcm5hbWU6\r\n",
        b"334 not!base64\r\n",
        b"501 cancelled\r\n",
    ]);
}

/// More challenges than the mechanism answers.
#[test]
fn a_refused_mechanism_names_each_cause_once() {
    run_every_command(&[b"334 \r\n", b"334 \r\n", b"334 \r\n", b"501 cancelled\r\n"]);
}

/// A 421 (RFC 5321 §3.8) loses the connection, whatever the command.
///
/// Another 4xx or a 5xx, read whole, refuses the command and loses nothing.
/// Each command runs alone, then at each step of a send and of a session
/// start.
#[test]
fn a_421_reply_loses_the_connection_whatever_the_command() {
    const READY: &[u8] = b"220 localhost ESMTP\r\n";
    const OK: &[u8] = b"250 ok\r\n";
    const GO: &[u8] = b"354 go\r\n";

    /// Starts a session on its stream, from its greeting.
    fn start(sasl: Option<Sasl>, starttls: bool, r: &[&[u8]]) -> Result<(), SmtpClientError> {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".into(),
            port: 587,
        };
        let opts = SmtpSessionOpenOptions {
            starttls,
            ..Default::default()
        };

        let domain = domain();
        let start = smtp_session_start(IO, HANDLE, &transport, &domain, sasl, &opts);
        replying(start, r).map(drop).map_err(From::from)
    }

    let mut commands: Vec<(&str, &[&[u8]], Command)> = commands()
        .into_iter()
        .filter(|(name, _)| *name != "raw")
        .map(|(name, command)| (name, &[][..], command))
        .collect();

    commands.extend::<[(&str, &[&[u8]], Command); 8]>([
        ("data body", &[GO], |r| {
            replying(smtp_data(IO, HANDLE, MESSAGE), r).map_err(From::from)
        }),
        ("send at rcpt", &[OK], send),
        ("send at data", &[OK, OK], send),
        ("send at body", &[OK, OK, GO], send),
        ("session at greeting", &[], |r| start(None, false, r)),
        ("session at ehlo", &[READY], |r| start(None, false, r)),
        ("session at starttls", &[READY, OK], |r| {
            start(None, true, r)
        }),
        ("session at auth", &[READY, OK], |r| {
            start(Some(plain()), false, r)
        }),
    ]);

    let refusals: [(&[u8], bool); 3] = [
        (b"421 4.3.2 closing\r\n", true),
        (b"450 4.2.0 busy\r\n", false),
        (b"550 5.7.1 no\r\n", false),
    ];

    for (name, accepted, command) in commands {
        for (refusal, lost) in refusals {
            let replies: Vec<&[u8]> = accepted.iter().copied().chain([refusal, OK]).collect();
            let err = command(&replies).unwrap_err();
            let refusal = String::from_utf8_lossy(refusal);

            assert_eq!(
                err.is_connection_lost(),
                lost,
                "{name} answered {refusal:?}: {err:?}"
            );
        }
    }
}

/// The RSET after a refused recipient got no reply: out of step.
#[test]
fn a_send_whose_rset_got_no_reply_loses_the_connection() {
    let steps = [
        Write(b"MAIL FROM:<a@x>\r\n"),
        Read(b"250 OK\r\n"),
        Write(b"RCPT TO:<c@x>\r\n"),
        Read(b"550 no such user\r\n"),
        Write(b"RSET\r\n"),
        Read(b""),
    ];
    let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
    let to = [SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap())];
    let opts = Default::default();

    let send = smtp_message_send(IO, HANDLE, &from, &to, b"\r\nbody\r\n", &opts);
    let err = SmtpClientError::from(script(send, &steps).unwrap_err());

    assert!(err.is_connection_lost(), "{err:?}");
}

/// Every command with no failure of its own, alone then within a send.
///
/// Each is refused with a 550, closed with a 421, then fails on its read;
/// only the 421 and the failed read lose the connection.
#[test]
fn a_failed_command_names_itself_and_says_each_level_once() {
    const COMMANDS: [&str; 7] = [
        "HELO",
        "MAIL FROM",
        "RCPT TO",
        "NOOP",
        "RSET",
        "QUIT",
        "MAIL FROM",
    ];

    let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
    let to = [SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap())];
    let opts = SmtpMessageSendOptions::default();
    let domain = SmtpDomain::try_from("example.com").unwrap();

    let fail = |answer: Step<'static>| {
        let steps = [
            Write(b"HELO example.com\r\n"),
            answer.clone(),
            Write(b"MAIL FROM:<a@x>\r\n"),
            answer.clone(),
            Write(b"RCPT TO:<c@x>\r\n"),
            answer.clone(),
            Write(b"NOOP\r\n"),
            answer.clone(),
            Write(b"RSET\r\n"),
            answer.clone(),
            Write(b"QUIT\r\n"),
            answer.clone(),
            Write(b"MAIL FROM:<a@x>\r\n"),
            answer,
        ];

        let commands = async {
            let error = SmtpClientError::from;

            [
                error(smtp_helo(IO, HANDLE, &domain).await.unwrap_err()),
                error(smtp_mail(IO, HANDLE, &from, &[]).await.unwrap_err()),
                error(smtp_rcpt(IO, HANDLE, &to[0], &[]).await.unwrap_err()),
                error(smtp_noop(IO, HANDLE).await.unwrap_err()),
                error(smtp_rset(IO, HANDLE).await.unwrap_err()),
                error(smtp_quit(IO, HANDLE).await.unwrap_err()),
                SmtpClientError::from(
                    smtp_message_send(IO, HANDLE, &from, &to, b"\r\nbody\r\n", &opts)
                        .await
                        .unwrap_err(),
                ),
            ]
        };

        script(commands, &steps)
    };

    let cases: [(Step<'static>, &[&str], bool); 3] = [
        (Read(b"550 no\r\n"), &[": rejected 550 no"], false),
        (Read(b"421 closing\r\n"), &[": rejected 421 closing"], true),
        (
            Fail(NetError::TimedOut),
            &["", "SMTP command failed", "Network request timed out"],
            true,
        ),
    ];

    for (answer, levels, lost) in cases {
        let levels_of = |command: &str| {
            let mut expected = vec![format!("SMTP {command} failed{}", levels[0])];
            expected.extend(levels[1..].iter().map(ToString::to_string));
            expected
        };

        for (err, command) in fail(answer.clone()).iter().zip(COMMANDS) {
            assert_eq!(chain(err), levels_of(command));
            assert_eq!(err.is_connection_lost(), lost, "{err:?}");
        }

        let mut steps = vec![
            Write(b"MAIL FROM:<a@x>\r\n"),
            Read(b"250 OK\r\n"),
            Write(b"RCPT TO:<c@x>\r\n"),
            answer,
        ];

        if !lost {
            steps.push(Write(b"RSET\r\n"));
            steps.push(Read(b"250 OK\r\n"));
        }

        let send = smtp_message_send(IO, HANDLE, &from, &to, b"\r\nbody\r\n", &opts);
        let err = SmtpClientError::from(script(send, &steps).unwrap_err());

        let mut expected = vec![String::from("Recipient <c@x>")];
        expected.extend(levels_of("RCPT TO"));

        assert_eq!(chain(&err), expected);
        assert_eq!(err.is_connection_lost(), lost, "{err:?}");
    }
}
