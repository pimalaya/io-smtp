//! # Error chains
//!
//! How a failed command reads as a chain, the way an application prints it
//! (anyhow's `Caused by:`, a JSON `sources` array): each link names its own
//! context, and its cause once, as its source.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use core::error::Error;

use std::borrow::Cow;

use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
use io_smtp::{
    client::{SmtpRun, SmtpSession, error::SmtpClientError},
    message::SmtpMessageSendOptions,
    rfc5321::{
        domain::SmtpDomain,
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
};
use secrecy::SecretString;

use crate::{replying::App, scripted::HANDLE};

mod replying {
    io_free::app! {
        net: crate::scripted::replies;
        random: crate::scripted::random;
    }
}

mod scripting {
    io_free::app! {
        net: crate::scripted::net;
        random: crate::scripted::random;
    }
}

/// A catalogue answering each read with the next of `replies`.
fn replying<'a>(replies: impl IntoIterator<Item = &'a [u8]>) -> App<'static> {
    let mut app = App::new(&());
    app.modules.net.reply(replies);
    app
}

/// A fresh session on [`HANDLE`].
fn session() -> SmtpSession {
    SmtpSession {
        handle: HANDLE,
        lost: false,
    }
}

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

fn password() -> SecretString {
    SecretString::from("pencil".to_owned())
}

type Command = fn(&mut App<'static>, &mut SmtpSession) -> Result<(), SmtpClientError>;

/// Every command, its result dropped.
fn commands() -> Vec<(&'static str, Command)> {
    let commands: Vec<(&'static str, Command)> = vec![
        ("greeting", |a, s| a.smtp_greeting_get(s).map(drop)),
        ("ehlo", |a, s| a.smtp_ehlo(s, domain()).map(drop)),
        ("helo", |a, s| {
            a.smtp_helo(s, SmtpDomain::try_from("localhost").unwrap())
        }),
        ("starttls", |a, s| a.smtp_start_tls(s)),
        ("quit", |a, s| a.smtp_quit(s)),
        ("authenticate anonymous", |a, s| {
            let sasl = Sasl::Anonymous(SaslAnonymousCreds { message: None });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("authenticate login", |a, s| {
            let sasl = Sasl::Login(SaslLoginCreds {
                username: "user".to_owned(),
                password: password(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("authenticate plain", |a, s| {
            let sasl = Sasl::Plain(SaslPlainCreds {
                authzid: None,
                authcid: "user".to_owned(),
                passwd: password(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("authenticate oauthbearer", |a, s| {
            let sasl = Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: "user".to_owned(),
                host: "localhost".to_owned(),
                port: 587,
                token: password(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("authenticate xoauth2", |a, s| {
            let sasl = Sasl::Xoauth2(SaslXoauth2Creds {
                username: "user".to_owned(),
                token: password(),
            });
            a.smtp_authenticate(s, sasl, domain(), Default::default())
        }),
        ("mail", |a, s| {
            let from = SmtpReversePath::SmtpMailbox(mailbox("a@localhost"));
            a.smtp_mail(s, from, vec![])
        }),
        ("rcpt", |a, s| {
            a.smtp_rcpt(s, SmtpForwardPath(mailbox("b@localhost")), vec![])
        }),
        ("data", |a, s| {
            a.smtp_data(s, b"Subject: hi\r\n\r\nHello.\r\n")
        }),
        ("rset", |a, s| a.smtp_rset(s)),
        ("noop", |a, s| a.smtp_noop(s)),
        ("raw", |a, s| {
            a.smtp_raw(s, Cow::Borrowed("VRFY bob")).map(drop)
        }),
        ("message_send", |a, s| {
            a.smtp_message_send(
                s,
                SmtpReversePath::SmtpMailbox(mailbox("a@localhost")),
                vec![SmtpForwardPath(mailbox("b@localhost"))],
                b"Subject: hi\r\n\r\nHello.\r\n",
                SmtpMessageSendOptions::default(),
            )
            .map(drop)
        }),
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
fn auth_scram_sha256(
    app: &mut App<'static>,
    session: &mut SmtpSession,
) -> Result<(), SmtpClientError> {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    let creds = SaslScramCreds {
        username: "user".to_owned(),
        password: password(),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    app.smtp_authenticate(
        session,
        Sasl::ScramSha256(creds),
        domain(),
        Default::default(),
    )
}

/// Runs every command against `replies`, naming each that repeats a cause.
fn run_every_command(replies: &[&'static [u8]]) {
    let mut repeats = Vec::new();

    for (name, command) in commands() {
        let mut app = replying(replies.iter().copied());
        let Err(err) = command(&mut app, &mut session()) else {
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
    let mut app = replying([]);
    let err = app.smtp_noop(&mut session()).unwrap_err();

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
    let mut app = replying([&b"250 OK\r\n"[..]]);

    let err = app
        .smtp_message_send(
            &mut session(),
            SmtpReversePath::SmtpMailbox(mailbox("a@localhost")),
            vec![SmtpForwardPath(mailbox("b@localhost"))],
            b"Subject: hi\r\n\r\nHello.\r\n",
            SmtpMessageSendOptions::default(),
        )
        .unwrap_err();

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

/// The session opening fails to connect, the net module refusing it.
#[test]
fn a_refused_connection_names_each_cause_once() {
    use io_smtp::session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport};

    let mut app = replying([]);
    let transport = SmtpSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 25,
    };
    let opts = SmtpSessionOpenOptions::default();
    let err = app
        .smtp_session_open(&transport, domain(), None, &opts)
        .unwrap_err();

    if let Some(messages) = repeated_cause(&err) {
        panic!("connect repeats a cause: {messages:?}");
    }
}

mod client {
    use core::error::Error;

    use alloc::{
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::net::NetError;
    use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
    use io_smtp::{
        client::{SmtpRun, error::SmtpClientError},
        rfc4954::authenticate::SmtpAuthenticateOptions,
        rfc5321::{
            domain::SmtpDomain,
            ehlo_domain::SmtpEhloDomain,
            mailbox::SmtpMailbox,
            path::{SmtpForwardPath, SmtpReversePath},
        },
    };

    use crate::{
        scripted::{Script, Step, Step::*},
        scripting::App,
        session,
    };

    /// A catalogue answering `steps` in order.
    fn scripting(steps: &[Step<'static>]) -> App<'static> {
        let mut app = App::new(&());
        app.modules.net.script = Script::new(steps);
        app
    }

    /// Its options reach the mechanism: the EHLO refreshing them follows.
    #[test]
    fn authenticate_runs_the_mechanism_of_the_credentials() {
        let mut app = scripting(&[
            Write(b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"235 2.7.0 Authentication successful\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 example.com\r\n"),
        ]);
        let sasl = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("secret").into(),
        });
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let opts = SmtpAuthenticateOptions {
            ensure_capabilities: true,
            ..Default::default()
        };

        app.smtp_authenticate(&mut session(), sasl, domain, opts)
            .unwrap();
        app.modules.net.script.done();
    }

    /// The RSET after a refused recipient got no reply: out of step.
    #[test]
    fn a_send_whose_rset_got_no_reply_loses_the_connection() {
        let mut app = scripting(&[
            Write(b"MAIL FROM:<a@x>\r\n"),
            Read(b"250 OK\r\n"),
            Write(b"RCPT TO:<c@x>\r\n"),
            Read(b"550 no such user\r\n"),
            Write(b"RSET\r\n"),
            Read(b""),
        ]);
        let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
        let to = vec![SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap())];
        let mut session = session();

        let err = app
            .smtp_message_send(&mut session, from, to, b"\r\nbody\r\n", Default::default())
            .unwrap_err();
        app.modules.net.script.done();

        assert!(err.is_connection_lost(), "{err:?}");
        assert!(session.lost);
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

        let from = || SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
        let to = || SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap());

        let chain = |err: &SmtpClientError| {
            let mut chain = Vec::new();
            let mut level: Option<&dyn Error> = Some(err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            chain
        };

        let fail = |answer: Step<'static>| {
            let mut app = scripting(&[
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
            ]);
            let domain = SmtpDomain::try_from("example.com").unwrap();
            let send = Default::default();

            let errs = [
                app.smtp_helo(&mut session(), domain).unwrap_err(),
                app.smtp_mail(&mut session(), from(), Vec::new())
                    .unwrap_err(),
                app.smtp_rcpt(&mut session(), to(), Vec::new()).unwrap_err(),
                app.smtp_noop(&mut session()).unwrap_err(),
                app.smtp_rset(&mut session()).unwrap_err(),
                app.smtp_quit(&mut session()).unwrap_err(),
                app.smtp_message_send(&mut session(), from(), vec![to()], b"\r\nbody\r\n", send)
                    .unwrap_err(),
            ];
            app.modules.net.script.done();

            errs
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

            let mut app = scripting(&steps);
            let send = Default::default();
            let err = app
                .smtp_message_send(&mut session(), from(), vec![to()], b"\r\nbody\r\n", send)
                .unwrap_err();
            app.modules.net.script.done();

            let mut expected = vec![String::from("Recipient <c@x>")];
            expected.extend(levels_of("RCPT TO"));

            assert_eq!(chain(&err), expected);
            assert_eq!(err.is_connection_lost(), lost, "{err:?}");
        }
    }
}
