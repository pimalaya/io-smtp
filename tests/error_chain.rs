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
    client::{SmtpClient, error::SmtpClientError},
    message::SmtpMessageSendOptions,
    rfc5321::{
        domain::SmtpDomain,
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
};
use secrecy::SecretString;

use crate::scripted::Replies;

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

type Command = fn(&mut Replies) -> Result<(), SmtpClientError>;

/// Every client command, its result dropped.
fn commands() -> Vec<(&'static str, Command)> {
    let commands: Vec<(&'static str, Command)> = vec![
        ("greeting", |c| c.greeting().map(drop)),
        ("ehlo", |c| c.ehlo(domain()).map(drop)),
        ("helo", |c| {
            c.helo(SmtpDomain::try_from("localhost").unwrap())
        }),
        ("starttls", |c| c.starttls().map(drop)),
        ("quit", |c| c.quit()),
        ("authenticate anonymous", |c| {
            let sasl = Sasl::Anonymous(SaslAnonymousCreds { message: None });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("authenticate login", |c| {
            let sasl = Sasl::Login(SaslLoginCreds {
                username: "user".to_owned(),
                password: password(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("authenticate plain", |c| {
            let sasl = Sasl::Plain(SaslPlainCreds {
                authzid: None,
                authcid: "user".to_owned(),
                passwd: password(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("authenticate oauthbearer", |c| {
            let sasl = Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: "user".to_owned(),
                host: "localhost".to_owned(),
                port: 587,
                token: password(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("authenticate xoauth2", |c| {
            let sasl = Sasl::Xoauth2(SaslXoauth2Creds {
                username: "user".to_owned(),
                token: password(),
            });
            c.authenticate(sasl, domain(), Default::default())
        }),
        ("mail", |c| {
            c.mail(SmtpReversePath::SmtpMailbox(mailbox("a@localhost")), vec![])
        }),
        ("rcpt", |c| {
            c.rcpt(SmtpForwardPath(mailbox("b@localhost")), vec![])
        }),
        ("data", |c| c.data(b"Subject: hi\r\n\r\nHello.\r\n")),
        ("rset", |c| c.rset()),
        ("noop", |c| c.noop()),
        ("raw", |c| c.raw(Cow::Borrowed("VRFY bob")).map(drop)),
        ("message_send", |c| {
            c.message_send(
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
fn auth_scram_sha256(client: &mut Replies) -> Result<(), SmtpClientError> {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    let creds = SaslScramCreds {
        username: "user".to_owned(),
        password: password(),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    client.authenticate(Sasl::ScramSha256(creds), domain(), Default::default())
}

/// Runs every command against `replies`, naming each that repeats a cause.
fn run_every_command(replies: &[&'static [u8]]) {
    let mut repeats = Vec::new();

    for (name, command) in commands() {
        let mut client = Replies::new(replies.iter().copied());
        let Err(err) = command(&mut client) else {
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
    let mut client = Replies::new([]);
    let err = client.noop().unwrap_err();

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
    let mut client = Replies::new([&b"250 OK\r\n"[..]]);

    let err = client
        .message_send(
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

/// The session opening fails to connect, through the client's own host.
#[cfg(feature = "std")]
#[test]
fn a_refused_connection_names_each_cause_once() {
    use std::net::TcpListener;

    use io_smtp::client::{connect::SmtpClientConnectOptions, std::SmtpClientStd};
    use url::Url;

    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("smtp://{}", closed.local_addr().unwrap());
    let url = Url::parse(&url).unwrap();
    drop(closed);

    let opts = SmtpClientConnectOptions::default();
    let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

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
        client::{error::SmtpClientError, *},
        rfc4954::authenticate::SmtpAuthenticateOptions,
        rfc5321::{
            domain::SmtpDomain,
            ehlo_domain::SmtpEhloDomain,
            mailbox::SmtpMailbox,
            path::{SmtpForwardPath, SmtpReversePath},
        },
    };

    use crate::scripted::{Scripted, Step, Step::*};

    /// Its options reach the mechanism: the EHLO refreshing them follows.
    #[test]
    fn authenticate_runs_the_mechanism_of_the_credentials() {
        let steps = [
            Write(b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"235 2.7.0 Authentication successful\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 example.com\r\n"),
        ];
        let mut client = Scripted::new(&steps);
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

        client.authenticate(sasl, domain, opts).unwrap();
        client.finish();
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
        let mut client = Scripted::new(&steps);
        let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("a@x").unwrap());
        let to = vec![SmtpForwardPath(SmtpMailbox::try_from("c@x").unwrap())];

        let err = client
            .message_send(from, to, b"\r\nbody\r\n", Default::default())
            .unwrap_err();
        client.finish();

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
            let mut client = Scripted::new(&steps);
            let domain = SmtpDomain::try_from("example.com").unwrap();
            let send = Default::default();

            let errs = [
                client.helo(domain).unwrap_err(),
                client.mail(from(), Vec::new()).unwrap_err(),
                client.rcpt(to(), Vec::new()).unwrap_err(),
                client.noop().unwrap_err(),
                client.rset().unwrap_err(),
                client.quit().unwrap_err(),
                client
                    .message_send(from(), vec![to()], b"\r\nbody\r\n", send)
                    .unwrap_err(),
            ];
            client.finish();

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

            let mut client = Scripted::new(&steps);
            let send = Default::default();
            let err = client
                .message_send(from(), vec![to()], b"\r\nbody\r\n", send)
                .unwrap_err();
            client.finish();

            let mut expected = vec![String::from("Recipient <c@x>")];
            expected.extend(levels_of("RCPT TO"));

            assert_eq!(chain(&err), expected);
            assert_eq!(err.is_connection_lost(), lost, "{err:?}");
        }
    }
}
