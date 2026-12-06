//! How a failed command reads once printed as an error chain, the way an
//! application prints it (anyhow's `Caused by:` list, a JSON `sources`
//! array): each link names its own context, and its cause once, as its
//! source.

#![cfg(feature = "std")]

use core::error::Error;
mod scripted;

use std::borrow::Cow;

use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
use io_smtp::{
    client::{SmtpClient, SmtpClientError, SmtpClientStd},
    message::SmtpMessageSendOptions,
    rfc5321::{SmtpDomain, SmtpEhloDomain, SmtpForwardPath, SmtpMailbox, SmtpReversePath},
};
use secrecy::SecretString;

use crate::scripted::Scripted;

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

/// The chain of `err` when one of its links prints the message of its
/// source.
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

type Command = fn(&mut Scripted) -> Result<(), SmtpClientError>;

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
fn auth_scram_sha256(client: &mut Scripted) -> Result<(), SmtpClientError> {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    let creds = SaslScramCreds {
        username: "user".to_owned(),
        password: password(),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    client.authenticate(Sasl::ScramSha256(creds), domain(), Default::default())
}

/// Runs every command against a stream answering `replies`, and checks
/// the chain of each failure, naming every command that repeats a cause.
fn run_every_command(replies: &[&'static [u8]]) {
    let mut repeats = Vec::new();

    for (name, command) in commands() {
        let mut client = Scripted::new(replies.iter().copied());
        let Err(err) = command(&mut client) else {
            continue;
        };

        if let Some(messages) = repeated_cause(&err) {
            repeats.push(format!("{name}: {messages:?}"));
        }
    }

    assert!(repeats.is_empty(), "{}", repeats.join("\n"));
}

/// The connection resets on the first read: every command fails with
/// the host's error behind its own.
#[test]
fn a_failed_read_names_each_cause_once() {
    run_every_command(&[]);
}

/// A read failing under NOOP reads as four links, each its own level.
#[test]
fn a_failed_read_under_a_command_reads_link_by_link() {
    let mut client = Scripted::new([]);
    let err = client.noop().unwrap_err();

    let expected = [
        "SMTP NOOP failed",
        "SMTP command failed",
        "Network request failed",
        "peer reset",
    ];

    assert_eq!(chain(&err), expected);
}

/// A recipient whose RCPT TO fails names the recipient, the failure of
/// its step coming next as its source.
#[test]
fn a_failed_recipient_gives_its_step_as_source() {
    let mut client = Scripted::new([&b"250 OK\r\n"[..]]);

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

/// The authentication commands get a challenge that is not base64, first
/// or, for LOGIN which ignores its first prompt, second.
#[test]
fn an_invalid_challenge_names_each_cause_once() {
    run_every_command(&[b"334 not!base64\r\n", b"501 cancelled\r\n"]);
    run_every_command(&[
        b"334 VXNlcm5hbWU6\r\n",
        b"334 not!base64\r\n",
        b"501 cancelled\r\n",
    ]);
}

/// The authentication commands get more challenges than their mechanism
/// answers.
#[test]
fn a_refused_mechanism_names_each_cause_once() {
    run_every_command(&[b"334 \r\n", b"334 \r\n", b"334 \r\n", b"501 cancelled\r\n"]);
}

/// The session opening fails to connect, through the client's own host.
#[test]
fn a_refused_connection_names_each_cause_once() {
    use io_smtp::client::SmtpClientStdConnectOptions;

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("smtp://{}", closed.local_addr().unwrap());
    let url = url::Url::parse(&url).unwrap();
    drop(closed);

    let opts = SmtpClientStdConnectOptions::default();
    let err = SmtpClientStd::connect(&url, domain(), opts).unwrap_err();

    if let Some(messages) = repeated_cause(&err) {
        panic!("connect repeats a cause: {messages:?}");
    }
}
