//! # Live flows
//!
//! The flows the live suites share, on an `app!` catalogue over
//! io-free-hosts' blocking net module: the raw coroutines run one by one,
//! or the commands of `SmtpRun` end to end.

#![allow(dead_code)]
#![cfg(all(feature = "client", feature = "url"))]

use std::{sync::Arc, time::Duration};

use bounded_static::IntoBoundedStatic;
use io_free::{
    buffer::ReadBuffers,
    net::{
        Handle,
        connect::{NetEndpoint, NetProfile},
    },
    run::Run,
};
use io_free_hosts::net::view::NetView;
use io_sasl::mechanism::Sasl;
use io_smtp::{
    client::SmtpRun,
    message::{SmtpMessageSendOptions, smtp_message_send},
    rfc1870::size::SmtpSizeCapability,
    rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet},
    rfc4954::capability::SmtpAuthCapability,
    rfc5321::{
        domain::SmtpDomain,
        ehlo::smtp_ehlo,
        ehlo_domain::SmtpEhloDomain,
        greeting::smtp_greeting_get,
        helo::smtp_helo,
        mail::smtp_mail,
        mailbox::SmtpMailbox,
        noop::smtp_noop,
        parameter::SmtpParameter,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::smtp_quit,
        rcpt::smtp_rcpt,
        rset::smtp_rset,
    },
    sasl::{
        auth_login::{SmtpAuthLoginOptions, smtp_auth_login},
        auth_plain::{SmtpAuthPlainOptions, smtp_auth_plain},
    },
    send::SMTP_MAX_REPLY_LEN,
    session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
};
use secrecy::SecretString;
use url::Url;

/// The catalogue of the live suites, the clock for the token exchanges.
mod live {
    io_free::app! {
        net: io_free_hosts::net::std;
        env: io_free_hosts::env::std;
        random: io_free_hosts::random;
        time: io_free_hosts::time::std;
    }
}

/// The mechanism of a test run.
pub enum Auth {
    None,
    Plain { username: String, password: String },
    Login { username: String, password: String },
}

/// The configuration of a run: the net view alone, shared with the net
/// module.
pub struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

/// The network settings of a run: the default TLS and the system's proxy,
/// each socket operation bounded by a minute.
pub fn view() -> Config {
    let deadline = Some(Duration::from_secs(60));

    Config(Arc::new(NetView {
        connect_timeout: deadline,
        read_timeout: deadline,
        write_timeout: deadline,
        ..Default::default()
    }))
}

/// A catalogue on `view`, its read buffers bounded at twice the longest
/// reply, so a reply too long fails in its coroutine first.
pub fn app(view: &Config) -> live::App<'static> {
    let mut app = live::App::new(view);
    app.buffers = ReadBuffers::new(4096, 2 * SMTP_MAX_REPLY_LEN);
    app
}

/// The raw flow over SMTP, on port 25.
pub fn run_smtp(host: &str, auth: Auth, email: &str) {
    let endpoint = NetEndpoint::Tcp {
        host: host.to_owned(),
        port: 25,
    };

    run(endpoint, auth, email)
}

/// The raw flow over SMTPS (implicit TLS).
pub fn run_smtps(host: &str, port: u16, auth: Auth, email: &str) {
    let endpoint = NetEndpoint::Tls {
        host: host.to_owned(),
        port,
        alpn: Vec::new(),
    };

    run(endpoint, auth, email)
}

/// The raw flow, each step through its own coroutine, on one catalogue.
///
/// Greeting, HELO, EHLO, AUTH, NOOP, an aborted transaction, a message, QUIT.
fn run(endpoint: NetEndpoint, auth: Auth, email: &str) {
    let _ = env_logger::try_init();
    let view = view();
    let mut app = app(&view);

    let profile = NetProfile::default();
    let handle: Handle = app
        .run(|io| io.connect(endpoint, profile))
        .expect("connect");

    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let ehlo_domain: SmtpEhloDomain<'static> = domain.clone().into();

    app.run(|io| smtp_greeting_get(io, handle))
        .unwrap_or_else(|err| panic!("GREETING: {err}"));

    app.run(|io| smtp_helo(io, handle, &domain))
        .unwrap_or_else(|err| panic!("HELO: {err}"));

    app.run(|io| smtp_ehlo(io, handle, &ehlo_domain))
        .unwrap_or_else(|err| panic!("EHLO: {err}"));

    match auth {
        Auth::None => {}
        Auth::Plain { username, password } => {
            let password = SecretString::from(password);
            let opts = SmtpAuthPlainOptions::default();
            app.run(|io| {
                smtp_auth_plain(io, handle, None, &username, &password, &ehlo_domain, &opts)
            })
            .unwrap_or_else(|err| panic!("AUTH PLAIN: {err}"));
        }
        Auth::Login { username, password } => {
            let password = SecretString::from(password);
            let opts = SmtpAuthLoginOptions::default();
            app.run(|io| smtp_auth_login(io, handle, &username, &password, &ehlo_domain, &opts))
                .unwrap_or_else(|err| panic!("AUTH LOGIN: {err}"));
        }
    }

    app.run(|io| smtp_noop(io, handle))
        .unwrap_or_else(|err| panic!("NOOP: {err}"));

    let mailbox = SmtpMailbox::try_from(email).unwrap();

    let reverse_path = SmtpReversePath::SmtpMailbox(mailbox.clone());
    let forward_path = SmtpForwardPath(mailbox);

    app.run(|io| smtp_mail(io, handle, &reverse_path, &[]))
        .unwrap_or_else(|err| panic!("MAIL FROM (aborted): {err}"));

    app.run(|io| smtp_rcpt(io, handle, &forward_path, &[]))
        .unwrap_or_else(|err| panic!("RCPT TO (aborted): {err}"));

    app.run(|io| smtp_rset(io, handle))
        .unwrap_or_else(|err| panic!("RSET: {err}"));

    let eml = message(email);
    let forward_paths = [forward_path];
    let options = SmtpMessageSendOptions::default();
    let refused = app
        .run(|io| {
            smtp_message_send(
                io,
                handle,
                &reverse_path,
                &forward_paths,
                eml.as_bytes(),
                &options,
            )
        })
        .unwrap_or_else(|err| panic!("send message: {err}"));
    assert_eq!(refused, [], "refused recipients");

    app.run(|io| smtp_quit(io, handle))
        .unwrap_or_else(|err| panic!("QUIT: {err}"));

    app.close(handle).expect("close");
}

/// The flow over the commands of `SmtpRun`, as applications send.
///
/// After the session opens: NOOP, a raw NOOP, an aborted transaction, a
/// message with SIZE and DSN when advertised, QUIT.
pub fn run_client(url: &str, sasl: Option<Sasl>, email: &str, starttls: bool) {
    let _ = env_logger::try_init();
    let view = view();
    let mut app = app(&view);

    let url = Url::parse(url).expect("parse SMTP URL");
    let transport = SmtpSessionTransport::from_url(&url).expect("SMTP URL");
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let opts = SmtpSessionOpenOptions {
        starttls,
        ..Default::default()
    };

    let (mut session, data) = app
        .smtp_session_open(&transport, domain.into(), sasl, &opts)
        .expect("open session");
    let capabilities = data.capabilities;
    assert!(!capabilities.is_empty(), "no capability after connect");

    app.smtp_noop(&mut session).expect("NOOP");
    let reply = app.smtp_raw(&mut session, "NOOP".into()).expect("RAW");
    assert!(reply.starts_with("250"), "RAW NOOP answered {reply}");

    let mailbox = SmtpMailbox::try_from(email).unwrap().into_static();
    let reverse_path = SmtpReversePath::SmtpMailbox(mailbox.clone());
    let forward_path = SmtpForwardPath(mailbox);

    app.smtp_mail(&mut session, reverse_path.clone(), Vec::new())
        .expect("MAIL FROM (aborted)");
    app.smtp_rcpt(&mut session, forward_path.clone(), Vec::new())
        .expect("RCPT TO (aborted)");
    app.smtp_rset(&mut session).expect("RSET");

    let eml = message(email);

    let advertised = |keyword: &str| {
        capabilities.iter().find(|line| {
            line.split_ascii_whitespace()
                .next()
                .is_some_and(|key| key.eq_ignore_ascii_case(keyword))
        })
    };

    let mut mail_parameters = Vec::new();
    let mut rcpt_parameters = Vec::new();

    if let Some(line) = advertised("SIZE") {
        let max = SmtpSizeCapability::parse(line).expect("parse SIZE capability");
        assert!(max.0 == 0 || max.0 >= eml.len() as u64, "message over SIZE");

        let size = eml.len().to_string();
        let size = SmtpParameter::new("SIZE", Some(&size)).unwrap();
        mail_parameters.push(size.into_static());
    }

    if advertised("DSN").is_some() {
        mail_parameters.push(SmtpDsnRet::Hdrs.into_parameter());
        mail_parameters.push(SmtpParameter::envid("io-smtp-test").unwrap());
        rcpt_parameters.push(SmtpDsnNotify::NEVER.into_parameter());
        rcpt_parameters.push(SmtpParameter::orcpt_rfc822(email).unwrap());
    }

    if let Some(line) = advertised("AUTH") {
        let auth = SmtpAuthCapability::parse(line).expect("parse AUTH capability");
        assert!(auth.mechanisms().next().is_some(), "empty AUTH line");
    }

    app.smtp_mail(&mut session, reverse_path, mail_parameters)
        .expect("MAIL FROM");
    app.smtp_rcpt(&mut session, forward_path, rcpt_parameters)
        .expect("RCPT TO");
    app.smtp_data(&mut session, eml.as_bytes()).expect("DATA");

    app.smtp_quit(&mut session).expect("QUIT");
    app.close(session.handle).expect("close");
}

/// The test message, from and to `email`.
fn message(email: &str) -> String {
    [
        &format!("From: io-smtp test <{email}>"),
        &format!("To: io-smtp test <{email}>"),
        "Subject: io-smtp integration test",
        "Date: Thu, 01 Jan 2026 00:00:00 +0000",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "This is an automated test email from io-smtp integration tests.",
    ]
    .join("\r\n")
}
