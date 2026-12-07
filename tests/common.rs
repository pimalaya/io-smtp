//! Shared helpers for provider integration tests.
//!
//! Each test pumps the raw coroutines against a live SMTP server using
//! blocking std I/O, or goes through [`SmtpClientStd`].
//!
//! The helpers open sockets through pimalaya-stream, which the std
//! feature pulls; its TLS provider comes from the dev-dependency.

#![allow(dead_code)]
#![cfg(feature = "std")]

use std::{
    io::{Read, Write},
    pin::pin,
};

use bounded_static::IntoBoundedStatic;
use io_free::{buffer::*, io::*, net::*, pump::*};
use io_sasl::mechanism::Sasl;
use io_smtp::{
    client::{SmtpClient, connect::SmtpClientConnectOptions, std::SmtpClientStd},
    coroutine::*,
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
    session::SmtpSessionOpenOptions,
};
use pimalaya_stream::{
    stream::{Stream, TcpConnectOptions, TlsConnectOptions},
    tls::Tls,
};
use secrecy::SecretString;
use url::Url;

/// The stream every raw coroutine runs on.
const HANDLE: Handle = Handle(0);

/// Auth mechanism to use for a test run.
pub enum Auth {
    None,
    Plain { username: String, password: String },
    Login { username: String, password: String },
}

/// A shared end-to-end SMTP test flow.
///
/// Connects via SMTP (TCP) and exercises the following sequence:
///
/// ```text
/// GREETING -> HELO -> EHLO -> AUTH -> NOOP
///   -> MAIL FROM -> RCPT TO -> RSET   (aborted transaction)
///   -> MAIL FROM -> RCPT TO -> DATA   (actual send, with the SIZE and
///                                      DSN parameters when advertised)
///   -> QUIT
/// ```
pub fn run_smtp(host: &str, auth: Auth, email: &str) {
    let _ = env_logger::try_init();
    let opts = TcpConnectOptions::default();
    let stream = Stream::connect_tcp(host, 25, opts).expect("TCP connect");
    run(stream, auth, email)
}

/// A shared end-to-end SMTP test flow.
///
/// Connects via SMTPS (direct TLS) and exercises the following sequence:
///
/// ```text
/// GREETING -> HELO -> EHLO -> AUTH -> NOOP
///   -> MAIL FROM -> RCPT TO -> RSET   (aborted transaction)
///   -> MAIL FROM -> RCPT TO -> DATA   (actual send, with the SIZE and
///                                      DSN parameters when advertised)
///   -> QUIT
/// ```
pub fn run_smtps(host: &str, port: u16, auth: Auth, email: &str) {
    let _ = env_logger::try_init();
    let opts = TlsConnectOptions {
        tls: Tls::default(),
        ..Default::default()
    };
    let stream = Stream::connect_tls(host, port, opts).expect("TLS connect");
    run(stream, auth, email)
}

/// Pumps one coroutine to completion against `stream`, its reads going
/// to `buffer`, which outlives it so that no byte read is lost between
/// two commands.
fn drive<S: Read + Write, F: Future>(
    stream: &mut S,
    buffer: &mut ReadBuffer,
    coroutine: F,
) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Read((handle, _))) => {
                    let spare = answer.spare(handle).expect("read buffer");
                    let n = stream.read(spare).expect("read");
                    answer.filled(handle, n);
                }
                SmtpYield::Net(NetYield::Write((_, pieces))) => {
                    stream.write_all(&pieces).expect("write");
                    stream.flush().expect("flush");

                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                }
                _ => panic!("unexpected transport request"),
            },
            PumpState::Complete(output) => break output,
        }
    }
}

fn run(mut stream: impl Read + Write, auth: Auth, email: &str) {
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let ehlo_domain: SmtpEhloDomain<'static> = domain.clone().into();

    let io = Io::<Smtp>::new();
    let mut buf = ReadBuffer::new(4096, 2 * SMTP_MAX_REPLY_LEN);

    drive(&mut stream, &mut buf, smtp_greeting_get(io, HANDLE))
        .unwrap_or_else(|err| panic!("GREETING: {err}"));

    drive(&mut stream, &mut buf, smtp_helo(io, HANDLE, &domain))
        .unwrap_or_else(|err| panic!("HELO: {err}"));

    drive(&mut stream, &mut buf, smtp_ehlo(io, HANDLE, &ehlo_domain))
        .unwrap_or_else(|err| panic!("EHLO: {err}"));

    match auth {
        Auth::None => {}
        Auth::Plain { username, password } => {
            let password = SecretString::from(password);
            let opts = SmtpAuthPlainOptions::default();
            let coroutine =
                smtp_auth_plain(io, HANDLE, None, &username, &password, &ehlo_domain, &opts);
            drive(&mut stream, &mut buf, coroutine)
                .unwrap_or_else(|err| panic!("AUTH PLAIN: {err}"));
        }
        Auth::Login { username, password } => {
            let password = SecretString::from(password);
            let opts = SmtpAuthLoginOptions::default();
            let coroutine = smtp_auth_login(io, HANDLE, &username, &password, &ehlo_domain, &opts);
            drive(&mut stream, &mut buf, coroutine)
                .unwrap_or_else(|err| panic!("AUTH LOGIN: {err}"));
        }
    }

    drive(&mut stream, &mut buf, smtp_noop(io, HANDLE)).unwrap_or_else(|err| panic!("NOOP: {err}"));

    let mailbox = SmtpMailbox::try_from(email).unwrap();

    let reverse_path = SmtpReversePath::SmtpMailbox(mailbox.clone());
    let forward_path = SmtpForwardPath(mailbox);

    drive(
        &mut stream,
        &mut buf,
        smtp_mail(io, HANDLE, &reverse_path, &[]),
    )
    .unwrap_or_else(|err| panic!("MAIL FROM (aborted): {err}"));

    drive(
        &mut stream,
        &mut buf,
        smtp_rcpt(io, HANDLE, &forward_path, &[]),
    )
    .unwrap_or_else(|err| panic!("RCPT TO (aborted): {err}"));

    drive(&mut stream, &mut buf, smtp_rset(io, HANDLE)).unwrap_or_else(|err| panic!("RSET: {err}"));

    let eml = [
        &format!("From: io-smtp test <{email}>"),
        &format!("To: io-smtp test <{email}>"),
        "Subject: io-smtp integration test",
        "Date: Thu, 01 Jan 2026 00:00:00 +0000",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "This is an automated test email from io-smtp integration tests.",
    ]
    .join("\r\n");

    let forward_paths = [forward_path];
    let options = SmtpMessageSendOptions::default();
    let send = smtp_message_send(
        io,
        HANDLE,
        &reverse_path,
        &forward_paths,
        eml.as_bytes(),
        &options,
    );
    let refused =
        drive(&mut stream, &mut buf, send).unwrap_or_else(|err| panic!("send message: {err}"));
    assert_eq!(refused, [], "refused recipients");

    drive(&mut stream, &mut buf, smtp_quit(io, HANDLE)).unwrap_or_else(|err| panic!("QUIT: {err}"));
}

/// A shared end-to-end flow over [`SmtpClientStd`], the client layer
/// consumers use.
///
/// [`SmtpClientStd::connect`] opens the session (implicit TLS or
/// STARTTLS, greeting, EHLO, SASL when given), then:
///
/// ```text
/// NOOP -> RAW (NOOP)
///   -> MAIL FROM -> RCPT TO -> RSET   (aborted transaction)
///   -> MAIL FROM -> RCPT TO -> DATA   (actual send, with the SIZE and
///                                      DSN parameters when advertised)
///   -> QUIT
/// ```
pub fn run_client(url: &str, sasl: Option<Sasl>, email: &str, starttls: bool) {
    let _ = env_logger::try_init();
    let url = Url::parse(url).expect("parse SMTP URL");
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();

    let opts = SmtpClientConnectOptions {
        sasl,
        session: SmtpSessionOpenOptions {
            starttls,
            ..Default::default()
        },
        ..Default::default()
    };
    let (mut client, capabilities) =
        SmtpClientStd::connect(&url, domain.into(), opts).expect("connect");
    assert!(!capabilities.is_empty(), "no capability after connect");

    client.noop().expect("NOOP");
    let reply = client.raw("NOOP".into()).expect("RAW");
    assert!(reply.starts_with("250"), "RAW NOOP answered {reply}");

    let mailbox = SmtpMailbox::try_from(email).unwrap().into_static();
    let reverse_path = SmtpReversePath::SmtpMailbox(mailbox.clone());
    let forward_path = SmtpForwardPath(mailbox);

    client
        .mail(reverse_path.clone(), Vec::new())
        .expect("MAIL FROM (aborted)");
    client
        .rcpt(forward_path.clone(), Vec::new())
        .expect("RCPT TO (aborted)");
    client.rset().expect("RSET");

    let eml = [
        &format!("From: io-smtp test <{email}>"),
        &format!("To: io-smtp test <{email}>"),
        "Subject: io-smtp integration test",
        "Date: Thu, 01 Jan 2026 00:00:00 +0000",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "This is an automated test email from io-smtp integration tests.",
    ]
    .join("\r\n");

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

    client
        .mail(reverse_path, mail_parameters)
        .expect("MAIL FROM");
    client.rcpt(forward_path, rcpt_parameters).expect("RCPT TO");
    client.data(eml.as_bytes()).expect("DATA");

    client.quit().expect("QUIT");
}
