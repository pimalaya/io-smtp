//! # Outlook
//!
//! Live runs against Exchange Online's submission service, ignored by default
//! (pass `--ignored`). It takes STARTTLS on port 587 only, and advertises
//! XOAUTH2 alone of the OAuth mechanisms.
//!
//! An app registration trades its secret for an app-only token through
//! io-oauth's commands on the same catalogue, so the run needs no human
//! (`SMTP_MICROSOFT_TENANT_ID`, `_CLIENT_ID` and `_CLIENT_SECRET`). The app
//! needs the `SMTP.SendAsApp` permission, its service principal full access
//! to the mailbox `SMTP_MICROSOFT_USER` (default
//! `microsoft@pimalaya.onmicrosoft.com`), and SMTP AUTH on that mailbox.
//!
//! Each run sends one message to the mailbox, left in that inbox (deleting it
//! would need Microsoft Graph): sweep `io-smtp integration test` by hand from
//! time to time.

#![cfg(all(feature = "client", feature = "url"))]

mod common;

use std::{borrow::Cow, env};

use bounded_static::IntoBoundedStatic;
use io_free::run::Run;
use io_net::NetAsk;
use io_oauth::{
    client::{Oauth20Run, Oauth20Session},
    rfc6749::client_credentials::Oauth20ClientCredentialsRequestParams,
};
use io_sasl::{mechanism::Sasl, xoauth2::SaslXoauth2Creds};
use io_smtp::{
    client::SmtpRun,
    message::SmtpMessageSendOptions,
    rfc5321::{
        domain::SmtpDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
    session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
};

use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::common::{app, run_client, view};

/// The scope of an app-only token: every permission the app was granted.
const EXCHANGE_SCOPE: &str = "https://outlook.office365.com/.default";

/// The Pimalaya test mailbox.
const DEFAULT_USER: &str = "microsoft@pimalaya.onmicrosoft.com";

/// The commands flow over STARTTLS, with XOAUTH2.
#[test]
#[ignore = "requires the app credentials and --ignored"]
fn oauth_xoauth2() {
    let user = user();
    let creds = SaslXoauth2Creds {
        username: user.clone(),
        token: token().into(),
    };

    run_client(
        "smtp://smtp.office365.com:587",
        Some(Sasl::Xoauth2(creds)),
        &user,
        true,
    );
}

/// A refused token fails as the XOAUTH2 step, not as a hang or a parse error.
#[test]
#[ignore = "requires network access and --ignored"]
fn oauth_xoauth2_rejected() {
    let _ = env_logger::try_init();
    let view = view();
    let mut app = app(&view);

    let creds = SaslXoauth2Creds {
        username: user(),
        token: String::from("io-smtp-test-not-a-token").into(),
    };
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let sasl = Some(Sasl::Xoauth2(creds));

    match app.smtp_session_open(&office365(), domain.into(), sasl, &starttls()) {
        Ok(_) => panic!("Exchange accepted a forged token"),
        Err(err) => {
            let err = format!("{err:?}");
            assert!(err.contains("Xoauth2"), "not an XOAUTH2 failure: {err}");
        }
    }
}

/// A whole message through `smtp_message_send`, its `Bcc:` header stripped.
#[test]
#[ignore = "requires the app credentials and --ignored"]
fn oauth_message_send() {
    let _ = env_logger::try_init();
    let view = view();
    let mut app = app(&view);

    let user = user();
    let creds = SaslXoauth2Creds {
        username: user.clone(),
        token: token().into(),
    };
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let sasl = Some(Sasl::Xoauth2(creds));

    let (mut session, _) = app
        .smtp_session_open(&office365(), domain.into(), sasl, &starttls())
        .expect("open session");

    let mailbox = SmtpMailbox::try_from(user.as_str())
        .expect("the mailbox is an address")
        .into_static();

    let message = [
        &format!("From: io-smtp test <{user}>"),
        &format!("To: io-smtp test <{user}>"),
        &format!("Bcc: io-smtp test <{user}>"),
        "Subject: io-smtp integration test",
        "Date: Thu, 01 Jan 2026 00:00:00 +0000",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "This is an automated test email from io-smtp integration tests.",
        "",
    ]
    .join("\r\n");

    app.smtp_message_send(
        &mut session,
        SmtpReversePath::SmtpMailbox(mailbox.clone()),
        vec![SmtpForwardPath(mailbox)],
        message.as_bytes(),
        SmtpMessageSendOptions::default(),
    )
    .expect("send");
    app.smtp_quit(&mut session).expect("QUIT");
    app.run(|io| io.close(session.handle)).expect("close");
}

/// Exchange Online's submission port.
fn office365() -> SmtpSessionTransport {
    SmtpSessionTransport::Tcp {
        host: String::from("smtp.office365.com"),
        port: 587,
    }
}

/// The session options of port 587.
fn starttls() -> SmtpSessionOpenOptions {
    SmtpSessionOpenOptions {
        starttls: true,
        ..Default::default()
    }
}

/// The mailbox the tests send as, and to.
fn user() -> String {
    env::var("SMTP_MICROSOFT_USER").unwrap_or_else(|_| String::from(DEFAULT_USER))
}

/// An app-only token traded for the app's client secret.
fn token() -> String {
    let var = |name: &str| {
        env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "set SMTP_MICROSOFT_TENANT_ID, SMTP_MICROSOFT_CLIENT_ID and \
                     SMTP_MICROSOFT_CLIENT_SECRET ({name} is missing)"
                )
            })
    };

    mint_token(
        &var("SMTP_MICROSOFT_TENANT_ID"),
        &var("SMTP_MICROSOFT_CLIENT_ID"),
        var("SMTP_MICROSOFT_CLIENT_SECRET"),
    )
}

/// Trades the app's client secret for an app-only token (RFC 6749 §4.4), on
/// a catalogue of its own.
fn mint_token(tenant: &str, client_id: &str, secret: String) -> String {
    let token_uri: Url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
        .parse()
        .expect("the token URI is a valid URL");

    let view = view();
    let mut app = app(&view);
    let mut session = Oauth20Session::new(token_uri, client_id);
    session.client_secret = Some(SecretString::from(secret));

    let params = Oauth20ClientCredentialsRequestParams {
        scope: [Cow::from(EXCHANGE_SCOPE)].into_iter().collect(),
    };

    let response = app
        .oauth20_client_credentials_request(&mut session, params)
        .expect("request the client credentials grant");

    match response {
        Ok(granted) => granted.access_token.expose_secret().to_owned(),
        Err(err) => panic!("the token endpoint refused the client: {err:?}"),
    }
}
