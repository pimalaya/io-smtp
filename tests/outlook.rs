//! # Outlook
//!
//! Live runs against Exchange Online's submission service, ignored by default
//! (pass `--ignored`). It takes STARTTLS on port 587 only, and advertises
//! XOAUTH2 alone of the OAuth mechanisms.
//!
//! `SMTP_MICROSOFT_ACCESS_TOKEN` takes a token minted by hand, with the
//! `https://outlook.office.com/SMTP.Send` scope. Otherwise an app registration
//! trades its secret for an app-only token, so the run needs no human
//! (`SMTP_MICROSOFT_TENANT_ID`, `_CLIENT_ID` and `_CLIENT_SECRET`).
//!
//! The app needs the `SMTP.SendAsApp` permission, its service principal full
//! access to the mailbox `SMTP_MICROSOFT_USER` (default
//! `microsoft@pimalaya.onmicrosoft.com`), and SMTP AUTH on that mailbox.
//!
//! Each run sends one message to the mailbox, left in that inbox (deleting it
//! would need Microsoft Graph): sweep `io-smtp integration test` by hand from
//! time to time.

#![cfg(feature = "std")]

mod common;

use std::{borrow::Cow, env};

use bounded_static::IntoBoundedStatic;
use io_oauth::{client::Oauth20ClientStd, rfc6749::client_credentials::*};
use io_sasl::{mechanism::Sasl, xoauth2::SaslXoauth2Creds};
use io_smtp::{
    client::{SmtpClient, connect::SmtpClientConnectOptions, std::SmtpClientStd},
    message::SmtpMessageSendOptions,
    rfc5321::{
        domain::SmtpDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
    session::SmtpSessionOpenOptions,
};
use pimalaya_stream::tls::Tls;
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::common::run_client;

/// The scope of an app-only token: every permission the app was granted.
const EXCHANGE_SCOPE: &str = "https://outlook.office365.com/.default";

/// The Pimalaya test mailbox.
const DEFAULT_USER: &str = "microsoft@pimalaya.onmicrosoft.com";

/// The client flow over STARTTLS, with XOAUTH2.
#[test]
#[ignore = "requires SMTP_MICROSOFT_ACCESS_TOKEN or app credentials, and --ignored"]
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

    let creds = SaslXoauth2Creds {
        username: user(),
        token: String::from("io-smtp-test-not-a-token").into(),
    };
    let opts = SmtpClientConnectOptions {
        sasl: Some(Sasl::Xoauth2(creds)),
        session: SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let url = Url::parse("smtp://smtp.office365.com:587").unwrap();
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    match SmtpClientStd::connect(&url, domain.into(), opts) {
        Ok(_) => panic!("Exchange accepted a forged token"),
        Err(err) => {
            let err = format!("{err:?}");
            assert!(err.contains("Xoauth2"), "not an XOAUTH2 failure: {err}");
        }
    }
}

/// A whole message through `message_send`, its `Bcc:` header stripped.
#[test]
#[ignore = "requires SMTP_MICROSOFT_ACCESS_TOKEN or app credentials, and --ignored"]
fn oauth_message_send() {
    let _ = env_logger::try_init();

    let user = user();
    let creds = SaslXoauth2Creds {
        username: user.clone(),
        token: token().into(),
    };
    let opts = SmtpClientConnectOptions {
        sasl: Some(Sasl::Xoauth2(creds)),
        session: SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let url = Url::parse("smtp://smtp.office365.com:587").unwrap();
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let (mut client, _) = SmtpClientStd::connect(&url, domain.into(), opts).expect("connect");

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

    client
        .message_send(
            SmtpReversePath::SmtpMailbox(mailbox.clone()),
            vec![SmtpForwardPath(mailbox)],
            message.as_bytes(),
            SmtpMessageSendOptions::default(),
        )
        .expect("send");
    client.quit().expect("QUIT");
}

/// The mailbox the tests send as, and to.
fn user() -> String {
    env::var("SMTP_MICROSOFT_USER").unwrap_or_else(|_| String::from(DEFAULT_USER))
}

/// An access token for the run.
///
/// `SMTP_MICROSOFT_ACCESS_TOKEN` as is, else an app-only token traded for the
/// app's client secret.
fn token() -> String {
    if let Ok(token) = env::var("SMTP_MICROSOFT_ACCESS_TOKEN") {
        return token;
    }

    let var = |name: &str| {
        env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "set SMTP_MICROSOFT_ACCESS_TOKEN, or SMTP_MICROSOFT_TENANT_ID, \
                     SMTP_MICROSOFT_CLIENT_ID and SMTP_MICROSOFT_CLIENT_SECRET to mint one \
                     ({name} is missing)"
                )
            })
    };

    mint_token(
        &var("SMTP_MICROSOFT_TENANT_ID"),
        &var("SMTP_MICROSOFT_CLIENT_ID"),
        var("SMTP_MICROSOFT_CLIENT_SECRET"),
    )
}

/// Trades the app's client secret for an app-only token (RFC 6749 §4.4).
fn mint_token(tenant: &str, client_id: &str, secret: String) -> String {
    let token_uri: Url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
        .parse()
        .expect("the token URI is a valid URL");

    let mut client = Oauth20ClientStd::connect(token_uri, &Tls::default(), client_id)
        .expect("connect to the token endpoint");
    client.client_secret = Some(SecretString::from(secret));

    let params = Oauth20ClientCredentialsRequestParams {
        scope: [Cow::from(EXCHANGE_SCOPE)].into_iter().collect(),
    };

    match client
        .request_client_credentials(params)
        .expect("request the client credentials grant")
    {
        Ok(granted) => granted.access_token.expose_secret().to_owned(),
        Err(err) => panic!("the token endpoint refused the client: {err:?}"),
    }
}
