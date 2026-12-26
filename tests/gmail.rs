//! # Gmail
//!
//! Live runs against Gmail's submission service, ignored by default (pass
//! `--ignored`). `gmail` sends as a personal account, with `GMAIL_EMAIL` and
//! `GMAIL_APP_PASSWORD`.
//!
//! The `oauth` tests use XOAUTH2 and OAUTHBEARER as the subject
//! `SMTP_GOOGLE_SERVICE_ACCOUNT_SUBJECT` (default `google@pimalaya.org`), with
//! a token minted by a delegated service account key, inline as CI gives it
//! (`SMTP_GOOGLE_SERVICE_ACCOUNT_KEY`) or at a path (`_KEY_FILE`), through
//! io-oauth's commands on the same catalogue.
//!
//! Each run sends one message to the sender, left in that inbox (deleting it
//! would need the Gmail API): sweep `subject:"io-smtp integration test"` by
//! hand from time to time. [`oauth_xoauth2_rejected`] needs no credentials.

#![cfg(all(feature = "client", feature = "url"))]

mod common;

use std::{borrow::Cow, env, fs, time::Duration};

use io_oauth::{
    client::{Oauth20Run, Oauth20Session},
    rfc7523::{
        assertion::{Oauth20JwtBearerClaims, Oauth20JwtBearerKey},
        auth_grant::Oauth20JwtBearerGrantRequestParams,
    },
};
use io_sasl::{
    mechanism::Sasl, rfc7628::oauthbearer::SaslOauthbearerCreds, xoauth2::SaslXoauth2Creds,
};
use io_smtp::{
    client::{SmtpRun, error::SmtpClientError},
    rfc5321::domain::SmtpDomain,
    sasl::auth_xoauth2::SmtpAuthXoauth2Error,
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, transport::SmtpSessionTransport,
    },
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use url::Url;

use crate::common::{Auth, app, run_client, run_smtps, view};

const GMAIL_SCOPE: &str = "https://mail.google.com/";
const DEFAULT_SUBJECT: &str = "google@pimalaya.org";

/// The raw flow, with an app password.
#[test]
#[ignore = "requires GMAIL_{EMAIL,APP_PASSWORD} env vars and --ignored"]
fn gmail() {
    let email = env::var("GMAIL_EMAIL").expect("GMAIL_EMAIL not set");
    let password = env::var("GMAIL_APP_PASSWORD").expect("GMAIL_APP_PASSWORD not set");

    run_smtps(
        "smtp.gmail.com",
        465,
        Auth::Plain {
            username: email.clone(),
            password,
        },
        &email,
    );
}

/// The commands flow over implicit TLS, with XOAUTH2.
#[test]
#[ignore = "requires a service account key and --ignored"]
fn oauth_xoauth2() {
    let subject = subject();
    let creds = SaslXoauth2Creds {
        username: subject.clone(),
        token: token().into(),
    };

    run_client(
        "smtps://smtp.gmail.com:465",
        Some(Sasl::Xoauth2(creds)),
        &subject,
        false,
    );
}

/// A bogus XOAUTH2 token: a `334` JSON challenge, an empty answer, a `535`.
///
/// No other known server takes the client down that branch (others refuse
/// outright). The address is made up, so no account records a failed sign-in.
#[test]
#[ignore = "requires network access and --ignored"]
fn oauth_xoauth2_rejected() {
    let _ = env_logger::try_init();
    let view = view();
    let mut app = app(&view);

    let creds = SaslXoauth2Creds {
        username: String::from("io-xoauth2-test-nobody@pimalaya.org"),
        token: String::from("io-smtp-test-not-a-token").into(),
    };
    let transport = SmtpSessionTransport::Tls {
        host: String::from("smtp.gmail.com"),
        port: 465,
    };
    let domain = SmtpDomain::try_from("pimalaya.org").unwrap();
    let opts = SmtpSessionOpenOptions::default();

    let sasl = Some(Sasl::Xoauth2(creds));
    let err = match app.smtp_session_open(&transport, domain.into(), sasl, &opts) {
        Ok(_) => panic!("Gmail accepted a bogus XOAUTH2 token"),
        Err(err) => err,
    };

    let SmtpClientError::SessionOpen(SmtpSessionOpenError::AuthXoauth2(
        SmtpAuthXoauth2Error::RejectedWithError { err, .. },
    )) = err
    else {
        panic!("expected a rejection carrying the challenge JSON, got {err:?}");
    };

    assert!(err.contains(r#""status":"400""#), "{err}");
}

/// The commands flow over STARTTLS, with OAUTHBEARER (RFC 7628).
#[test]
#[ignore = "requires a service account key and --ignored"]
fn oauth_oauthbearer() {
    let subject = subject();
    let creds = SaslOauthbearerCreds {
        username: subject.clone(),
        host: String::from("smtp.gmail.com"),
        port: 587,
        token: token().into(),
    };

    run_client(
        "smtp://smtp.gmail.com:587",
        Some(Sasl::Oauthbearer(creds)),
        &subject,
        true,
    );
}

/// The delegated user the tests send as, and to.
fn subject() -> String {
    env::var("SMTP_GOOGLE_SERVICE_ACCOUNT_SUBJECT")
        .unwrap_or_else(|_| String::from(DEFAULT_SUBJECT))
}

/// A fresh access token, minted as the subject with the service account
/// key, inline or at a path.
fn token() -> String {
    if let Some(key) = env::var("SMTP_GOOGLE_SERVICE_ACCOUNT_KEY")
        .ok()
        .filter(|key| !key.is_empty())
    {
        return mint_token(&key);
    }

    if let Ok(path) = env::var("SMTP_GOOGLE_SERVICE_ACCOUNT_KEY_FILE") {
        let key = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read the service account key at {path}: {err}"));

        return mint_token(&key);
    }

    panic!("set SMTP_GOOGLE_SERVICE_ACCOUNT_KEY or SMTP_GOOGLE_SERVICE_ACCOUNT_KEY_FILE");
}

/// The subset of a service account key file the JWT bearer grant needs.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    #[serde(default = "default_token_uri")]
    token_uri: String,
}

fn default_token_uri() -> String {
    String::from("https://oauth2.googleapis.com/token")
}

/// Trades a JWT bearer assertion signed as the subject for a token, on a
/// catalogue of its own.
///
/// RFC 7523 §2.1, with the scopes in the claims rather than in the request
/// body: a deviation of this token endpoint, which io-oauth models.
fn mint_token(key: &str) -> String {
    let key: ServiceAccountKey =
        serde_json::from_str(key).expect("the service account key is valid JSON");

    let signer = Oauth20JwtBearerKey::from_pkcs8_pem(&key.private_key)
        .expect("the service account key holds a PKCS#8 private key");

    let token_uri: Url = key.token_uri.parse().expect("the token URI is a valid URL");

    let view = view();
    let mut app = app(&view);
    let mut session = Oauth20Session::new(token_uri, key.client_email.as_str());

    let subject = subject();
    let claims = Oauth20JwtBearerClaims {
        iss: key.client_email.as_str().into(),
        sub: Some(subject.as_str().into()),
        scope: [Cow::from(GMAIL_SCOPE)].into_iter().collect(),
        ..Default::default()
    };

    let assertion = session
        .jwt_bearer_assertion_sign(&signer, claims, None, Duration::from_secs(600))
        .expect("sign the assertion");

    let params = Oauth20JwtBearerGrantRequestParams {
        assertion,
        scope: Default::default(),
    };

    let response = app
        .oauth20_jwt_bearer_grant_request(&mut session, params)
        .expect("trade the assertion for an access token");

    match response {
        Ok(granted) => granted.access_token.expose_secret().to_owned(),
        Err(err) => panic!("the token endpoint refused the assertion: {err:?}"),
    }
}
