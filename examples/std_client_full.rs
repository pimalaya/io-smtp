//! Full std client: pass a URL and an EHLO domain, let
//! [`SmtpClientStd::connect`] open TCP, negotiate TLS, read the
//! greeting, send the initial EHLO, optionally upgrade via STARTTLS,
//! then run the chosen SASL mechanism. It returns the client together
//! with the capability lines of the last EHLO, so no extra round trip
//! is needed to read them. Requires the `std` feature, and a TLS provider
//! on pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`),
//! which the dev-dependency enables here and an application enables on
//! its own pimalaya-stream dependency.
//!
//! Run with:
//! `URL=smtps://smtp.example.org DOMAIN=client.example.org cargo run --example std_client_full`

use std::{env, error::Error};

use io_smtp::{
    client::{connect::SmtpClientConnectOptions, std::SmtpClientStd},
    rfc5321::ehlo_domain::SmtpEhloDomain,
};
use url::Url;

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let domain = env::var("DOMAIN").unwrap_or_else(|_| "localhost".to_string());
    let domain = SmtpEhloDomain::try_from(domain.as_str())?;
    let opts = SmtpClientConnectOptions::default();

    let (_client, capabilities) = SmtpClientStd::connect(&url, domain, opts)?;

    for capability in capabilities {
        println!("{capability}");
    }

    Ok(())
}
