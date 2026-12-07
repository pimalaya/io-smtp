//! # Std client
//!
//! [`SmtpClientStd::connect`] opens an authenticated session from a URL and an
//! EHLO domain, and returns the client with the capabilities of the last EHLO.
//!
//! Needs the `std` feature and a TLS provider on pimalaya-stream, which the
//! dev-dependency enables here. Run `cargo run --example std_client_full` with
//! `URL` (`smtps://smtp.example.org`) and `DOMAIN` (`client.example.org`).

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
