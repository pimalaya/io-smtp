//! # Std session
//!
//! Opens an authenticated session from a URL and an EHLO domain on an
//! `app!` catalogue over io-free-hosts' blocking net module, prints the
//! capabilities of the last EHLO, then quits.
//!
//! The net module owns the sockets, TLS (rustls here) and the proxy, read
//! from the system's environment by default. Run `cargo run --example
//! std_session` with `URL` (`smtps://smtp.example.org`) and `DOMAIN`
//! (`client.example.org`).

use std::{env, error::Error};

use io_free_hosts::net::view::NetView;
use io_smtp::{
    client::SmtpRun,
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
};
use url::Url;

io_free::app! {
    net: io_free_hosts::net::std;
    env: io_free_hosts::env::std;
}

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let transport = SmtpSessionTransport::from_url(&url)?;
    let domain = env::var("DOMAIN").unwrap_or_else(|_| "localhost".to_string());
    let domain = SmtpEhloDomain::try_from(domain.as_str())?;
    let opts = SmtpSessionOpenOptions::default();

    let view = NetView::default();
    let mut app = App::new(&view);

    let (mut session, data) = app.smtp_session_open(&transport, domain, None, &opts)?;

    for capability in data.capabilities {
        println!("{capability}");
    }

    app.smtp_quit(&mut session)?;
    app.close(session.handle)?;

    Ok(())
}
