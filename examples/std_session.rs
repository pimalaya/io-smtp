//! # Std session
//!
//! Opens an authenticated session from a URL and an EHLO domain on an
//! `app!` catalogue over io-net-std's blocking net module, prints the
//! capabilities of the last EHLO, then quits.
//!
//! The net module owns the sockets, TLS (rustls here) and the proxy, read
//! from the system's environment by default. Run `cargo run --example
//! std_session` with `URL` (`smtps://smtp.example.org`) and `DOMAIN`
//! (`client.example.org`).

use std::{env, error::Error, sync::Arc};

use io_free::run::Run;
use io_net::NetAsk;
use io_net_std::view::NetView;
use io_smtp::{
    client::SmtpRun,
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
};
use url::Url;

io_free::app! {
    net: io_net_std;
    env: io_env_std;
    random: io_random_std;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let transport = SmtpSessionTransport::from_url(&url)?;
    let domain = env::var("DOMAIN").unwrap_or_else(|_| "localhost".to_string());
    let domain = SmtpEhloDomain::try_from(domain.as_str())?;
    let opts = SmtpSessionOpenOptions::default();

    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));

    let (mut session, data) = app.smtp_session_open(&transport, domain, None, &opts)?;

    for capability in data.capabilities {
        println!("{capability}");
    }

    app.smtp_quit(&mut session)?;
    app.run(|io| io.close(session.handle))?;

    Ok(())
}
