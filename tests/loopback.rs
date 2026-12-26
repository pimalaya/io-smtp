//! # Loopback
//!
//! The operating system as the peer, on io-net-std's blocking net module: a
//! session opened to a loopback port nothing listens on, the kernel
//! refusing the connection.

#![cfg(feature = "client")]

use std::{error::Error, io, net::TcpListener, sync::Arc, time::Duration};

use io_net_std::view::NetView;
use io_smtp::{
    client::{SmtpRun, error::SmtpClientError},
    rfc5321::ehlo_domain::SmtpEhloDomain,
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, transport::SmtpSessionTransport,
    },
};

mod os {
    use io_free::app;

    app! {
        net: io_net_std;
        env: io_env_std;
        random: io_random_std;
    }
}

/// The configuration of a run: the net view alone, shared with the net
/// module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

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

/// A loopback port nothing listens on: one the kernel gave, then freed.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// The connection is refused: the session fails with the stream's error,
/// each link of its chain naming its cause once.
#[test]
fn a_refused_connection_names_each_cause_once() {
    let deadline = Some(Duration::from_secs(10));
    let config = Config(Arc::new(NetView {
        connect_timeout: deadline,
        read_timeout: deadline,
        write_timeout: deadline,
        ..Default::default()
    }));
    let mut app = os::App::new(&config);

    let transport = SmtpSessionTransport::Tcp {
        host: String::from("127.0.0.1"),
        port: closed_port(),
    };
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();
    let opts = SmtpSessionOpenOptions::default();

    let err = app
        .smtp_session_open(&transport, domain, None, &opts)
        .unwrap_err();

    let SmtpClientError::SessionOpen(SmtpSessionOpenError::Net(net)) = &err else {
        panic!("expected a network error, got {err:?}");
    };
    let mut source = net.source();
    let refused = loop {
        match source {
            Some(err) => match err.downcast_ref::<io::Error>() {
                Some(err) => break Some(err.kind()),
                None => source = err.source(),
            },
            None => break None,
        }
    };
    assert_eq!(refused, Some(io::ErrorKind::ConnectionRefused), "{net:?}");

    let messages = chain(&err);
    let repeats = messages.windows(2).any(|pair| pair[0].contains(&pair[1]));
    assert!(!repeats, "connect repeats a cause: {messages:?}");
}
