//! # Std coroutine
//!
//! Opens TCP and rustls by hand, pumps [`smtp_greeting_get`] with a [`Pump`]
//! and prints the greeting: the host owns the socket and the read buffer.
//!
//! Run with: `HOST=smtp.example.org cargo run --example std_coroutine`

use std::{
    env,
    error::Error,
    io::{Read, Write},
    net::TcpStream,
    pin::pin,
    sync::Arc,
};

use io_free::{buffer::*, io::*, pump::*};
use io_net::*;
use io_smtp::{coroutine::*, rfc5321::greeting::smtp_greeting_get};
use rustls::{ClientConfig, ClientConnection, StreamOwned, crypto::ring, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let host = env::var("HOST").unwrap();
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(465);

    ring::default_provider().install_default().ok();

    let config = Arc::new(ClientConfig::with_platform_verifier()?);
    let server_name = ServerName::try_from(host.as_str())?.to_owned();
    let tls = ClientConnection::new(config, server_name)?;
    let sock = TcpStream::connect((host.as_str(), port))?;
    let mut stream = StreamOwned::new(tls, sock);

    let coroutine = pin!(smtp_greeting_get(Io::<Smtp>::new(), Handle(0)));
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(4096, 128 * 1024));

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Read(params)) => {
                    let n = stream.read(answer.spare(params.handle)?)?;
                    answer.filled(params.handle, n);
                }
                SmtpYield::Net(NetYield::Write(params)) => {
                    stream.write_all(&params.bytes)?;
                    stream.flush()?;

                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                }
                _ => return Err("unexpected transport request".into()),
            },
            PumpState::Complete(output) => break output,
        }
    };

    println!("{:?}", output?);

    Ok(())
}
