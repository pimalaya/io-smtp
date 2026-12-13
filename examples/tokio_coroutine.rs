//! # Tokio coroutine
//!
//! The `std_coroutine` example on tokio and tokio-rustls: the coroutine is the
//! same, only the I/O around it changes.
//!
//! Run with: `HOST=smtp.example.org cargo run --example tokio_coroutine`

use std::{env, error::Error, pin::pin, sync::Arc};

use io_free::{buffer::*, io::*, pump::*};
use io_net::*;
use io_smtp::{coroutine::*, rfc5321::greeting::smtp_greeting_get};
use rustls::{ClientConfig, crypto::ring, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let host = env::var("HOST").unwrap();
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(465);

    ring::default_provider().install_default().ok();

    let config = Arc::new(ClientConfig::with_platform_verifier()?);
    let connector = TlsConnector::from(config);
    let server_name = ServerName::try_from(host.as_str())?.to_owned();
    let sock = TcpStream::connect((host.as_str(), port)).await?;
    let mut stream = connector.connect(server_name, sock).await?;

    let coroutine = pin!(smtp_greeting_get(Io::<Smtp>::new(), Handle(0)));
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(4096, 128 * 1024));

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Read(params)) => {
                    let n = stream.read(answer.spare(params.handle)?).await?;
                    answer.filled(params.handle, n);
                }
                SmtpYield::Net(NetYield::Write(params)) => {
                    stream.write_all(&params.bytes).await?;
                    stream.flush().await?;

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
