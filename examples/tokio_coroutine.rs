//! Async, tokio-rustls example: same shape as `std_coroutine` but on
//! top of `tokio::net::TcpStream` + `tokio_rustls::TlsConnector`. The
//! coroutine itself is identical; only the I/O glue changes, and the
//! coroutine never sees the runtime.
//!
//! Run with: `HOST=smtp.example.org cargo run --example tokio_coroutine`

use std::{env, error::Error, pin::pin, sync::Arc};

use io_smtp::{coroutine::*, rfc5321::greeting::smtp_greeting_get};
use pimalaya_coroutine::{buffer::*, io::*, net::*, pump::*};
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

    while let Some((ask, mut answer)) = pump.resume() {
        match ask {
            SmtpYield::Read((handle, _)) => {
                let n = stream.read(answer.spare(handle)?).await?;
                answer.filled(handle, n);
            }
            SmtpYield::Write((_, pieces)) => {
                stream.write_all(&pieces).await?;
                stream.flush().await?;

                answer.reply(SmtpReply::Write(Ok(())));
            }
            _ => return Err("unexpected transport request".into()),
        }
    }

    println!("{:?}", pump.output()?);

    Ok(())
}
