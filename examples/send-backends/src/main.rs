//! An application whose send backends are cargo features.
//!
//! [`message_send`] matches the configured backend itself; each backend
//! is a feature, gated on its variant and its match arm. The vocabulary
//! gates its entries the same way, so a build without `smtp` declares no
//! network request and pulls no stream: pimalaya-stream's [`NetHost`]
//! answering them, and the TLS provider the application picks on it, are
//! compiled only with it. Every combination of features builds,
//! none included.
//!
//! Run with any backend configured:
//! `SMTP_URL=smtps://smtp.example.org SMTP_LOGIN=alice SMTP_PASSWORD_COMMAND="pass show smtp" SENDMAIL="msmtp -t" FROM=alice@example.org TO=bob@example.org cargo run`

use std::{env, error::Error, future::Future, pin::pin};
#[cfg(any(feature = "smtp", feature = "sendmail"))]
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[cfg(feature = "smtp")]
use io_sasl::rfc4616::plain::SaslPlainCreds;
use io_smtp::rfc5321::{SmtpForwardPath, SmtpMailbox, SmtpReversePath};
#[cfg(feature = "smtp")]
use io_smtp::{
    coroutine::SmtpSessionIo,
    message::{SmtpMessageSendOptions, smtp_message_send},
    rfc5321::{SmtpEhloDomain, quit::smtp_quit},
    session::{SmtpSessionOpenOptions, SmtpSessionTransport, smtp_session_open},
};
use io_free::{buffer::*, capability, io::*, process::*, pump::*, vocab, vocab::*};
#[cfg(feature = "smtp")]
use io_free::net::{NetClose, NetConnect, NetRead, NetTlsUpgrade, NetWrite, NetYield};
#[cfg(feature = "smtp")]
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
#[cfg(feature = "smtp")]
use secrecy::SecretString;
#[cfg(feature = "smtp")]
use url::Url;

type BoxError = Box<dyn Error + Send + Sync>;

/// How messages leave, as an account configuration would say.
enum SendBackend {
    #[cfg(feature = "smtp")]
    Smtp {
        url: Url,
        login: String,
        password_command: Vec<String>,
    },
    #[cfg(feature = "sendmail")]
    Sendmail { argv: Vec<String> },
}

capability! {
    /// What sending over SMTP consumes.
    #[cfg(feature = "smtp")]
    trait SmtpSendIo: SmtpSessionIo + Yields<ProcessExec>
}

capability! {
    /// What sending through a sendmail-like program consumes.
    #[cfg(feature = "sendmail")]
    trait SendmailSendIo: Yields<ProcessExec>
}

/// The business coroutine: what an application calls to send, whatever
/// the backend.
#[cfg_attr(not(feature = "smtp"), allow(unused_variables))]
async fn message_send<V>(
    io: Io<V>,
    backend: &SendBackend,
    from: &SmtpReversePath<'_>,
    to: &[SmtpForwardPath<'_>],
    message: &[u8],
) -> Result<&'static str, BoxError>
where
    V: Vocab + SmtpSendIo + SendmailSendIo,
{
    match *backend {
        #[cfg(feature = "smtp")]
        SendBackend::Smtp {
            ref url,
            ref login,
            ref password_command,
        } => {
            let command = ProcessCommand {
                argv: password_command.clone(),
                stdin: Vec::new(),
            };

            let output = io.exec(command).await;

            if output.status != Some(0) {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            let password = stdout.lines().next().unwrap_or_default().to_owned();

            let sasl = SaslPlainCreds {
                authzid: None,
                authcid: login.clone(),
                passwd: SecretString::from(password),
            };

            let transport = SmtpSessionTransport::from_url(url)?;
            let domain = SmtpEhloDomain::try_from("localhost")?;
            let opts = SmtpSessionOpenOptions::default();
            let (handle, _) = smtp_session_open(io, &transport, &domain, Some(sasl), &opts).await?;

            let options = SmtpMessageSendOptions::default();
            smtp_message_send(io, handle, from, to, message, &options).await?;
            smtp_quit(io, handle).await?;

            Ok("smtp")
        }
        #[cfg(feature = "sendmail")]
        SendBackend::Sendmail { ref argv } => {
            let command = ProcessCommand {
                argv: argv.clone(),
                stdin: message.to_vec(),
            };

            let output = io.exec(command).await;

            if output.status != Some(0) {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
            }

            Ok("sendmail")
        }
    }
}

vocab! {
    App, AppYield, AppOutput {
        #[cfg(feature = "smtp")]
        Net(group io_free::net_group),
        #[cfg(any(feature = "smtp", feature = "sendmail"))]
        Exec(ProcessExec),
    }
}

/// The application's whole I/O: one match over its vocabulary.
fn run<F: Future>(coroutine: F) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<App, _, _>::new(coroutine, ReadBuffers::new(16 * 1024, 128 * 1024));
    #[cfg(feature = "smtp")]
    let mut net = NetHost::new(Tls::default(), Proxy::System);

    let output = loop {
        match pump.resume() {
            PumpState::Yielded { request: ask, answer } => {
            match ask {
                #[cfg(feature = "smtp")]
                AppYield::Net(ask) => answer_net(&mut net, ask, answer),
                #[cfg(any(feature = "smtp", feature = "sendmail"))]
                AppYield::Exec(command) => answer.reply(AppOutput::Exec(exec(command))),
            }
        }
            PumpState::Complete(output) => break output,
        }
    };

    output
}

/// Answers one network request with the [`NetHost`] method matching it.
#[cfg(feature = "smtp")]
fn answer_net<B: HostBuffers>(net: &mut NetHost, ask: NetYield, mut answer: Answer<'_, App, B>) {
    match ask {
        NetYield::Connect(endpoint) => match net.connect(endpoint) {
            Ok(handle) => answer.reply(<App as Yields<NetConnect>>::reply(Ok(handle))),
            Err(err) => answer.fail::<NetConnect>(err),
        },
        NetYield::TlsUpgrade((handle, host, alpn)) => match net.tls_upgrade(handle, &host, alpn) {
            Ok(()) => answer.reply(<App as Yields<NetTlsUpgrade>>::reply(Ok(()))),
            Err(err) => answer.fail::<NetTlsUpgrade>(err),
        },
        NetYield::Read((handle, timeout)) => {
            let read = match answer.spare(handle) {
                Ok(spare) => net.read(handle, spare, timeout),
                Err(err) => Err(err.into()),
            };

            match read {
                Ok(n) => answer.filled(handle, n),
                Err(err) => answer.fail::<NetRead>(err),
            }
        }
        NetYield::Write((handle, bytes)) => {
            let written = net.write(handle, &bytes);
            answer.reply(<App as Yields<NetWrite>>::reply(written));
        }
        NetYield::Close(handle) => {
            let closed = net.close(handle);
            answer.buffers().remove(handle);
            answer.reply(<App as Yields<NetClose>>::reply(closed));
        }
    }
}

/// Runs a program, its standard input written whole.
#[cfg(any(feature = "smtp", feature = "sendmail"))]
fn exec(command: ProcessCommand) -> ProcessOutput {
    let failed = |err: std::io::Error| ProcessOutput {
        stderr: err.to_string().into_bytes(),
        ..Default::default()
    };

    let Some((program, args)) = command.argv.split_first() else {
        return failed(std::io::Error::other("Empty command"));
    };

    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let mut child = match child {
        Ok(child) => child,
        Err(err) => return failed(err),
    };

    if let Some(mut stdin) = child.stdin.take()
        && let Err(err) = stdin.write_all(&command.stdin)
    {
        return failed(err);
    }

    match child.wait_with_output() {
        Ok(output) => ProcessOutput {
            status: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        },
        Err(err) => failed(err),
    }
}

/// The SMTP backend, when configured.
#[cfg(feature = "smtp")]
fn smtp_backend() -> Result<Option<SendBackend>, BoxError> {
    let Ok(url) = env::var("SMTP_URL") else {
        return Ok(None);
    };

    Ok(Some(SendBackend::Smtp {
        url: Url::parse(&url)?,
        login: env::var("SMTP_LOGIN")?,
        password_command: shell(&env::var("SMTP_PASSWORD_COMMAND")?),
    }))
}

/// The sendmail backend, when configured.
#[cfg(feature = "sendmail")]
fn sendmail_backend() -> Option<SendBackend> {
    let command = env::var("SENDMAIL").ok()?;
    let argv = shell(&command);
    Some(SendBackend::Sendmail { argv })
}

fn main() -> Result<(), BoxError> {
    let from = env::var("FROM")?;
    let to = env::var("TO")?;
    let message = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: io-smtp\r\n\r\nSent by the send-backends example.\r\n"
    );

    let reverse_path = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from(from.as_str())?);
    let forward_paths = [SmtpForwardPath(SmtpMailbox::try_from(to.as_str())?)];

    let mut backends = Vec::new();
    #[cfg(feature = "smtp")]
    backends.extend(smtp_backend()?);
    #[cfg(feature = "sendmail")]
    backends.extend(sendmail_backend());

    for backend in &backends {
        let io = Io::<App>::new();
        let send = message_send(
            io,
            backend,
            &reverse_path,
            &forward_paths,
            message.as_bytes(),
        );
        let sent = run(send)?;
        println!("sent over {sent}");
    }

    println!("{} backend(s) configured", backends.len());
    Ok(())
}

/// Runs a command line through the shell.
#[cfg(any(feature = "smtp", feature = "sendmail"))]
fn shell(command: &str) -> Vec<String> {
    vec!["sh".into(), "-c".into(), command.into()]
}
