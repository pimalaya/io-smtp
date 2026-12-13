//! # Soundness
//!
//! Whole SMTP sessions under Miri, every request borrowing and every read
//! split, run directly and through a layer (io-free tests its own misuses):
//!
//! ```sh
//! cargo miri test --no-default-features --features client --test soundness
//! ```

#![cfg(feature = "client")]

use std::{
    future::Future,
    pin::{Pin, pin},
};

use io_free::{
    buffer::{Handle, ReadBuffer},
    forward::Forward,
    io::Io,
    pump::{Pump, PumpState},
    vocab,
};
use io_net::*;
use io_random::RandomBytes;
use io_sasl::mechanism::Sasl;
use io_smtp::{
    coroutine::{Smtp, SmtpSessionIo, SmtpYield},
    message::{SmtpMessageSendOptions, smtp_message_send},
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::smtp_quit,
    },
    session::{SmtpSessionOpenOptions, smtp_session_open, transport::SmtpSessionTransport},
};

vocab! {
    Wire, WireYield, WireOutput {
        Net(group io_net::net_group),
        Random(RandomBytes),
    }
}

/// A layer passing every request down untouched.
///
/// The caller pins the inner coroutine and lends a buffer for the whole stream.
async fn relay<F: Future>(io: Io<Wire>, inner: Pin<&mut F>, buffer: &mut ReadBuffer) -> F::Output {
    let mut pump = Pump::<Smtp, _, _>::new(inner, buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: SmtpYield::Net(ask),
                answer,
            } => {
                ask.forward(io, answer).await;
            }
            PumpState::Yielded {
                request: SmtpYield::Random(len),
                answer,
            } => {
                RandomBytes::forward(io, len, answer).await;
            }
            PumpState::Complete(output) => break output,
        }
    }
}

/// Opens a session, sends a message, quits.
async fn session<V: SmtpSessionIo>(io: Io<V>) -> Result<(), String> {
    let transport = SmtpSessionTransport::Tcp {
        host: "localhost".into(),
        port: 25,
    };
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();
    let opts = SmtpSessionOpenOptions::default();
    let (handle, _) = smtp_session_open(io, &transport, &domain, None::<Sasl>, &opts)
        .await
        .map_err(|err| err.to_string())?;

    let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("alice@localhost").unwrap());
    let to = [SmtpForwardPath(
        SmtpMailbox::try_from("bob@localhost").unwrap(),
    )];
    let message = b"Subject: hi\r\n\r\nHello.\r\n";
    let options = SmtpMessageSendOptions::default();
    smtp_message_send(io, handle, &from, &to, message, &options)
        .await
        .map_err(|err| err.to_string())?;

    smtp_quit(io, handle).await.map_err(|err| err.to_string())
}

/// A server replying by the first word of each line, three bytes per read.
fn serve<F: Future>(coroutine: F) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Wire, _, _>::new(coroutine, ReadBuffer::new(8, 1024));
    let (mut inbox, mut outbox, mut data) = (Vec::new(), Vec::new(), false);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                WireYield::Net(NetYield::Connect(_)) => {
                    outbox.extend_from_slice(b"220 localhost ESMTP\r\n");
                    answer.reply(WireOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                }
                WireYield::Net(NetYield::TlsUpgrade(_)) => {
                    answer.reply(WireOutput::Net(NetOutput::TlsUpgrade(Ok(()))))
                }
                WireYield::Net(NetYield::Read(params)) => {
                    let spare = answer.spare(params.handle).unwrap();
                    let n = 3.min(outbox.len()).min(spare.len());
                    spare[..n].copy_from_slice(&outbox[..n]);
                    outbox.drain(..n);
                    answer.filled(params.handle, n);
                }
                WireYield::Net(NetYield::Write(params)) => {
                    inbox.extend_from_slice(&params.bytes);

                    while let Some(end) = inbox.windows(2).position(|w| w == b"\r\n") {
                        let line: Vec<u8> = inbox.drain(..end + 2).collect();

                        if data {
                            if line == b".\r\n" {
                                data = false;
                                outbox.extend_from_slice(b"250 queued\r\n");
                            }
                            continue;
                        }

                        data = line.starts_with(b"DATA");
                        let reply: &[u8] = match line.get(..4).unwrap_or_default() {
                            b"EHLO" => b"250-localhost\r\n250 8BITMIME\r\n",
                            b"MAIL" | b"RCPT" => b"250 ok\r\n",
                            b"DATA" => b"354 go\r\n",
                            b"QUIT" => b"221 bye\r\n",
                            _ => b"500 what\r\n",
                        };
                        outbox.extend_from_slice(reply);
                    }

                    answer.reply(WireOutput::Net(NetOutput::Write(Ok(()))));
                }
                WireYield::Net(NetYield::Close(_)) => {
                    answer.reply(WireOutput::Net(NetOutput::Close(Ok(()))));
                }
                WireYield::Net(_) => panic!("unexpected network request"),
                WireYield::Random(_) => panic!("no SCRAM nonce to draw"),
            },
            PumpState::Complete(output) => break output,
        }
    }
}

/// A whole session, every request borrowing and every read split.
#[test]
fn session_direct() {
    serve(session(Io::<Wire>::new())).unwrap();
}

/// The same session through a layer forwarding everything.
#[test]
fn session_through_a_layer() {
    let inner = pin!(session(Io::<Smtp>::new()));
    let mut buffer = ReadBuffer::new(64, 1024);
    serve(relay(Io::<Wire>::new(), inner, &mut buffer)).unwrap();
}
