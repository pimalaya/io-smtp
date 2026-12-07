//! SMTP spoken through layers (relays forwarding everything, a XOR cipher
//! answering reads and writes itself), against a server sending each reply
//! once in one segment, as a socket does, then waiting.

#![cfg(feature = "client")]

use std::{
    future::Future,
    pin::{Pin, pin},
};

use io_free::{
    buffer::{HostBuffers, ReadBuffer, ReadBufferFull},
    io::Io,
    net::*,
    pump::{Pump, PumpState},
};
use io_sasl::mechanism::Sasl;
use io_smtp::{
    coroutine::{Smtp, SmtpOutput, SmtpSessionIo, SmtpYield},
    message::{SmtpMessageSendOptions, smtp_message_send},
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::smtp_quit,
    },
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, smtp_session_open,
        transport::SmtpSessionTransport,
    },
};

const IO: Io<Smtp> = Io::new();

/// A layer passing every request of `inner`, pinned by the caller, down,
/// over `buffer`.
async fn relay<F: Future, B: HostBuffers>(inner: Pin<&mut F>, buffer: B) -> F::Output {
    let mut pump = Pump::<Smtp, _, _>::new(inner, buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: SmtpYield::Net(ask),
                answer,
            } => {
                ask.forward(IO, answer).await;
            }
            PumpState::Complete(output) => break output,
        }
    }
}

/// A layer ciphering what `inner` writes and deciphering what it reads
/// with `key`, passing the rest down, `inner` pinned by the caller.
async fn xor<F: Future>(inner: Pin<&mut F>, key: u8) -> F::Output {
    let mut pump = Pump::<Smtp, _, _>::new(inner, ReadBuffer::new(64, 1024));

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Write((handle, bytes))) => {
                    let bytes: Vec<u8> = bytes.iter().map(|byte| byte ^ key).collect();
                    let written = IO.write(handle, &[&bytes]).await;
                    answer.reply(SmtpOutput::Net(NetOutput::Write(written)));
                }
                SmtpYield::Net(NetYield::Read((handle, timeout))) => {
                    let decipher = |mut view: ReadView<'_>| {
                        let data = view.data();
                        let spare = answer.spare(handle)?;
                        let n = data.len().min(spare.len());

                        for (to, from) in spare.iter_mut().zip(&data[..n]) {
                            *to = from ^ key;
                        }

                        view.consume(n);
                        Ok::<_, ReadBufferFull>(n)
                    };

                    let unread = IO.peek(handle, |view| !view.data().is_empty()).await;
                    let n = match unread {
                        true => Ok(IO.peek(handle, decipher).await),
                        false => {
                            let then = |reply: Result<ReadView<'_>, NetError>| reply.map(decipher);
                            IO.r#yield::<NetRead, _, _>((handle, timeout), then).await
                        }
                    };

                    match n {
                        Ok(Ok(n)) => answer.filled(handle, n),
                        Ok(Err(full)) => answer.fail::<NetRead>(full.into()),
                        Err(err) => answer.fail::<NetRead>(err),
                    }
                }
                SmtpYield::Net(ask) => ask.forward(IO, answer).await,
            },
            PumpState::Complete(output) => break output,
        }
    }
}

/// Opens a session upgrading with STARTTLS, returning the capabilities of
/// the EHLO sent over TLS.
async fn open<V: SmtpSessionIo>(io: Io<V>) -> Result<(Handle, Vec<String>), SmtpSessionOpenError> {
    let transport = SmtpSessionTransport::Tcp {
        host: "localhost".into(),
        port: 25,
    };
    let domain = SmtpEhloDomain::try_from("localhost").unwrap();
    let opts = SmtpSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };

    let (handle, data) = smtp_session_open(io, &transport, &domain, None::<Sasl>, &opts).await?;
    let capabilities = data.capabilities.into_iter().map(String::from).collect();
    Ok((handle, capabilities))
}

/// Opens a session, sends a message, quits.
async fn session<V: SmtpSessionIo>(io: Io<V>) -> Result<Vec<String>, String> {
    let (handle, capabilities) = open(io).await.map_err(|err| format!("{err:?}"))?;

    let from = SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from("alice@localhost").unwrap());
    let to = [SmtpForwardPath(
        SmtpMailbox::try_from("bob@localhost").unwrap(),
    )];
    let message = b"Subject: hi\r\n\r\nHello.\r\n";
    let options = SmtpMessageSendOptions::default();
    smtp_message_send(io, handle, &from, &to, message, &options)
        .await
        .map_err(|err| err.to_string())?;

    smtp_quit(io, handle).await.map_err(|err| err.to_string())?;
    Ok(capabilities)
}

/// What the server saw.
#[derive(Debug, Default)]
struct Seen {
    /// Every line the server read, deciphered.
    lines: Vec<String>,
    /// Reads asked while the server had nothing to send: on a socket,
    /// each blocks forever, the server waiting for a command.
    stalled: usize,
    /// TLS upgrades performed.
    upgrades: usize,
}

/// A server ciphering with `key` (0 for none), sending its replies in
/// reads of at most `chunk` bytes, `ehlo` to EHLO and `starttls` to
/// STARTTLS. Over TLS it answers EHLO with `250-localhost` and `250 SIZE`.
///
/// A read with nothing to send is a stall, answered `Interrupted`. An
/// upgrade over bytes still in the socket fails, as a TLS library reading
/// plaintext as a record would.
fn serve<F: Future>(
    coroutine: F,
    key: u8,
    chunk: usize,
    ehlo: &[u8],
    starttls: &[u8],
) -> (F::Output, Seen) {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, ReadBuffer::new(4096, 64 * 1024));
    let (mut inbox, mut outbox, mut data) = (Vec::new(), Vec::new(), false);
    let mut seen = Seen::default();

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Connect(_)) => {
                    outbox.extend_from_slice(b"220 localhost ESMTP\r\n");
                    answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                }
                SmtpYield::Net(NetYield::TlsUpgrade(_)) if outbox.is_empty() => {
                    seen.upgrades += 1;
                    answer.reply(SmtpOutput::Net(NetOutput::TlsUpgrade(Ok(()))));
                }
                SmtpYield::Net(NetYield::TlsUpgrade(_)) => {
                    let err = std::io::Error::other("plaintext read as a TLS record");
                    answer.fail::<NetTlsUpgrade>(NetError::failed(err));
                }
                SmtpYield::Net(NetYield::Read(_)) if outbox.is_empty() => {
                    seen.stalled += 1;
                    answer.fail::<NetRead>(NetError::Interrupted);
                }
                SmtpYield::Net(NetYield::Read((handle, _))) => {
                    let spare = answer.spare(handle).unwrap();
                    let n = chunk.min(outbox.len()).min(spare.len());

                    for (to, from) in spare.iter_mut().zip(outbox.drain(..n)) {
                        *to = from ^ key;
                    }

                    answer.filled(handle, n);
                }
                SmtpYield::Net(NetYield::Write((_, bytes))) => {
                    inbox.extend(bytes.iter().map(|byte| byte ^ key));

                    while let Some(end) = inbox.windows(2).position(|w| w == b"\r\n") {
                        let line: Vec<u8> = inbox.drain(..end + 2).collect();
                        seen.lines.push(String::from_utf8_lossy(&line).into_owned());

                        if data {
                            if line == b".\r\n" {
                                data = false;
                                outbox.extend_from_slice(b"250 queued\r\n");
                            }

                            continue;
                        }

                        data = line.starts_with(b"DATA");
                        let reply: &[u8] = match line.get(..4).unwrap_or_default() {
                            b"EHLO" if seen.upgrades > 0 => b"250-localhost\r\n250 SIZE\r\n",
                            b"EHLO" => ehlo,
                            b"STAR" => starttls,
                            b"MAIL" | b"RCPT" => b"250 ok\r\n",
                            b"DATA" => b"354 go\r\n",
                            b"QUIT" => b"221 bye\r\n",
                            _ => b"500 what\r\n",
                        };
                        outbox.extend_from_slice(reply);
                    }

                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                }
                SmtpYield::Net(NetYield::Close(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::Close(Ok(()))));
                }
            },
            PumpState::Complete(output) => break output,
        }
    };

    (output, seen)
}

const STARTTLS: &[u8] = b"220 go ahead\r\n";

/// An EHLO reply larger than a relay buffer of 64 bytes.
const EHLO: &[u8] = b"250-localhost greets you, with a long enough line\r\n\
    250-PIPELINING\r\n250-8BITMIME\r\n250-SIZE 35882577\r\n\
    250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250 SMTPUTF8\r\n";

/// An EHLO reply fitting a relay buffer of 64 bytes.
const SHORT_EHLO: &[u8] = b"250-localhost\r\n250 STARTTLS\r\n";

/// A whole session through a relay whose buffer starts smaller than the
/// EHLO reply: the session must take the rest of the reply from below,
/// never wait on a server that already sent it.
#[test]
fn session_through_a_relay_with_whole_replies() {
    let inner = pin!(session(IO));
    let layer = relay(inner, ReadBuffer::new(64, 1024));
    let (out, seen) = serve(layer, 0, 4096, EHLO, STARTTLS);

    assert_eq!(seen.stalled, 0, "lines {:?}", seen.lines);
    assert_eq!(out.unwrap(), ["SIZE"]);
    assert_eq!(seen.lines.last().map(String::as_str), Some("QUIT\r\n"));
}

/// The same session up to three layers deep, relays and ciphers mixed,
/// for reads of 1, 3, 64 and 4096 bytes: the server sees the same lines
/// as with no layer, and never a stall.
#[test]
fn session_through_stacked_layers_whatever_the_chunking() {
    let (direct, seen) = serve(session(IO), 0, 4096, EHLO, STARTTLS);
    let direct = (direct.unwrap(), seen.lines);

    for chunk in [1, 3, 64, 4096] {
        let inner = pin!(session(IO));
        let one = relay(inner, ReadBuffer::new(64, 1024));
        let (out, seen) = serve(one, 0, chunk, EHLO, STARTTLS);
        assert_eq!(seen.stalled, 0, "relay, chunk {chunk}");
        assert_eq!((out.unwrap(), seen.lines), direct, "relay, chunk {chunk}");

        let inner = pin!(session(IO));
        let ciphered = pin!(xor(inner, 7));
        let two = relay(ciphered, ReadBuffer::new(64, 1024));
        let (out, seen) = serve(two, 7, chunk, EHLO, STARTTLS);
        assert_eq!(seen.stalled, 0, "relay xor, chunk {chunk}");
        let out = (out.unwrap(), seen.lines);
        assert_eq!(out, direct, "relay xor, chunk {chunk}");

        let inner = pin!(session(IO));
        let ciphered = pin!(xor(inner, 3));
        let relayed = pin!(relay(ciphered, ReadBuffer::new(64, 1024)));
        let three = xor(relayed, 4);
        let (out, seen) = serve(three, 7, chunk, EHLO, STARTTLS);
        assert_eq!(seen.stalled, 0, "xor relay xor, chunk {chunk}");
        let out = (out.unwrap(), seen.lines);
        assert_eq!(out, direct, "xor relay xor, chunk {chunk}");
    }
}

/// A `220` to STARTTLS padded to fill the relay's buffer exactly, then a
/// forged EHLO reply in the same segment (the attacker sits before TLS):
/// the bytes past the `220` must refuse the upgrade, at the relay's
/// initial capacity as at its limit, never be read as if they came over
/// TLS (the CVE-2011-0411 class).
#[test]
fn starttls_injection_through_a_relay_is_refused() {
    let pad = "x".repeat(64 - b"220 \r\n".len());
    let mut starttls = format!("220 {pad}\r\n").into_bytes();
    starttls.extend_from_slice(b"250-evil\r\n250 AUTH PLAIN\r\n");

    for buffer in [ReadBuffer::new(64, 1024), ReadBuffer::new(64, 64)] {
        let inner = pin!(open(IO));
        let layer = relay(inner, buffer);
        let (out, seen) = serve(layer, 0, 4096, SHORT_EHLO, &starttls);

        assert_eq!(seen.upgrades, 0, "{out:?}");
        assert!(out.is_err(), "upgraded over injected bytes: {out:?}");
    }
}

/// A xorshift generator, seeded, for the sweep below.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Whatever the length of the `220`, the read sizes, the stack of layers
/// (none, a relay, a cipher, a relay over a cipher, a relay between two
/// ciphers), the relay's buffer and how much of a forged EHLO reply
/// follows the `220`, the session never takes plaintext for TLS: with
/// bytes past the `220` it fails, without it reports the capabilities the
/// server sends over TLS alone (or fails on a relay buffer too small for
/// a reply).
#[test]
fn no_split_reads_plaintext_as_tls() {
    const INJECTED: &[u8] = b"250-injected\r\n250-AUTH PLAIN\r\n";

    let mut rng = Rng(0x5eed_cafe_f00d_d00d);
    let mut clean = 0;

    for _ in 0..2000 {
        let ready_len = 6 + rng.below(91);
        let chunk = 1 + rng.below(128);
        let injected = match rng.below(2) {
            0 => &[][..],
            _ => &INJECTED[..1 + rng.below(INJECTED.len())],
        };
        let capacity = 1 + rng.below(128);
        let limit = capacity * (1 + rng.below(4));
        let stack = rng.below(5);
        let layered = stack == 1 || stack > 2;

        let mut starttls = b"220 ".to_vec();
        starttls.resize(ready_len - 2, b'x');
        starttls.extend_from_slice(b"\r\n");
        starttls.extend_from_slice(injected);

        let buffer = ReadBuffer::new(capacity, limit);
        let inner = pin!(open(IO));
        let (out, _) = match stack {
            0 => serve(inner, 0, chunk, SHORT_EHLO, &starttls),
            1 => serve(relay(inner, buffer), 0, chunk, SHORT_EHLO, &starttls),
            2 => serve(xor(inner, 9), 9, chunk, SHORT_EHLO, &starttls),
            3 => {
                let cipher = pin!(xor(inner, 9));
                serve(relay(cipher, buffer), 9, chunk, SHORT_EHLO, &starttls)
            }
            _ => {
                let cipher = pin!(xor(inner, 3));
                let relayed = pin!(relay(cipher, buffer));
                serve(xor(relayed, 10), 9, chunk, SHORT_EHLO, &starttls)
            }
        };

        let case = format!(
            "ready_len {ready_len}, chunk {chunk}, capacity {capacity}, limit {limit}, \
             stack {stack}, injected {:?}",
            String::from_utf8_lossy(injected),
        );

        match out {
            Ok(_) if !injected.is_empty() => panic!("plaintext read as TLS: {out:?}, {case}"),
            Ok((_, capabilities)) => {
                assert_eq!(capabilities, ["SIZE"], "{case}");
                clean += 1;
            }
            Err(_) if !injected.is_empty() => (),
            Err(err) => {
                let longest = ready_len.max(SHORT_EHLO.len());
                assert!(layered && limit < longest, "{err:?}, {case}");
            }
        }
    }

    assert!(clean > 500, "{clean} clean sessions only");
}

/// Layers keep a session `Send`, so a multi-thread runtime can move it.
#[test]
fn a_session_through_layers_stays_send() {
    fn send<T: Send>(_: &T) {}

    let inner = pin!(session(IO));
    let ciphered = pin!(xor(inner, 7));
    let deep = relay(ciphered, ReadBuffer::new(64, 1024));
    send(&deep);
}
