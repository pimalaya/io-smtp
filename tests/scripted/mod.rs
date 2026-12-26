//! # Hand driver
//!
//! The crate's one hand driver: each request a coroutine over [`Smtp`]
//! yields is answered in process, with no socket, peer or module.
//! [`Scripted`] checks each network request against the next step of a
//! script and gives random bytes 0, 1, 2 and so on, or none when told to;
//! [`replying`] accepts every write and answers each read with the next
//! reply, then fails it as a reset connection.
//!
//! A canned read larger than the free space of the buffer is handed over in as
//! many reads as it takes.

#![allow(dead_code)]

use core::{future::Future, pin::pin};

use std::{collections::VecDeque, io};

use io_free::{
    buffer::{Handle, HostBuffers, ReadBuffer},
    pump::{Answer, Pump, PumpState},
    vocab::Yields,
};
use io_net::{
    NetAnswer, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
    connect::{NetConnect, NetConnectTo, NetEndpoint, NetProfile},
    tls::NetTlsUpgrade,
};
use io_random::RandomError;
use io_smtp::coroutine::{Smtp, SmtpOutput, SmtpYield};

/// The handle every scripted connection gets.
pub const HANDLE: Handle = Handle(0);

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning EOF.
    Read(&'a [u8]),
    /// Every read from now on gets these bytes. Ends the script.
    ReadForever(&'a [u8]),
    /// The coroutine connects here with the default profile, given [`HANDLE`].
    Connect(NetEndpoint),
    /// The coroutine connects here with this profile, given [`HANDLE`].
    ConnectWith(NetEndpoint, NetProfile),
    /// The coroutine upgrades to TLS, naming this host and these ALPN ids.
    TlsUpgrade(&'a str, &'a [&'a str]),
    /// The coroutine closes this stream.
    Close(Handle),
    /// The next read, write, connect, upgrade or close fails with this error.
    Fail(NetError),
}

/// What a scripted run gave.
#[derive(Debug)]
pub struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
}

/// The steps left of a script, answering each request with the next.
#[derive(Debug, Default)]
pub struct Script<'a> {
    steps: VecDeque<Step<'a>>,
    carry: Option<&'a [u8]>,
    forever: Option<&'a [u8]>,
    /// The handle of every read and write, in order.
    pub handles: Vec<Handle>,
}

impl<'a> Script<'a> {
    /// A script answering `steps` in order.
    pub fn new(steps: &[Step<'a>]) -> Self {
        Self {
            steps: steps.iter().cloned().collect(),
            ..Default::default()
        }
    }

    /// Answers `ask` as the next step says; a request with no step panics.
    pub fn answer<V, B>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>)
    where
        V: NetIo,
        B: HostBuffers,
    {
        let step = self
            .carry
            .take()
            .map(Step::Read)
            .or_else(|| self.forever.map(Step::ReadForever))
            .or_else(|| self.steps.pop_front());

        if let NetYield::Read(params) = &ask {
            self.handles.push(params.handle);
        }

        if let NetYield::Write(params) = &ask {
            self.handles.push(params.handle);
        }

        match (ask, step) {
            (NetYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
            (NetYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
            (NetYield::Connect(_), Some(Step::Fail(err))) => answer.fail::<NetConnect>(err),
            (NetYield::TlsUpgrade(_), Some(Step::Fail(err))) => answer.fail::<NetTlsUpgrade>(err),
            (NetYield::Close(_), Some(Step::Fail(err))) => answer.fail::<NetClose>(err),
            (NetYield::Write(params), Some(Step::Write(expected))) => {
                assert_eq!(escape(&params.bytes), escape(expected), "unexpected write");
                answer.reply(<V as Yields<NetWrite>>::reply(Ok(())));
            }
            (NetYield::Read(params), Some(Step::Read(bytes))) => {
                let spare = answer.spare(params.handle).expect("read buffer full");
                let n = bytes.len().min(spare.len());
                spare[..n].copy_from_slice(&bytes[..n]);

                if n < bytes.len() {
                    self.carry = Some(&bytes[n..]);
                }

                answer.filled(params.handle, n);
            }
            (NetYield::Read(params), Some(Step::ReadForever(bytes))) => {
                self.forever = Some(bytes);

                let spare = answer.spare(params.handle).expect("read buffer full");
                let n = bytes.len().min(spare.len());
                spare[..n].copy_from_slice(&bytes[..n]);
                answer.filled(params.handle, n);
            }
            (
                NetYield::Connect(NetConnectTo { endpoint, profile }),
                Some(Step::ConnectWith(expected, expected_profile)),
            ) => {
                assert_eq!(endpoint, expected, "unexpected endpoint");
                assert_eq!(profile, expected_profile, "unexpected profile");
                answer.reply(<V as Yields<NetConnect>>::reply(Ok(HANDLE)));
            }
            (
                NetYield::Connect(NetConnectTo { endpoint, profile }),
                Some(Step::Connect(expected)),
            ) => {
                assert_eq!(profile, NetProfile::default(), "unexpected profile");
                assert_eq!(endpoint, expected, "unexpected endpoint");
                answer.reply(<V as Yields<NetConnect>>::reply(Ok(HANDLE)));
            }
            (NetYield::TlsUpgrade(params), Some(Step::TlsUpgrade(name, offered))) => {
                assert_eq!(params.host, name, "unexpected certificate host");
                assert_eq!(params.alpn, offered, "unexpected ALPN protocols");
                answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(())));
            }
            (NetYield::Close(handle), Some(Step::Close(expected))) => {
                assert_eq!(handle, expected, "unexpected close");
                answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
            }
            (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
        }
    }

    /// Checks every step was asked.
    ///
    /// A script ending on [`Step::ReadForever`] is asked whole by definition.
    pub fn done(&self) {
        if self.forever.is_none() {
            let carried = self.carry.map_or(0, <[u8]>::len);
            assert_eq!(0, carried, "canned bytes never read");
            assert!(self.steps.is_empty(), "steps never asked: {:?}", self.steps);
        }
    }
}

/// A scripted stream running coroutines over [`Smtp`] one after the other.
///
/// Its read buffer lives as long as it does, as a catalogue's does.
pub struct Scripted<'a> {
    buffer: ReadBuffer,
    script: Script<'a>,
    /// Whether every request of random bytes fails, unavailable.
    pub unavailable: bool,
}

impl<'a> Scripted<'a> {
    /// A stream answering `steps` in order.
    pub fn new(steps: &[Step<'a>]) -> Self {
        Self {
            buffer: ReadBuffer::new(256 * 1024, 1024 * 1024),
            script: Script::new(steps),
            unavailable: false,
        }
    }

    /// Runs `coroutine` to completion against the next steps.
    pub fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
        let Self {
            buffer,
            script,
            unavailable,
        } = self;

        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: SmtpYield::Net(ask),
                    answer,
                } => script.answer(ask, answer),
                PumpState::Yielded {
                    request: SmtpYield::Random(len),
                    answer,
                } => answer.reply(SmtpOutput::Random(match unavailable {
                    true => Err(RandomError::Unavailable),
                    false => Ok(counting(len)),
                })),
                PumpState::Complete(output) => break output,
            }
        }
    }

    /// Checks every step was asked, then returns the bytes left unread.
    pub fn finish(mut self) -> Vec<u8> {
        self.script.done();
        self.buffer.view(HANDLE).data().to_vec()
    }
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// [`script`], every request of random bytes failing, unavailable.
pub fn script_without_random<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    let mut scripted = Scripted::new(steps);
    scripted.unavailable = true;
    let output = scripted.pump(coroutine);
    scripted.finish();
    output
}

/// Runs `coroutine` against a server reading every write and answering
/// each read with the next of `replies`, then resetting the connection.
///
/// Random bytes are 0, 1, 2 and so on; a connect, an upgrade or a close
/// panics.
pub fn replying<F: Future>(coroutine: F, replies: &[&[u8]]) -> F::Output {
    let mut replies: VecDeque<&[u8]> = replies.iter().copied().collect();
    let mut buffer = ReadBuffer::new(256 * 1024, 1024 * 1024);

    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, &mut buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: SmtpYield::Net(NetYield::Write(_)),
                answer,
            } => answer.reply(<Smtp as Yields<NetWrite>>::reply(Ok(()))),
            PumpState::Yielded {
                request: SmtpYield::Net(NetYield::Read(params)),
                mut answer,
            } => {
                let Some(reply) = replies.pop_front() else {
                    let reset = io::Error::new(io::ErrorKind::ConnectionReset, "peer reset");
                    answer.fail::<NetRead>(NetError::failed(reset));
                    continue;
                };

                let spare = answer.spare(params.handle).expect("read buffer full");
                let n = reply.len().min(spare.len());
                spare[..n].copy_from_slice(&reply[..n]);

                if n < reply.len() {
                    replies.push_front(&reply[n..]);
                }

                answer.filled(params.handle, n);
            }
            PumpState::Yielded {
                request: SmtpYield::Net(ask),
                ..
            } => panic!("unexpected {}", describe(ask)),
            PumpState::Yielded {
                request: SmtpYield::Random(len),
                answer,
            } => answer.reply(SmtpOutput::Random(Ok(counting(len)))),
            PumpState::Complete(output) => break output,
        }
    }
}

/// [`script`], returning the bytes left unread too.
pub fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let mut scripted = Scripted::new(steps);
    let output = scripted.pump(coroutine);
    let unread = scripted.finish();

    Run { output, unread }
}

/// Names a request in a failed expectation.
pub fn describe(ask: NetYield) -> String {
    match ask {
        NetYield::Write(params) => format!("Write({:?})", escape(&params.bytes)),
        NetYield::Read(_) => String::from("Read"),
        NetYield::Connect(connect) => format!("Connect({connect:?})"),
        NetYield::TlsUpgrade(params) => {
            format!("TlsUpgrade({:?}, {:?})", params.host, params.alpn)
        }
        NetYield::Close(handle) => format!("Close({handle:?})"),
        _ => String::from("another stream request"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The random bytes the driver gives: 0, 1, 2 and so on.
pub fn counting(len: usize) -> Vec<u8> {
    (0..len).map(|n| n as u8).collect()
}
