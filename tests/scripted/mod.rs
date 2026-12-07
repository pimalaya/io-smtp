//! # Scripted hosts
//!
//! Two hosts running coroutines with no socket. [`Scripted`] checks each
//! request against the next step of a script: writes byte for byte, reads
//! answered with canned bytes. [`Replies`] only answers each read with the
//! next reply, then fails it as a reset connection.
//!
//! A canned read larger than the free space of the buffer is handed over
//! in as many reads as it takes, the rest answering the next reads.

#![allow(dead_code)]

use core::{future::Future, pin::pin};

use std::{collections::VecDeque, io};

use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    net::{
        Handle, NetClose, NetConnect, NetConnectTo, NetEndpoint, NetError, NetOutput, NetProfile,
        NetRead, NetTlsUpgrade, NetWrite, NetYield,
    },
    pump::{Pump, PumpState},
};
use io_smtp::{
    client::{SmtpClient, error::SmtpClientError},
    coroutine::{Smtp, SmtpOutput, SmtpYield},
    send::SMTP_MAX_REPLY_LEN,
};

/// The handle every scripted connection gets.
pub const HANDLE: Handle = Handle(0);

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning
    /// EOF.
    Read(&'a [u8]),
    /// The coroutine reads, every time from now on; the host hands these
    /// bytes each time. Ends the script.
    ReadForever(&'a [u8]),
    /// The coroutine connects to this endpoint with the default profile;
    /// the host replies with [`HANDLE`].
    Connect(NetEndpoint),
    /// The coroutine connects to this endpoint with this profile; the
    /// host replies with [`HANDLE`].
    ConnectWith(NetEndpoint, NetProfile),
    /// The coroutine upgrades its stream to TLS, naming this certificate
    /// host and offering these ALPN protocols.
    TlsUpgrade(&'a str, &'a [&'a str]),
    /// The coroutine asks a read, a write, a connect or an upgrade; the
    /// host fails it with this error.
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

/// A scripted stream running coroutines one after the other, its read
/// buffer living as long as it does, as a client's does.
pub struct Scripted<'a> {
    buffer: ReadBuffer,
    steps: VecDeque<Step<'a>>,
    carry: Option<&'a [u8]>,
    forever: Option<&'a [u8]>,
}

impl<'a> Scripted<'a> {
    /// A stream answering `steps` in order.
    pub fn new(steps: &[Step<'a>]) -> Self {
        Self {
            buffer: ReadBuffer::new(256 * 1024, 1024 * 1024),
            steps: steps.iter().cloned().collect(),
            carry: None,
            forever: None,
        }
    }

    /// Runs `coroutine` to completion against the next steps.
    pub fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
        let Self {
            buffer,
            steps,
            carry,
            forever,
        } = self;

        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);

        loop {
            let (SmtpYield::Net(ask), mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            let step = carry
                .take()
                .map(Step::Read)
                .or_else(|| forever.map(Step::ReadForever))
                .or_else(|| steps.pop_front());

            match (ask, step) {
                (NetYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
                (NetYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
                (NetYield::Connect(_), Some(Step::Fail(err))) => answer.fail::<NetConnect>(err),
                (NetYield::TlsUpgrade(_), Some(Step::Fail(err))) => {
                    answer.fail::<NetTlsUpgrade>(err)
                }
                (NetYield::Write((_, written)), Some(Step::Write(expected))) => {
                    assert_eq!(escape(&written), escape(expected), "unexpected write");
                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                }
                (NetYield::Read((handle, _)), Some(Step::Read(bytes))) => {
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);

                    if n < bytes.len() {
                        *carry = Some(&bytes[n..]);
                    }

                    answer.filled(handle, n);
                }
                (NetYield::Read((handle, _)), Some(Step::ReadForever(bytes))) => {
                    *forever = Some(bytes);

                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);
                    answer.filled(handle, n);
                }
                (
                    NetYield::Connect(NetConnectTo { endpoint, profile }),
                    Some(Step::ConnectWith(expected, expected_profile)),
                ) => {
                    assert_eq!(endpoint, expected, "unexpected endpoint");
                    assert_eq!(profile, expected_profile, "unexpected profile");
                    answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                }
                (
                    NetYield::Connect(NetConnectTo { endpoint, profile }),
                    Some(Step::Connect(expected)),
                ) => {
                    assert_eq!(profile, NetProfile::default(), "unexpected profile");
                    assert_eq!(endpoint, expected, "unexpected endpoint");
                    answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                }
                (NetYield::TlsUpgrade((_, host, alpn)), Some(Step::TlsUpgrade(name, offered))) => {
                    assert_eq!(host, name, "unexpected certificate host");
                    assert_eq!(alpn, offered, "unexpected ALPN protocols");
                    answer.reply(SmtpOutput::Net(NetOutput::TlsUpgrade(Ok(()))));
                }
                (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
            }
        }
    }

    /// Checks every step was asked, then tells the bytes left unread.
    ///
    /// A script ending on [`Step::ReadForever`] is asked whole by
    /// definition.
    pub fn finish(mut self) -> Vec<u8> {
        if self.forever.is_none() {
            let carried = self.carry.map_or(0, <[u8]>::len);
            assert_eq!(0, carried, "canned bytes never read");
            let left: Vec<_> = self.steps.into_iter().collect();
            assert!(left.is_empty(), "steps never asked: {left:?}");
        }

        self.buffer.view(HANDLE).data().to_vec()
    }
}

impl SmtpClient for Scripted<'_> {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        Ok(self.pump(coroutine)?)
    }
}

/// A client reading its replies from a script, its buffer sized as the
/// std client's.
pub struct Replies {
    replies: VecDeque<Vec<u8>>,
    buffer: ReadBuffer,
}

impl Replies {
    /// A client answering each read with the next of `replies`.
    pub fn new<'a>(replies: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            replies: replies.into_iter().map(<[u8]>::to_vec).collect(),
            buffer: ReadBuffer::new(16 * 1024, 2 * SMTP_MAX_REPLY_LEN),
        }
    }
}

impl SmtpClient for Replies {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Smtp, F, _>::new(coroutine, &mut self.buffer);

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: SmtpYield::Net(ask),
                    mut answer,
                } => match ask {
                    NetYield::Read((handle, _)) => match self.replies.pop_front() {
                        Some(reply) => {
                            let spare = answer.spare(handle).unwrap();
                            spare[..reply.len()].copy_from_slice(&reply);
                            answer.filled(handle, reply.len());
                        }
                        None => {
                            let reset =
                                io::Error::new(io::ErrorKind::ConnectionReset, "peer reset");
                            answer.fail::<NetRead>(NetError::failed(reset));
                        }
                    },
                    NetYield::Write(_) => answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(())))),
                    NetYield::Connect(_) => answer.fail::<NetConnect>(no_transport()),
                    NetYield::TlsUpgrade(_) => answer.fail::<NetTlsUpgrade>(no_transport()),
                    NetYield::Close(_) => answer.fail::<NetClose>(no_transport()),
                },
                PumpState::Complete(output) => break output,
            }
        };

        Ok(output?)
    }
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// Runs `coroutine` against `steps`, then checks every step was asked,
/// telling the bytes left unread.
pub fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let mut scripted = Scripted::new(steps);
    let output = scripted.pump(coroutine);
    let unread = scripted.finish();

    Run { output, unread }
}

fn describe(ask: NetYield) -> String {
    match ask {
        NetYield::Write((_, bytes)) => format!("Write({:?})", escape(&bytes)),
        NetYield::Read(_) => String::from("Read"),
        NetYield::Connect(connect) => format!("Connect({connect:?})"),
        NetYield::TlsUpgrade((_, host, alpn)) => format!("TlsUpgrade({host:?}, {alpn:?})"),
        NetYield::Close(handle) => format!("Close({handle:?})"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn no_transport() -> NetError {
    NetError::failed(io::Error::other("A script has no transport to open"))
}
