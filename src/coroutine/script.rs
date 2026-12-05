//! A scripted host for tests: each request the coroutine asks must be
//! the next step of the script, writes checked byte for byte, reads
//! answered with canned bytes.

use core::{future::Future, pin::pin};

use alloc::{format, string::String, vec::Vec};

use io_free::{
    buffer::ReadBuffer,
    net::{
        Handle, NetConnect, NetConnectTo, NetEndpoint, NetError, NetProfile, NetRead,
        NetTlsUpgrade, NetWrite,
    },
    pump::{Pump, PumpState},
};

use crate::coroutine::{Smtp, SmtpOutput, SmtpYield};

/// The handle every scripted connection gets.
pub(crate) const HANDLE: Handle = Handle(0);

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub(crate) enum Step<'a> {
    /// The coroutine writes exactly these bytes, its pieces joined.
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
    /// The coroutine asks anything; the host fails it with this error.
    Fail(NetError),
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub(crate) fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    let coroutine = pin!(coroutine);
    let buffer = ReadBuffer::new(256 * 1024, 1024 * 1024);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
    let mut steps = steps.iter();
    let mut forever: Option<Step<'_>> = None;

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => {
                let step = forever.clone().or_else(|| steps.next().cloned());
                let endless = matches!(step, Some(Step::ReadForever(_)));

                match (ask, step) {
                    (SmtpYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
                    (SmtpYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
                    (SmtpYield::Connect(_), Some(Step::Fail(err))) => {
                        answer.fail::<NetConnect>(err)
                    }
                    (SmtpYield::TlsUpgrade(_), Some(Step::Fail(err))) => {
                        answer.fail::<NetTlsUpgrade>(err)
                    }
                    (SmtpYield::Write((_, written)), Some(Step::Write(expected))) => {
                        assert_eq!(escape(&written), escape(expected), "unexpected write");
                        answer.reply(SmtpOutput::Write(Ok(())));
                    }
                    (
                        SmtpYield::Read((handle, _)),
                        Some(Step::Read(bytes) | Step::ReadForever(bytes)),
                    ) => {
                        if endless {
                            forever = Some(Step::ReadForever(bytes));
                        }

                        let spare = answer.spare(handle).expect("read buffer full");
                        assert!(
                            bytes.len() <= spare.len(),
                            "canned read larger than the buffer"
                        );
                        spare[..bytes.len()].copy_from_slice(bytes);
                        answer.filled(handle, bytes.len());
                    }
                    (
                        SmtpYield::Connect(NetConnectTo { endpoint, profile }),
                        Some(Step::Connect(expected)),
                    ) => {
                        assert_eq!(endpoint, expected, "unexpected endpoint");
                        assert_eq!(profile, NetProfile::default(), "unexpected profile");
                        answer.reply(SmtpOutput::Connect(Ok(HANDLE)));
                    }
                    (
                        SmtpYield::Connect(NetConnectTo { endpoint, profile }),
                        Some(Step::ConnectWith(expected, expected_profile)),
                    ) => {
                        assert_eq!(endpoint, expected, "unexpected endpoint");
                        assert_eq!(profile, expected_profile, "unexpected profile");
                        answer.reply(SmtpOutput::Connect(Ok(HANDLE)));
                    }
                    (
                        SmtpYield::TlsUpgrade((_, host, alpn)),
                        Some(Step::TlsUpgrade(name, offered)),
                    ) => {
                        assert_eq!(host, name, "unexpected certificate host");
                        assert_eq!(alpn, offered, "unexpected ALPN protocols");
                        answer.reply(SmtpOutput::TlsUpgrade(Ok(())));
                    }
                    (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
                }
            }
            PumpState::Complete(output) => break output,
        }
    };

    if forever.is_none() {
        let left: Vec<_> = steps.collect();
        assert!(left.is_empty(), "steps never asked: {left:?}");
    }

    output
}

fn describe(ask: SmtpYield) -> String {
    match ask {
        SmtpYield::Write((_, pieces)) => format!("Write({:?})", escape(&pieces)),
        SmtpYield::Read(_) => String::from("Read"),
        SmtpYield::Connect(NetConnectTo { endpoint, profile }) => {
            format!("Connect({endpoint:?}, {profile:?})")
        }
        SmtpYield::TlsUpgrade((_, host, alpn)) => format!("TlsUpgrade({host:?}, {alpn:?})"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
