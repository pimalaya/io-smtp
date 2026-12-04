//! A host answering the [`Net`] group with std streams.
//!
//! Every application moving bytes answers the network requests the same
//! way, whatever the protocol above them: this is that answer, meant to
//! move to pimalaya-stream next to the streams it opens.

use core::time::Duration;

use alloc::{boxed::Box, format, string::String, vec::Vec};

use std::io::{self, Read};

use pimalaya_stream::{
    retry::Retry,
    stream::{Stream, TcpConnectOptions, TlsConnectOptions, UnixConnectOptions},
    tls::Tls,
};

use crate::client;
use pimalaya_coroutine::{buffer::*, net::*, pump::*, vocab::*};

/// The shortest read timeout a socket takes, standing for a zero one.
const MIN_READ_TIMEOUT: Duration = Duration::from_micros(1);

/// The streams of one application, each behind the handle it was given,
/// with the host it connected to.
///
/// Every failure goes to the coroutine that asked, as a [`NetError`]. A
/// read asking a timeout waits that long for a byte, then answers
/// [`NetError::TimedOut`]; a read asking none waits as long as the stream's
/// own [`Retry`] allows.
#[derive(Debug, Default)]
pub struct NetHost {
    tls: Tls,
    streams: Vec<(Handle, Stream, String)>,
    next: u32,
}

impl NetHost {
    /// Creates a host securing its sessions with `tls`.
    ///
    /// The ALPN list of `tls` is never read: the host is shared by the
    /// sessions of several protocols, so each offers the protocols its own
    /// request asks, an empty list skipping ALPN.
    pub fn new(tls: Tls) -> Self {
        Self {
            tls,
            ..Default::default()
        }
    }

    /// Answers one network request.
    pub fn answer<V, B>(&mut self, ask: NetYield, answer: Answer<'_, V, B>)
    where
        V: NetIo,
        B: HostBuffers,
    {
        match ask {
            NetYield::Connect(endpoint) => match self.connect(endpoint) {
                Ok((stream, host)) => {
                    let handle = Handle(self.next);
                    self.next += 1;
                    self.streams.push((handle, stream, host));
                    answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
                }
                Err(err) => answer.fail::<NetConnect>(err),
            },
            NetYield::TlsUpgrade((handle, host, alpn)) => match self.upgrade(handle, host, alpn) {
                Ok(()) => answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(()))),
                Err(err) => answer.fail::<NetTlsUpgrade>(err),
            },
            NetYield::Read((handle, timeout)) => match self.index(handle) {
                Ok(i) => {
                    let stream = &mut self.streams[i].1;
                    client::read(answer, handle, |spare| read(stream, spare, timeout));
                }
                Err(err) => answer.fail::<NetRead>(err),
            },
            NetYield::Write((handle, bytes)) => {
                let written = self
                    .index(handle)
                    .and_then(|i| client::write(&mut self.streams[i].1, &bytes));

                answer.reply(<V as Yields<NetWrite>>::reply(written));
            }
            NetYield::Close(handle) => {
                let mut answer = answer;
                let closed = self.index(handle).map(|i| {
                    self.streams.swap_remove(i);
                });
                answer.buffers().remove(handle);
                answer.reply(<V as Yields<NetClose>>::reply(closed));
            }
        }
    }

    fn connect(&self, endpoint: NetEndpoint) -> Result<(Stream, String), NetError> {
        let (stream, host) = match endpoint {
            NetEndpoint::Tcp { host, port } => {
                let opts = TcpConnectOptions::default();
                (Stream::connect_tcp(&host, port, opts), host)
            }
            NetEndpoint::Tls { host, port, alpn } => {
                let mut tls = self.tls.clone();
                tls.rustls.alpn = alpn;

                let opts = TlsConnectOptions {
                    tls,
                    ..Default::default()
                };

                (Stream::connect_tls(&host, port, opts), host)
            }
            NetEndpoint::Unix(path) => {
                let opts = UnixConnectOptions::default();
                (Stream::connect_unix(&path, opts), String::new())
            }
        };

        stream.map(|stream| (stream, host)).map_err(failed)
    }

    /// Upgrades a plain stream, refusing a certificate host other than
    /// the one it connected to: [`Stream::upgrade_tls`] verifies that one
    /// only.
    fn upgrade(&mut self, handle: Handle, host: String, alpn: Vec<String>) -> Result<(), NetError> {
        let i = self.index(handle)?;

        if self.streams[i].2 != host {
            return Err(other_host(&host, &self.streams[i].2));
        }

        let mut tls = self.tls.clone();
        tls.rustls.alpn = alpn;

        let (_, plain, _) = self.streams.swap_remove(i);
        let secure = plain.upgrade_tls(&tls).map_err(failed)?;
        self.streams.push((handle, secure, host));
        Ok(())
    }

    fn index(&self, handle: Handle) -> Result<usize, NetError> {
        let i = self.streams.iter().position(|(h, _, _)| *h == handle);
        let unknown = || io::Error::new(io::ErrorKind::NotFound, "unknown stream");
        i.ok_or_else(|| NetError::failed(unknown()))
    }
}

/// Reads from `stream` into `spare`, waiting at most `timeout` for a byte
/// when one is asked.
///
/// The asked timeout stands for the stream's [`Retry`] budget and its
/// socket read deadline during this read alone, both put back after it. A
/// budget running out answers [`NetError::TimedOut`]; with no timeout
/// asked, it is the stream failing, kept whole.
pub(crate) fn read(
    stream: &mut Stream,
    spare: &mut [u8],
    timeout: Option<Duration>,
) -> Result<usize, NetError> {
    let Some(timeout) = timeout else {
        return stream.read(spare).map_err(NetError::failed);
    };

    let opened = stream.retry;
    arm(stream, Retry::Until(timeout.max(MIN_READ_TIMEOUT)))?;
    let read = stream.read(spare);
    arm(stream, opened)?;

    read.map_err(|err| match err.kind() {
        io::ErrorKind::TimedOut => NetError::TimedOut,
        _ => NetError::failed(err),
    })
}

/// Gives `stream` the `retry` strategy and the socket read deadline it
/// implies, as connecting with it does.
fn arm(stream: &mut Stream, retry: Retry) -> Result<(), NetError> {
    let deadline = match retry {
        Retry::Until(timeout) => Some(timeout),
        Retry::Never => None,
    };

    stream
        .set_read_timeout(deadline)
        .map_err(NetError::failed)?;
    stream.retry = retry;
    Ok(())
}

/// A TLS upgrade naming a certificate host other than the one the stream
/// connected to, which the std streams cannot verify.
pub(crate) fn other_host(asked: &str, connected: &str) -> NetError {
    let err = format!("TLS upgrade names {asked}, stream connected to {connected}");
    NetError::failed(io::Error::new(io::ErrorKind::InvalidInput, err))
}

/// Keeps a stream error whole, its source chain included.
pub(crate) fn failed(err: anyhow::Error) -> NetError {
    let err: Box<dyn core::error::Error + Send + Sync> = err.into();
    NetError::Failed(err.into())
}
