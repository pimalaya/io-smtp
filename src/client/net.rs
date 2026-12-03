//! A host answering the [`Net`] group with std streams.
//!
//! Every application moving bytes answers the network requests the same
//! way, whatever the protocol above them: this is that answer, meant to
//! move to pimalaya-stream next to the streams it opens.

use alloc::{boxed::Box, vec::Vec};

use std::io::{self, Read, Write};

use pimalaya_stream::{
    stream::{Stream, TcpConnectOptions, TlsConnectOptions, UnixConnectOptions},
    tls::Tls,
};

use crate::client;
use pimalaya_coroutine::{buffer::*, net::*, pump::*, vocab::*};

/// The streams of one application, each behind the handle it was given.
///
/// Every failure goes to the coroutine that asked, as a [`NetError`].
/// Read timeouts are not applied yet.
#[derive(Debug, Default)]
pub struct NetHost {
    tls: Tls,
    streams: Vec<(Handle, Stream)>,
    next: u32,
}

impl NetHost {
    /// Creates a host securing its sessions with `tls`.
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
                Ok(stream) => {
                    let handle = Handle(self.next);
                    self.next += 1;
                    self.streams.push((handle, stream));
                    answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
                }
                Err(err) => answer.fail::<NetConnect>(err),
            },
            NetYield::TlsUpgrade(handle) => match self.upgrade(handle) {
                Ok(()) => answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(()))),
                Err(err) => answer.fail::<NetTlsUpgrade>(err),
            },
            NetYield::Read((handle, _)) => match self.index(handle) {
                Ok(i) => client::read(answer, handle, |spare| self.streams[i].1.read(spare)),
                Err(err) => answer.fail::<NetRead>(err),
            },
            NetYield::Write((handle, bytes)) => {
                let written = self.index(handle).and_then(|i| {
                    let stream = &mut self.streams[i].1;
                    stream.write_all(&bytes).map_err(NetError::failed)?;
                    stream.flush().map_err(NetError::failed)
                });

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

    fn connect(&self, endpoint: NetEndpoint) -> Result<Stream, NetError> {
        let stream = match endpoint {
            NetEndpoint::Tcp { host, port } => {
                Stream::connect_tcp(&host, port, TcpConnectOptions::default())
            }
            NetEndpoint::Tls { host, port } => {
                let opts = TlsConnectOptions {
                    tls: self.tls.clone(),
                    ..Default::default()
                };

                Stream::connect_tls(&host, port, opts)
            }
            NetEndpoint::Unix(path) => Stream::connect_unix(&path, UnixConnectOptions::default()),
        };

        stream.map_err(failed)
    }

    fn upgrade(&mut self, handle: Handle) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let (_, plain) = self.streams.swap_remove(i);
        let secure = plain.upgrade_tls(&self.tls).map_err(failed)?;
        self.streams.push((handle, secure));
        Ok(())
    }

    fn index(&self, handle: Handle) -> Result<usize, NetError> {
        let i = self.streams.iter().position(|(h, _)| *h == handle);
        let unknown = || io::Error::new(io::ErrorKind::NotFound, "unknown stream");
        i.ok_or_else(|| NetError::failed(unknown()))
    }
}

/// Keeps a stream error whole, its source chain included.
pub(crate) fn failed(err: anyhow::Error) -> NetError {
    let err: Box<dyn core::error::Error + Send + Sync> = err.into();
    NetError::Failed(err.into())
}
