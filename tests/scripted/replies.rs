//! # Replies net module
//!
//! [`NetReplies`], a net module for test catalogues answering each read
//! with the next reply, every write accepted, then failing reads as a reset
//! connection. It opens nothing: a connect, an upgrade or a close fails.

use std::{collections::VecDeque, io};

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    net::{
        Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield, connect::NetConnect,
        tls::NetTlsUpgrade,
    },
    pump::Answer,
    slot,
    vocab::Yields,
};

use crate::scripted::no_transport;

/// The replies left.
#[derive(Debug, Default)]
pub struct NetReplies {
    /// The bytes of each read to come, in order.
    pub replies: VecDeque<Vec<u8>>,
}

impl NetReplies {
    /// Answers the next reads with `replies`.
    pub fn reply<'a>(&mut self, replies: impl IntoIterator<Item = &'a [u8]>) {
        self.replies.extend(replies.into_iter().map(<[u8]>::to_vec));
    }
}

impl app::Module<'_> for NetReplies {
    type Vocab = Net;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: NetIo> Serve<Net, V> for NetReplies {
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
        match ask {
            NetYield::Read(params) => {
                let Some(reply) = self.replies.pop_front() else {
                    let reset = io::Error::new(io::ErrorKind::ConnectionReset, "peer reset");
                    return answer.fail::<NetRead>(NetError::failed(reset));
                };

                let handle = params.handle;
                let mut rest = reply.as_slice();

                loop {
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = spare.len().min(rest.len());
                    spare[..n].copy_from_slice(&rest[..n]);
                    rest = &rest[n..];

                    if rest.is_empty() {
                        break answer.filled(handle, n);
                    }

                    answer.buffers().filled(handle, n);
                }
            }
            NetYield::Write(_) => answer.reply(<V as Yields<NetWrite>>::reply(Ok(()))),
            NetYield::Connect(_) => answer.fail::<NetConnect>(no_transport()),
            NetYield::TlsUpgrade(_) => answer.fail::<NetTlsUpgrade>(no_transport()),
            NetYield::Close(_) => answer.fail::<NetClose>(no_transport()),
            _ => panic!("unexpected stream request"),
        }
    }
}

impl<V: NetIo> ServeAsync<Net, V> for NetReplies {
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = NetReplies;

/// Its slot.
pub type Slot = slot::Net;
