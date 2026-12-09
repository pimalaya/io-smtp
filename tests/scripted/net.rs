//! # Scripted net module
//!
//! [`NetScripted`], a net module for test catalogues: each stream request
//! is checked against the next step of its [`Script`] and answered as it
//! says, as
//! [`Scripted`](crate::scripted::Scripted) does. A request with no step left
//! panics, as a host giving up mid-command, which drops the run.

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    net::{Net, NetIo, NetYield},
    pump::Answer,
    slot,
};

use crate::scripted::Script;

/// The script of a test catalogue.
#[derive(Debug, Default)]
pub struct NetScripted {
    /// The steps left, and the handles asked.
    pub script: Script<'static>,
}

impl app::Module<'_> for NetScripted {
    type Vocab = Net;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: NetIo> Serve<Net, V> for NetScripted {
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        self.script.answer(ask, answer)
    }
}

impl<V: NetIo> ServeAsync<Net, V> for NetScripted {
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = NetScripted;

/// Its slot.
pub type Slot = slot::Net;
