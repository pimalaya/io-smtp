//! A client answering each read with the next scripted reply, then
//! failing it as a reset connection, so that the commands run over the
//! client's trait as they do over the std client, with no socket.

#![allow(dead_code)]

use std::{collections::VecDeque, future::Future, io, pin::pin};

use io_free::{
    buffer::ReadBuffer,
    net::{NetClose, NetConnect, NetError, NetOutput, NetRead, NetTlsUpgrade, NetYield},
    pump::{Pump, PumpState},
};
use io_smtp::{
    client::{SmtpClient, SmtpClientError},
    coroutine::{Smtp, SmtpOutput, SmtpYield},
    send::SMTP_MAX_REPLY_LEN,
};

/// A client reading its replies from a script, its buffer sized as the
/// std client's.
pub struct Scripted {
    replies: VecDeque<Vec<u8>>,
    buffer: ReadBuffer,
}

impl Scripted {
    /// A client answering each read with the next of `replies`.
    pub fn new<'a>(replies: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            replies: replies.into_iter().map(<[u8]>::to_vec).collect(),
            buffer: ReadBuffer::new(16 * 1024, 2 * SMTP_MAX_REPLY_LEN),
        }
    }
}

impl SmtpClient for Scripted {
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

fn no_transport() -> NetError {
    NetError::failed(io::Error::other("A script has no transport to open"))
}
