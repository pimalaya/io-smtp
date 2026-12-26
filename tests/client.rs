//! # Commands on a test catalogue
//!
//! The two tests of `SmtpRun` and `SmtpRunAsync` still run on a test
//! catalogue over scripted modules, each waiting on an owner question of
//! cairn/changes/two-level-tests: the async catalogue against a real server
//! (Q-D, no async net host yet), and the close of a session failing to start
//! (Q-A, out of reach of a hand driver). Every other commands test drives
//! its coroutine by hand.

#![cfg(feature = "client")]

mod scripted;

use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use io_free::run::RunAsync;
use io_net::{NetAsk, connect::NetEndpoint};
use io_smtp::{
    client::{SmtpRun, SmtpRunAsync, error::SmtpClientError},
    message::SmtpMessageSendOptions,
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        greeting::SmtpGreetingGetError,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, transport::SmtpSessionTransport,
    },
};

use crate::scripted::{HANDLE, Script, Step, Step::*};

const MESSAGE: &[u8] = b"Subject: hi\r\n\r\nHello.\r\n";

/// The exchange of a whole message after its connect: open, send, quit.
const EXCHANGE: [Step<'static>; 14] = [
    Read(b"220 localhost ESMTP\r\n"),
    Write(b"EHLO localhost\r\n"),
    Read(b"250-localhost\r\n250 8BITMIME\r\n"),
    Write(b"MAIL FROM:<alice@localhost>\r\n"),
    Read(b"250 ok\r\n"),
    Write(b"RCPT TO:<bob@localhost>\r\n"),
    Read(b"250 ok\r\n"),
    Write(b"DATA\r\n"),
    Read(b"354 go\r\n"),
    Write(b"Subject: hi\r\n\r\nHello.\r\n.\r\n"),
    Read(b"250 queued\r\n"),
    Write(b"QUIT\r\n"),
    Read(b"221 bye\r\n"),
    Close(HANDLE),
];

mod blocking {
    use io_free::app;

    app! {
        net: crate::net;
        random: crate::random;
    }
}

mod futures {
    use io_free::app_async;

    app_async! {
        net: crate::net;
        random: crate::random;
    }
}

/// A scripted net module: each stream request is checked against the next
/// step of its [`Script`] and answered as it says.
mod net {
    use io_free::{
        app::{self, Serve, ServeAsync},
        buffer::HostBuffers,
        pump::Answer,
    };
    use io_net::{Net, NetIo, NetSlot, NetYield};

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
    pub type Slot = NetSlot;
}

/// A random module with no bytes to give: neither test asks for any.
mod random {
    use io_free::{
        app::{self, Serve, ServeAsync},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };
    use io_random::{RandomBytes, RandomError, RandomSlot};

    /// A module failing every request, unavailable.
    #[derive(Debug, Default)]
    pub struct RandomNone;

    impl app::Module<'_> for RandomNone {
        type Vocab = RandomBytes;
        type View = ();

        fn new((): ()) -> Self {
            Self
        }
    }

    impl<V: Yields<RandomBytes>> Serve<RandomBytes, V> for RandomNone {
        fn serve<B: HostBuffers>(&mut self, _: usize, answer: Answer<'_, V, B>) {
            answer.reply(V::reply(Err(RandomError::Unavailable)));
        }
    }

    impl<V: Yields<RandomBytes>> ServeAsync<RandomBytes, V> for RandomNone {
        async fn serve<B: HostBuffers>(&mut self, _: usize, answer: Answer<'_, V, B>) {
            answer.reply(V::reply(Err(RandomError::Unavailable)));
        }
    }

    /// The module a test catalogue reads.
    pub type Module<'a> = RandomNone;

    /// Its slot.
    pub type Slot = RandomSlot;
}

fn tcp() -> SmtpSessionTransport {
    SmtpSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 25,
    }
}

/// The exchange of a whole message, after the connect to [`tcp`].
fn exchange() -> Vec<Step<'static>> {
    let connect = Connect(NetEndpoint::Tcp {
        host: String::from("localhost"),
        port: 25,
    });

    let mut steps = vec![connect];
    steps.extend(EXCHANGE);
    steps
}

fn domain() -> SmtpEhloDomain<'static> {
    SmtpEhloDomain::try_from("localhost").unwrap()
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// The addresses a caller holds, as an application reads them.
struct Envelope {
    domain: String,
    from: String,
    to: Vec<String>,
}

impl Envelope {
    fn new() -> Self {
        Self {
            domain: String::from("localhost"),
            from: String::from("alice@localhost"),
            to: vec![String::from("bob@localhost")],
        }
    }

    fn domain(&self) -> SmtpEhloDomain<'_> {
        SmtpEhloDomain::try_from(self.domain.as_str()).unwrap()
    }

    fn from(&self) -> SmtpReversePath<'_> {
        SmtpReversePath::SmtpMailbox(SmtpMailbox::try_from(self.from.as_str()).unwrap())
    }

    fn to(&self) -> Vec<SmtpForwardPath<'_>> {
        let to = self.to.iter().map(|to| SmtpMailbox::try_from(to.as_str()));
        to.map(|to| SmtpForwardPath(to.unwrap())).collect()
    }
}

/// A session opened, lent to a send and a QUIT, then closed, as futures
/// holding the caller's paths.
#[test]
fn a_session_runs_on_an_async_catalogue() {
    let mut app = futures::App::new(&());
    app.modules.net.script = Script::new(&exchange());
    let envelope = Envelope::new();
    let opts = SmtpSessionOpenOptions::default();

    let transport = tcp();
    let opened = app.smtp_session_open(&transport, envelope.domain(), None, &opts);
    let (mut session, _) = block_on(opened).unwrap();

    let options = SmtpMessageSendOptions::default();
    let refused = app.smtp_message_send(
        &mut session,
        envelope.from(),
        envelope.to(),
        MESSAGE,
        options,
    );
    assert!(block_on(refused).unwrap().is_empty());
    block_on(app.smtp_quit(&mut session)).unwrap();
    drop(envelope);

    block_on(app.run(|io| io.close(session.handle))).unwrap();
    app.modules.net.script.done();
}

/// A session failing after its connect closes the stream it opened, which
/// its caller never sees.
#[test]
fn a_session_failing_to_start_closes_its_stream() {
    let mut steps = exchange();
    steps.truncate(2);
    steps[1] = Read(b"554 no service\r\n");
    steps.push(Close(HANDLE));

    let mut app = blocking::App::new(&());
    app.modules.net.script = Script::new(&steps);
    let opts = SmtpSessionOpenOptions::default();
    let err = app
        .smtp_session_open(&tcp(), domain(), None, &opts)
        .unwrap_err();

    assert!(
        matches!(
            err,
            SmtpClientError::SessionOpen(SmtpSessionOpenError::Greeting(
                SmtpGreetingGetError::Rejected { code: 554, .. }
            ))
        ),
        "{err:?}"
    );
    app.modules.net.script.done();
}
