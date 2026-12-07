//! # SMTP std client
//!
//! [`SmtpClientStd`], the blocking implementation of [`SmtpClient`],
//! answering every request with pimalaya-stream's [`NetHost`] on the
//! stream its session opened.

use core::{
    fmt,
    future::Future,
    pin::{Pin, pin},
};

use alloc::{borrow::Cow, vec::Vec};

use io_free::{
    buffer::ReadBuffer,
    net::Handle,
    pump::{Pump, PumpState},
};
use pimalaya_stream::net::NetHost;
use url::Url;

use crate::{
    client::{
        HANDLE, SmtpClient,
        connect::{SmtpClientConnect, SmtpClientConnectOptions},
        error::SmtpClientError,
    },
    coroutine::{Smtp, SmtpYield},
    rfc5321::ehlo_domain::SmtpEhloDomain,
    send::SMTP_MAX_REPLY_LEN,
};

const READ_BUFFER_SIZE: usize = 16 * 1024;

/// Twice the longest reply, so a reply too long fails in its coroutine first.
const READ_BUFFER_LIMIT: usize = 2 * SMTP_MAX_REPLY_LEN;

/// Std-blocking SMTP client over pimalaya-stream's [`NetHost`].
///
/// Its read buffer outlives every command, so a TLS upgrade asked while bytes
/// are unread is refused: plaintext never passes for TLS. After a lost
/// connection, it refuses every command till a new [`connect`](Self::connect).
pub struct SmtpClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    lost: bool,
}

impl SmtpClientStd {
    /// End-to-end connect: transport, greeting, EHLO, STARTTLS, SASL.
    ///
    /// `smtp://` is plain TCP (25), `smtps://` implicit TLS (465), `unix://` a
    /// local socket. Returns the client, on the handle its session opened, and
    /// the capability lines of the last EHLO.
    pub fn connect(
        url: &Url,
        domain: SmtpEhloDomain<'_>,
        opts: SmtpClientConnectOptions,
    ) -> Result<(Self, Vec<Cow<'static, str>>), SmtpClientError> {
        let SmtpClientConnect {
            tls,
            proxy,
            read_timeout,
            open,
        } = opts.prepare(url, domain)?;

        let mut host = NetHost::new(tls, proxy);
        host.set_read_timeout(read_timeout);
        host.set_connect_timeout(read_timeout);
        host.set_write_timeout(read_timeout);

        let mut client = Self::with_host(host, HANDLE);
        let (handle, data) = client.run(open)?;
        client.handle = handle;

        Ok((client, data.capabilities))
    }

    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            lost: false,
        }
    }

    /// Runs a coroutine to completion, its requests answered by the host.
    ///
    /// Behind a trait object, this loop compiles once per output type, not
    /// once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self { host, buffer, .. } = self;
        let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: SmtpYield::Net(ask),
                    answer,
                } => host.answer(ask, answer),
                PumpState::Complete(output) => break output,
            }
        }
    }
}

impl SmtpClient for SmtpClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        if self.lost {
            return Err(SmtpClientError::ConnectionLost);
        }

        let coroutine = pin!(coroutine);
        let output = self.pump(coroutine).map_err(SmtpClientError::from);

        if output
            .as_ref()
            .is_err_and(SmtpClientError::is_connection_lost)
        {
            self.lost = true;
        }

        output
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

impl fmt::Debug for SmtpClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpClientStd").finish_non_exhaustive()
    }
}
