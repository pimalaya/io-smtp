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

/// Twice the longest reply, so that a reply too long fails in its
/// coroutine, past [`SMTP_MAX_REPLY_LEN`], before the buffer is full.
const READ_BUFFER_LIMIT: usize = 2 * SMTP_MAX_REPLY_LEN;

/// Std-blocking SMTP client: pimalaya-stream's [`NetHost`], the handle of
/// the stream its commands run on, and the buffer the coroutines read its
/// replies in.
///
/// The buffer outlives every command, so bytes a reply left unread reach
/// the next command, and a TLS upgrade asked while any is unread is
/// refused before the host sees it: plaintext never passes for bytes read
/// over TLS.
///
/// Once a command failed with an error whose
/// [`is_connection_lost`](SmtpClientError::is_connection_lost) is true,
/// every command is refused unwritten with
/// [`SmtpClientError::ConnectionLost`]: what is left of a reply on the
/// stream would answer it. A new client from
/// [`connect`](Self::connect) reconnects.
pub struct SmtpClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    lost: bool,
}

impl SmtpClientStd {
    /// End-to-end connect: TCP/TLS, greeting, EHLO, optional STARTTLS
    /// with a second EHLO, optional SASL.
    ///
    /// `smtp://` is plain TCP (25), `smtps://` is implicit TLS (465),
    /// `unix://` is a local socket reaching a proxy such as sirup.
    /// `opts.session.starttls = true` is only valid on a cleartext
    /// transport. `domain` is the client identifier sent in EHLO,
    /// typically the sending host name or an address literal.
    ///
    /// Every protocol decision belongs to [`smtp_session_open`], every
    /// check before a socket opens to
    /// [`SmtpClientConnectOptions::prepare`]; this method builds a
    /// [`NetHost`] from the prepared settings and pumps the session with
    /// it. The commands then run on the handle the session opened.
    ///
    /// Returns the authenticated client and the capability lines
    /// reported by the last EHLO.
    ///
    /// [`smtp_session_open`]: crate::session::smtp_session_open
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

    /// Runs a coroutine to completion, each network request of the
    /// [`Smtp`] vocabulary answered by its [`NetHost`], a read asking no
    /// timeout waiting the host's read timeout at most.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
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
