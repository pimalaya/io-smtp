//! # SMTP client
//!
//! The client traits [`SmtpClient`] and [`SmtpClientAsync`]: implement one
//! `run` pumping a coroutine on your transport, inherit every command.
//!
//! [`SmtpClientStd`] (`std`) implements them on pimalaya-stream's `NetHost`.
//! Its [`connect`] owns no protocol logic: the order and the SASL dispatch
//! live in [`smtp_session_open`], the checks every runtime shares in
//! [`prepare`] (`connect`), so a runtime only pumps.
//!
//! SMTP keeps no session state: [`greeting`](SmtpClient::greeting) and
//! [`ehlo`](SmtpClient::ehlo) hand the capabilities to the caller.
//!
//! [`smtp_session_open`]: crate::session::smtp_session_open
//! [`SmtpClientStd`]: crate::client::std::SmtpClientStd
//! [`connect`]: crate::client::std::SmtpClientStd::connect
//! [`prepare`]: crate::client::connect::SmtpClientConnectOptions::prepare

#[cfg(feature = "connect")]
#[cfg_attr(docsrs, doc(cfg(feature = "connect")))]
pub mod connect;
pub mod error;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod std;

use core::future::Future;

use alloc::{borrow::Cow, string::String, vec::Vec};

use io_free::{io::Io, net::Handle};
use io_sasl::mechanism::Sasl;

use crate::{
    client::error::SmtpClientError,
    coroutine::Smtp,
    message::*,
    rfc3207::starttls::*,
    rfc4954::authenticate::*,
    rfc5321::{
        data::*,
        domain::SmtpDomain,
        ehlo::*,
        ehlo_domain::SmtpEhloDomain,
        greeting::*,
        helo::*,
        mail::*,
        noop::*,
        parameter::SmtpParameter,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::*,
        raw::*,
        rcpt::*,
        rset::*,
    },
};

/// The vocabulary token every client command runs with.
pub const IO: Io<Smtp> = Io::new();

/// The default handle of the client commands, the first one a host gives.
pub const HANDLE: Handle = Handle(0);

/// Emits [`SmtpClient`] and [`SmtpClientAsync`] from one list of commands.
///
/// Written once and expanded twice, so the two surfaces cannot drift. The
/// opening `|handle|` names the stream in the command expressions: each body
/// binds it to `self.handle()`, as hygiene keeps them from naming `self`.
macro_rules! smtp_client_commands {
    (
        |$h:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $coroutine:expr
            }
        )*
    ) => {
        /// Blocking SMTP command surface: implement `run`, get every command.
        ///
        /// Once a command fails with [`SmtpClientError::is_connection_lost`],
        /// `run` refuses every command on the stream (`ConnectionLost`): SMTP
        /// has no tags, a late reply would answer the next. Not dyn-compatible.
        pub trait SmtpClient {
            /// Runs a coroutine to completion against the transport.
            ///
            /// Any future compiles, but one no coroutine over [`Smtp`] panics
            /// at its first resume. The coroutines set no read deadline: the
            /// host does, or a silent server holds a command for ever.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
            where
                F: Future<Output = Result<T, E>>,
                SmtpClientError: From<E>;

            /// The handle of the commands: [`HANDLE`], or the session's own.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, SmtpClientError> {
                    let $h = self.handle();
                    self.run($coroutine)
                }
            )*
        }

        /// Async SMTP command surface, the [`SmtpClient`] twin, `Send` futures.
        ///
        /// `run` refuses after a lost connection, as [`SmtpClient`] says, and
        /// after a `run` dropped midway (a timeout, a `select`) whose reply is
        /// still due: open a new stream, or tell a lost one with `RunGuard`.
        pub trait SmtpClientAsync: Send {
            /// Runs a coroutine to completion against the transport.
            ///
            /// Any future compiles, but one no coroutine over [`Smtp`] panics
            /// at its first resume. The coroutines set no read deadline: the
            /// host does, or a silent server holds a command for ever.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, SmtpClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                SmtpClientError: From<E>;

            /// The handle of the commands: [`HANDLE`], or the session's own.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, SmtpClientError>> + Send {
                    let $h = self.handle();
                    async move { self.run($coroutine).await }
                }
            )*
        }
    };
}

smtp_client_commands! {
    |handle|

    /// Reads the server greeting, once on a fresh connection.
    fn greeting() -> SmtpGreeting<'static> {
        smtp_greeting_get(IO, handle)
    }

    /// `EHLO <domain>` (RFC 5321 §4.1.1.1), returning the capability lines.
    fn ehlo(domain: SmtpEhloDomain<'_>) -> Vec<Cow<'static, str>> {
        smtp_ehlo(IO, handle, &domain)
    }

    /// `HELO <domain>` (RFC 5321 §4.1.1.1).
    ///
    /// Only for a server refusing EHLO with 500 or 502
    /// ([`SmtpEhloError::Rejected`]).
    fn helo(domain: SmtpDomain<'_>) -> () {
        smtp_helo(IO, handle, &domain)
    }

    /// `STARTTLS` (RFC 3207).
    ///
    /// The caller then upgrades the stream and sends EHLO again, as
    /// [`smtp_session_open`](crate::session::smtp_session_open) does. Bytes
    /// past the 220 fail it with [`SmtpStartTlsError::Injection`], no upgrade.
    fn starttls() -> () {
        smtp_start_tls(IO, handle)
    }

    /// `QUIT` (RFC 5321 §4.1.1.10).
    fn quit() -> () {
        smtp_quit(IO, handle)
    }

    /// SASL `AUTH` (RFC 4954) with the mechanism the credentials name.
    ///
    /// `domain` goes in the EHLO `opts.ensure_capabilities` may send first.
    /// SCRAM credentials carry the client nonce, from at least 18 random bytes
    /// (RFC 5802). Other mechanisms fail before any write.
    fn authenticate(
        sasl: Sasl,
        domain: SmtpEhloDomain<'_>,
        opts: SmtpAuthenticateOptions,
    ) -> () {
        smtp_authenticate(IO, handle, sasl, &domain, &opts)
    }

    /// `MAIL FROM:<reverse-path>` (RFC 5321 §4.1.1.2) and its ESMTP parameters.
    fn mail(
        reverse_path: SmtpReversePath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_mail(IO, handle, &reverse_path, &parameters)
    }

    /// `RCPT TO:<forward-path>` (RFC 5321 §4.1.1.3) and its ESMTP parameters.
    fn rcpt(
        forward_path: SmtpForwardPath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_rcpt(IO, handle, &forward_path, &parameters)
    }

    /// `DATA` then the message, dot-stuffed on the way (RFC 5321 §4.1.1.4).
    fn data(message: &[u8]) -> () {
        smtp_data(IO, handle, message)
    }

    /// `RSET` (RFC 5321 §4.1.1.5), aborting the mail transaction.
    fn rset() -> () {
        smtp_rset(IO, handle)
    }

    /// `NOOP` (RFC 5321 §4.1.1.9).
    fn noop() -> () {
        smtp_noop(IO, handle)
    }

    /// Sends a command line, CRLF excluded, and returns the reply as is.
    ///
    /// For plain request and reply commands: DATA and STARTTLS change the mode
    /// of the stream. The line goes unchecked: a CR or LF starts a command.
    fn raw(command: Cow<'_, str>) -> String {
        smtp_raw(IO, handle, &command)
    }

    /// `MAIL FROM`, one `RCPT TO` per recipient, then `DATA`, in one call.
    ///
    /// Returns the refused recipients, none unless
    /// [`SmtpMessageSendOptions::skip_refused_recipients`] is set. After an
    /// error naming a refused command, `RSET` was sent: the client can go on.
    fn message_send(
        reverse_path: SmtpReversePath<'_>,
        forward_paths: Vec<SmtpForwardPath<'_>>,
        message: &[u8],
        options: SmtpMessageSendOptions,
    ) -> Vec<SmtpMessageSendRefusal> {
        smtp_message_send(IO, handle, &reverse_path, &forward_paths, message, &options)
    }
}
