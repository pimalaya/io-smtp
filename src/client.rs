//! # SMTP client surfaces
//!
//! Two traits and one implementation of them. [`SmtpClient`] and
//! [`SmtpClientAsync`] carry the command surface (`client` feature):
//! implement one `run` method that pumps a coroutine against your
//! transport, and inherit every command. [`SmtpClientStd`] (`std`
//! feature) is the opinionated blocking implementation, answering every
//! request with pimalaya-stream's [`NetHost`] on the stream its session
//! opened.
//!
//! SMTP has no long-lived session context like IMAP: capabilities are
//! returned by [`greeting`] / [`ehlo`] and consumed by the caller, and
//! each coroutine is otherwise stateless.
//!
//! [`connect`] opens an authenticated client end to end and owns no
//! protocol logic: the ordering and the SASL dispatch live in
//! [`smtp_session_open`], the checks before a socket opens in [`prepare`]
//! (`stream` feature), which every runtime shares, so a runtime only pumps.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, a TLS connect
//! or upgrade fails.
//!
//! [`smtp_session_open`]: crate::session::smtp_session_open
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`SmtpClientStd`]: crate::client::std::SmtpClientStd
//! [`connect`]: crate::client::std::SmtpClientStd::connect
//! [`prepare`]: crate::client::connect::SmtpClientConnectOptions::prepare
//! [`greeting`]: SmtpClient::greeting
//! [`ehlo`]: SmtpClient::ehlo

#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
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

/// The handle a client runs its commands on by default, the first one a
/// host gives.
pub const HANDLE: Handle = Handle(0);

/// Emits the [`SmtpClient`] and [`SmtpClientAsync`] command surfaces
/// from a single list of delegations.
///
/// Both traits carry the same one-line bodies, differing only in
/// whether they hand back a value or a future. Writing them twice is how
/// two implementations of one thing drift apart, so the list is written
/// once and expanded twice.
///
/// The invocation opens with `|handle|`, the name its command expressions
/// give the stream they run on: each generated body binds it to
/// `self.handle()` first, hygiene keeping the expressions from naming
/// `self` themselves.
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
        /// Blocking SMTP command surface: implement [`run`] and inherit
        /// every command.
        ///
        /// [`SmtpClientStd`] implements it over pimalaya-stream's `NetHost`
        /// (`std` feature); a caller whose transport is its own (a JNI
        /// upcall bridge, a pre-authenticated proxy socket, an in-memory
        /// test double) implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Smtp`] vocabulary on
        /// the stream [`handle`] names, [`HANDLE`] by default.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine of
        /// another vocabulary, or a future that is no coroutine at all,
        /// compiles and panics at its first resume. The commands below run
        /// over [`Smtp`] only.
        ///
        /// SMTP has no tags, so a command failing after its write can
        /// leave the rest of its reply on the stream, where it would
        /// answer the next command. An implementation of [`run`] on its
        /// own host must do what [`SmtpClientStd`] does: once a command
        /// failed with an error whose [`is_connection_lost`] is true,
        /// refuse every command on that stream, with
        /// [`SmtpClientError::ConnectionLost`], until it is reconnected.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
        /// [`is_connection_lost`]: SmtpClientError::is_connection_lost
        /// [`SmtpClientStd`]: crate::client::std::SmtpClientStd
        pub trait SmtpClient {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as `SmtpClientStd` does with the read timeout
            /// of its `NetHost`, or a silent server holds a command for
            /// ever.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
            where
                F: Future<Output = Result<T, E>>,
                SmtpClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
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

        /// Async SMTP command surface, the [`SmtpClient`] twin for
        /// callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every command spawnable: a plain
        /// `async fn` in a trait cannot promise that the future it returns
        /// is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so
        /// `&mut Self` carries through. [`SmtpClient`] carries no such
        /// bound: a blocking call returns a value, and requiring `Send`
        /// there would exclude a client built on a thread-affine handle.
        ///
        /// An implementation of [`run`] refuses every command once one
        /// lost the connection, as [`SmtpClient`] says. A [`run`] future
        /// dropped before it completes (a timeout, a `select`) leaves a
        /// reply of its command on the stream, so an implementation must
        /// not run the next command on it: it opens a new stream, or
        /// refuses with io-free's [`RunGuard`], returned as a lost
        /// connection.
        ///
        /// [`run`]: Self::run
        /// [`RunGuard`]: io_free::run::RunGuard
        pub trait SmtpClientAsync: Send {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as `SmtpClientStd` does with the read timeout
            /// of its `NetHost`, or a silent server holds a command for
            /// ever.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, SmtpClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                SmtpClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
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

    /// Reads the initial server greeting. Call it once on a freshly
    /// opened connection.
    fn greeting() -> SmtpGreeting<'static> {
        smtp_greeting_get(IO, handle)
    }

    /// `EHLO <domain>` (RFC 5321 §4.1.1.1), returning the raw
    /// capability lines the server reports.
    fn ehlo(domain: SmtpEhloDomain<'_>) -> Vec<Cow<'static, str>> {
        smtp_ehlo(IO, handle, &domain)
    }

    /// `HELO <domain>` (RFC 5321 §4.1.1.1).
    ///
    /// Use [`ehlo`](Self::ehlo) on any modern server; fall back to HELO
    /// only when the server rejects EHLO with 500/502, which
    /// [`SmtpEhloError::Rejected`] reports.
    fn helo(domain: SmtpDomain<'_>) -> () {
        smtp_helo(IO, handle, &domain)
    }

    /// `STARTTLS` (RFC 3207).
    ///
    /// On success the caller upgrades the stream to TLS under the same
    /// handle and re-issues [`ehlo`](Self::ehlo); `SmtpClientStd::connect`
    /// does both, through [`smtp_session_open`]. Bytes the server sent past
    /// its 220 reply fail it with [`SmtpStartTlsError::Injection`]: the
    /// upgrade must not happen.
    ///
    /// [`smtp_session_open`]: crate::session::smtp_session_open
    fn starttls() -> () {
        smtp_start_tls(IO, handle)
    }

    /// `QUIT` (RFC 5321 §4.1.1.10).
    fn quit() -> () {
        smtp_quit(IO, handle)
    }

    /// SASL `AUTH` (RFC 4954) with the mechanism the credentials name:
    /// ANONYMOUS, LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 or SCRAM-SHA-256.
    ///
    /// `domain` is the one an EHLO refreshing the capabilities sends, when
    /// `opts.ensure_capabilities` asks for it. SCRAM credentials carry the
    /// client nonce, which RFC 5802 wants drawn from at least 18 bytes of
    /// cryptographic randomness. A mechanism this crate does not frame
    /// fails with [`SmtpAuthenticateError::UnsupportedMechanism`] before
    /// anything is written.
    fn authenticate(
        sasl: Sasl,
        domain: SmtpEhloDomain<'_>,
        opts: SmtpAuthenticateOptions,
    ) -> () {
        smtp_authenticate(IO, handle, sasl, &domain, &opts)
    }

    /// `MAIL FROM:<reverse-path>` (RFC 5321 §4.1.1.2).
    ///
    /// Pass an empty `parameters` vector for the bare form, non-empty
    /// entries for ESMTP parameters (`SIZE=`, `BODY=`, DSN).
    fn mail(
        reverse_path: SmtpReversePath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_mail(IO, handle, &reverse_path, &parameters)
    }

    /// `RCPT TO:<forward-path>` (RFC 5321 §4.1.1.3).
    ///
    /// Pass an empty `parameters` vector for the bare form, non-empty
    /// entries for ESMTP parameters (DSN `NOTIFY=`, `ORCPT=`).
    fn rcpt(
        forward_path: SmtpForwardPath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_rcpt(IO, handle, &forward_path, &parameters)
    }

    /// `DATA` followed by the body terminator (RFC 5321 §4.1.1.4). The
    /// coroutine dot-stuffs the message as it writes it, in requests of at
    /// most `WRITE_CHUNK` bytes.
    fn data(message: &[u8]) -> () {
        smtp_data(IO, handle, message)
    }

    /// `RSET` (RFC 5321 §4.1.1.5), aborting the current mail
    /// transaction.
    fn rset() -> () {
        smtp_rset(IO, handle)
    }

    /// `NOOP` (RFC 5321 §4.1.1.9).
    fn noop() -> () {
        smtp_noop(IO, handle)
    }

    /// Sends an arbitrary command line (without the trailing CRLF) and
    /// returns the server reply verbatim.
    ///
    /// Reserved for simple request/reply commands: DATA and STARTTLS
    /// switch the stream into a different mode and have their own
    /// methods. The line is sent unchecked: a CR or LF in it starts
    /// another command.
    fn raw(command: Cow<'_, str>) -> String {
        smtp_raw(IO, handle, &command)
    }

    /// A complete `MAIL FROM` / `RCPT TO` (one per recipient) / `DATA`
    /// exchange in one call.
    ///
    /// Returns the recipients the server refused, always none unless
    /// [`SmtpMessageSendOptions::skip_refused_recipients`] is set. After
    /// an error naming a refused command, `RSET` was sent and the
    /// client can send again.
    fn message_send(
        reverse_path: SmtpReversePath<'_>,
        forward_paths: Vec<SmtpForwardPath<'_>>,
        message: &[u8],
        options: SmtpMessageSendOptions,
    ) -> Vec<SmtpMessageSendRefusal> {
        smtp_message_send(IO, handle, &reverse_path, &forward_paths, message, &options)
    }
}
