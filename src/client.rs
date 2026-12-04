//! # SMTP client surfaces
//!
//! Two traits and one implementation of them. [`SmtpClient`] and
//! [`SmtpClientAsync`] carry the command surface: implement one `run`
//! method that pumps a coroutine against your transport, and inherit
//! every command. [`SmtpClientStd`] is the opinionated blocking
//! implementation, holding a single stream (any blocking `Read + Write`
//! impl).
//!
//! SMTP has no long-lived session context like IMAP: capabilities are
//! returned by [`greeting`] / [`ehlo`] and consumed by the caller, and
//! each coroutine is otherwise stateless.
//!
//! The bare [`new`] constructor takes a pre-connected stream; callers
//! handle TCP and TLS themselves. With one of the TLS feature flags
//! enabled (`rustls-ring`, `rustls-aws`, `native-tls`), [`connect`] is
//! also available and produces a ready-to-use authenticated client
//! end-to-end. It owns no protocol logic of its own: the ordering, the
//! scheme table and the SASL dispatch all live in [`smtp_session_open`],
//! and [`connect`] only answers its transport, read and write requests
//! with a [`Stream`].
//!
//! [`smtp_session_open`]: crate::session::smtp_session_open
//! [`Stream`]: pimalaya_stream::stream::Stream
//! [`new`]: SmtpClientStd::new
//! [`connect`]: SmtpClientStd::connect
//! [`greeting`]: SmtpClient::greeting
//! [`ehlo`]: SmtpClient::ehlo

use core::{any::Any, error::Error, fmt, future::Future, pin::pin};

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

use std::io::{self, Read, Write};

#[cfg(feature = "scram")]
use io_sasl::rfc5802::{SaslScramCreds, SaslScramOptions};
use secrecy::SecretString;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    coroutine::*,
    message::*,
    rfc3207::starttls::*,
    rfc5321::{
        SmtpDomain, SmtpEhloDomain, SmtpForwardPath, SmtpGreeting, SmtpParameter, SmtpReversePath,
        data::*, ehlo::*, greeting::*, helo::*, mail::*, noop::*, quit::*, raw::*, rcpt::*,
        rset::*,
    },
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::SMTP_MAX_REPLY_LEN,
    session::*,
};
use pimalaya_coroutine::{buffer::*, io::*, net::*, pump::*, vocab::Yields};

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
mod connect;

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
#[doc(inline)]
pub use connect::SmtpClientStdConnectOptions;

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
mod net;

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
#[doc(inline)]
pub use net::NetHost;

/// Errors returned by the client surfaces.
#[derive(Debug)]
pub enum SmtpClientError {
    /// The greeting coroutine failed.
    SmtpGreeting(SmtpGreetingGetError),
    /// The EHLO coroutine failed.
    Ehlo(SmtpEhloError),
    /// The HELO coroutine failed.
    Helo(SmtpHeloError),
    /// The STARTTLS coroutine failed.
    StartTls(SmtpStartTlsError),
    /// The AUTH ANONYMOUS coroutine failed.
    AuthAnonymous(SmtpAuthAnonymousError),
    /// The AUTH LOGIN coroutine failed.
    AuthLogin(SmtpAuthLoginError),
    /// The AUTH PLAIN coroutine failed.
    AuthPlain(SmtpAuthPlainError),
    /// The AUTH OAUTHBEARER coroutine failed.
    AuthOAuthBearer(SmtpAuthOauthbearerError),
    /// The AUTH XOAUTH2 coroutine failed.
    AuthXOAuth2(SmtpAuthXoauth2Error),
    /// The AUTH SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    AuthScramSha256(SmtpAuthScramSha256Error),
    /// The session-opening coroutine failed.
    SessionOpen(SmtpSessionOpenError),
    /// The MAIL FROM coroutine failed.
    Mail(SmtpMailError),
    /// The RCPT TO coroutine failed.
    Rcpt(SmtpRcptError),
    /// The DATA coroutine failed.
    Data(SmtpDataError),
    /// The NOOP coroutine failed.
    Noop(SmtpNoopError),
    /// The raw passthrough coroutine failed.
    Raw(SmtpRawError),
    /// The RSET coroutine failed.
    Rset(SmtpRsetError),
    /// The QUIT coroutine failed.
    Quit(SmtpQuitError),
    /// The composite message send coroutine failed.
    MessageSend(SmtpMessageSendError),
    /// The ALPN protocols were set both in the TLS options and in the
    /// session options of `SmtpClientStd::connect`, and differ: which
    /// to offer is ambiguous, so the connect fails before opening a
    /// socket.
    AlpnConflict {
        /// The protocols of `tls.rustls.alpn`.
        tls: Vec<String>,
        /// The protocols of `session.alpn`.
        session: Vec<String>,
    },
    /// The implementor's own transport failed.
    ///
    /// [`SmtpClientStd`] answers its I/O failures to the coroutine, so they
    /// come back in its error; this variant is for failures outside any
    /// coroutine, such as a JNI upcall, a runtime-specific socket error or
    /// a session completing without a stream.
    Transport(Box<dyn Error + Send + Sync>),
}

impl fmt::Display for SmtpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SmtpGreeting(err) => fmt::Display::fmt(err, f),
            Self::Ehlo(err) => fmt::Display::fmt(err, f),
            Self::Helo(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::AuthAnonymous(err) => fmt::Display::fmt(err, f),
            Self::AuthLogin(err) => fmt::Display::fmt(err, f),
            Self::AuthPlain(err) => fmt::Display::fmt(err, f),
            Self::AuthOAuthBearer(err) => fmt::Display::fmt(err, f),
            Self::AuthXOAuth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::Mail(err) => fmt::Display::fmt(err, f),
            Self::Rcpt(err) => fmt::Display::fmt(err, f),
            Self::Data(err) => fmt::Display::fmt(err, f),
            Self::Noop(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::Rset(err) => fmt::Display::fmt(err, f),
            Self::Quit(err) => fmt::Display::fmt(err, f),
            Self::MessageSend(err) => fmt::Display::fmt(err, f),
            Self::AlpnConflict { tls, session } => write!(
                f,
                "ALPN set in the TLS options as {tls:?} and in the session options as {session:?}"
            ),
            Self::Transport(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for SmtpClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SmtpGreeting(err) => err.source(),
            Self::Ehlo(err) => err.source(),
            Self::Helo(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::AuthAnonymous(err) => err.source(),
            Self::AuthLogin(err) => err.source(),
            Self::AuthPlain(err) => err.source(),
            Self::AuthOAuthBearer(err) => err.source(),
            Self::AuthXOAuth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::Mail(err) => err.source(),
            Self::Rcpt(err) => err.source(),
            Self::Data(err) => err.source(),
            Self::Noop(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::Rset(err) => err.source(),
            Self::Quit(err) => err.source(),
            Self::MessageSend(err) => err.source(),
            Self::AlpnConflict { .. } => None,
            Self::Transport(err) => err.source(),
        }
    }
}

impl From<SmtpGreetingGetError> for SmtpClientError {
    fn from(err: SmtpGreetingGetError) -> Self {
        Self::SmtpGreeting(err)
    }
}

impl From<SmtpEhloError> for SmtpClientError {
    fn from(err: SmtpEhloError) -> Self {
        Self::Ehlo(err)
    }
}

impl From<SmtpHeloError> for SmtpClientError {
    fn from(err: SmtpHeloError) -> Self {
        Self::Helo(err)
    }
}

impl From<SmtpStartTlsError> for SmtpClientError {
    fn from(err: SmtpStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<SmtpAuthAnonymousError> for SmtpClientError {
    fn from(err: SmtpAuthAnonymousError) -> Self {
        Self::AuthAnonymous(err)
    }
}

impl From<SmtpAuthLoginError> for SmtpClientError {
    fn from(err: SmtpAuthLoginError) -> Self {
        Self::AuthLogin(err)
    }
}

impl From<SmtpAuthPlainError> for SmtpClientError {
    fn from(err: SmtpAuthPlainError) -> Self {
        Self::AuthPlain(err)
    }
}

impl From<SmtpAuthOauthbearerError> for SmtpClientError {
    fn from(err: SmtpAuthOauthbearerError) -> Self {
        Self::AuthOAuthBearer(err)
    }
}

impl From<SmtpAuthXoauth2Error> for SmtpClientError {
    fn from(err: SmtpAuthXoauth2Error) -> Self {
        Self::AuthXOAuth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<SmtpAuthScramSha256Error> for SmtpClientError {
    fn from(err: SmtpAuthScramSha256Error) -> Self {
        Self::AuthScramSha256(err)
    }
}

impl From<SmtpSessionOpenError> for SmtpClientError {
    fn from(err: SmtpSessionOpenError) -> Self {
        Self::SessionOpen(err)
    }
}

impl From<SmtpMailError> for SmtpClientError {
    fn from(err: SmtpMailError) -> Self {
        Self::Mail(err)
    }
}

impl From<SmtpRcptError> for SmtpClientError {
    fn from(err: SmtpRcptError) -> Self {
        Self::Rcpt(err)
    }
}

impl From<SmtpDataError> for SmtpClientError {
    fn from(err: SmtpDataError) -> Self {
        Self::Data(err)
    }
}

impl From<SmtpNoopError> for SmtpClientError {
    fn from(err: SmtpNoopError) -> Self {
        Self::Noop(err)
    }
}

impl From<SmtpRawError> for SmtpClientError {
    fn from(err: SmtpRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<SmtpRsetError> for SmtpClientError {
    fn from(err: SmtpRsetError) -> Self {
        Self::Rset(err)
    }
}

impl From<SmtpQuitError> for SmtpClientError {
    fn from(err: SmtpQuitError) -> Self {
        Self::Quit(err)
    }
}

impl From<SmtpMessageSendError> for SmtpClientError {
    fn from(err: SmtpMessageSendError) -> Self {
        Self::MessageSend(err)
    }
}

/// Emits the [`SmtpClient`] and [`SmtpClientAsync`] command surfaces
/// from a single list of delegations.
///
/// Both traits carry the same one-line bodies, differing only in
/// whether they hand back a value or a future. Writing them twice is how
/// two implementations of one thing drift apart, so the list is written
/// once and expanded twice.
macro_rules! smtp_client_commands {
    (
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
        /// [`SmtpClientStd`] implements it over a `Read + Write` stream;
        /// a caller whose transport is its own (a JNI upcall bridge, a
        /// pre-authenticated proxy socket, an in-memory test double)
        /// implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Smtp`] vocabulary on
        /// the client's one stream, [`HANDLE`].
        ///
        /// [`run`]: Self::run
        pub trait SmtpClient {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
            where
                F: Future<Output = Result<T, E>>,
                SmtpClientError: From<E>;

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, SmtpClientError> {
                    self.run($coroutine)
                }
            )*
        }

        /// Async SMTP command surface, the [`SmtpClient`] twin for
        /// callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every command spawnable.
        ///
        /// [`run`]: Self::run
        pub trait SmtpClientAsync: Send {
            /// Runs a coroutine to completion, answering its reads and
            /// writes against the transport.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, SmtpClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                SmtpClientError: From<E>;

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, SmtpClientError>> + Send {
                    async move { self.run($coroutine).await }
                }
            )*
        }
    };
}

/// The vocabulary token every client command runs with.
pub const IO: Io<Smtp> = Io::new();

/// The handle of a client's one stream.
pub const HANDLE: Handle = Handle(0);

smtp_client_commands! {
    /// Reads the initial server greeting. Call it once on a freshly
    /// opened connection.
    fn greeting() -> SmtpGreeting<'static> {
        smtp_greeting_get(IO, HANDLE)
    }

    /// `EHLO <domain>` (RFC 5321 §4.1.1.1), returning the raw
    /// capability lines the server reports.
    fn ehlo(domain: SmtpEhloDomain<'_>) -> Vec<Cow<'static, str>> {
        smtp_ehlo(IO, HANDLE, &domain)
    }

    /// `HELO <domain>` (RFC 5321 §4.1.1.1).
    ///
    /// Use [`ehlo`](Self::ehlo) on any modern server; fall back to HELO
    /// only when the server rejects EHLO with 500/502, which
    /// [`SmtpEhloError::Rejected`] reports.
    fn helo(domain: SmtpDomain<'_>) -> () {
        smtp_helo(IO, HANDLE, &domain)
    }

    /// `STARTTLS` (RFC 3207).
    ///
    /// On success the caller upgrades the underlying socket to TLS,
    /// hands the upgraded stream to the client (for [`SmtpClientStd`],
    /// [`set_stream`](SmtpClientStd::set_stream)) and re-issues
    /// [`ehlo`](Self::ehlo). Bytes the server sent past its 220 reply
    /// fail it with [`SmtpStartTlsError::Injection`]: the upgrade must not
    /// happen.
    fn starttls() -> () {
        smtp_start_tls(IO, HANDLE)
    }

    /// `QUIT` (RFC 5321 §4.1.1.10).
    fn quit() -> () {
        smtp_quit(IO, HANDLE)
    }

    /// SASL `AUTH ANONYMOUS` (RFC 4505).
    ///
    /// The optional trace token is sent in cleartext for server-side
    /// logging; do not put credentials in it.
    fn auth_anonymous(trace: Option<&str>, domain: SmtpEhloDomain<'_>) -> () {
        smtp_auth_anonymous(IO, HANDLE, trace, &domain, &SmtpAuthAnonymousOptions::default())
    }

    /// SASL `AUTH LOGIN` (legacy mechanism).
    ///
    /// Prefer [`auth_plain`](Self::auth_plain) or
    /// [`auth_scram_sha256`](Self::auth_scram_sha256) when the server
    /// supports them.
    fn auth_login(
        login: &str,
        password: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_login(IO, HANDLE, login, password, &domain, &SmtpAuthLoginOptions::default())
    }

    /// SASL `AUTH PLAIN` (RFC 4616).
    fn auth_plain(
        authzid: Option<&str>,
        authcid: &str,
        password: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_plain(
            IO,
            HANDLE,
            authzid,
            authcid,
            password,
            &domain,
            &SmtpAuthPlainOptions::default(),
        )
    }

    /// SASL `AUTH OAUTHBEARER` (RFC 7628). Channel must be
    /// TLS-protected.
    ///
    /// `host` and `port` travel verbatim in the GS2 header and should
    /// match the server the stream is connected to.
    fn auth_oauthbearer(
        username: &str,
        host: &str,
        port: u16,
        token: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_oauthbearer(
            IO,
            HANDLE,
            username,
            host,
            port,
            token,
            &domain,
            &SmtpAuthOauthbearerOptions::default(),
        )
    }

    /// SASL `AUTH XOAUTH2` (Google's pre-standard OAuth 2.0 mechanism).
    /// Channel must be TLS-protected.
    ///
    /// Prefer [`auth_oauthbearer`](Self::auth_oauthbearer) on servers
    /// supporting both.
    fn auth_xoauth2(
        username: &str,
        token: &SecretString,
        domain: SmtpEhloDomain<'_>,
    ) -> () {
        smtp_auth_xoauth2(IO, HANDLE, username, token, &domain, &SmtpAuthXoauth2Options::default())
    }

    /// SASL `AUTH SCRAM-SHA-256` (RFC 7677).
    ///
    /// The credentials carry the client nonce, which RFC 5802 wants
    /// drawn from at least 18 bytes of cryptographic randomness, and the
    /// channel binding deciding whether the exchange announces
    /// `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`. The options bound the
    /// iteration count the server may announce.
    #[cfg(feature = "scram")]
    fn auth_scram_sha256(
        creds: SaslScramCreds,
        domain: SmtpEhloDomain<'_>,
        opts: SaslScramOptions,
    ) -> () {
        smtp_auth_scram_sha256(
            IO,
            HANDLE,
            creds,
            &domain,
            &SmtpAuthScramSha256Options {
                scram: opts,
                ..Default::default()
            },
        )
    }

    /// `MAIL FROM:<reverse-path>` (RFC 5321 §4.1.1.2).
    ///
    /// Pass an empty `parameters` vector for the bare form, non-empty
    /// entries for ESMTP parameters (`SIZE=`, `BODY=`, DSN).
    fn mail(
        reverse_path: SmtpReversePath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_mail(IO, HANDLE, &reverse_path, &parameters)
    }

    /// `RCPT TO:<forward-path>` (RFC 5321 §4.1.1.3).
    ///
    /// Pass an empty `parameters` vector for the bare form, non-empty
    /// entries for ESMTP parameters (DSN `NOTIFY=`, `ORCPT=`).
    fn rcpt(
        forward_path: SmtpForwardPath<'_>,
        parameters: Vec<SmtpParameter<'_>>,
    ) -> () {
        smtp_rcpt(IO, HANDLE, &forward_path, &parameters)
    }

    /// `DATA` followed by the body terminator (RFC 5321 §4.1.1.4). The
    /// coroutine dot-stuffs the message as it writes it, in requests of at
    /// most `WRITE_CHUNK` bytes.
    fn data(message: &[u8]) -> () {
        smtp_data(IO, HANDLE, message)
    }

    /// `RSET` (RFC 5321 §4.1.1.5), aborting the current mail
    /// transaction.
    fn rset() -> () {
        smtp_rset(IO, HANDLE)
    }

    /// `NOOP` (RFC 5321 §4.1.1.9).
    fn noop() -> () {
        smtp_noop(IO, HANDLE)
    }

    /// Sends an arbitrary command line (without the trailing CRLF) and
    /// returns the server reply verbatim.
    ///
    /// Reserved for simple request/reply commands: DATA and STARTTLS
    /// switch the stream into a different mode and have their own
    /// methods. The line is sent unchecked: a CR or LF in it starts
    /// another command.
    fn raw(command: Cow<'_, str>) -> String {
        smtp_raw(IO, HANDLE, &command)
    }

    /// A complete `MAIL FROM` / `RCPT TO` (one per recipient) / `DATA`
    /// exchange in one call.
    ///
    /// Returns the recipients the server refused, always none unless
    /// [`SmtpMessageSendOptions::skip_refused_recipients`] is set. After
    /// an error naming a refused command, `RSET` was sent and the
    /// client can send again.
    fn send(
        reverse_path: SmtpReversePath<'_>,
        forward_paths: Vec<SmtpForwardPath<'_>>,
        message: &[u8],
        options: SmtpMessageSendOptions,
    ) -> Vec<SmtpMessageSendRefusal> {
        smtp_message_send(IO, HANDLE, &reverse_path, &forward_paths, message, &options)
    }
}

const READ_BUFFER_SIZE: usize = 16 * 1024;

/// Twice the longest reply, so that a reply too long fails in its
/// coroutine, past [`SMTP_MAX_REPLY_LEN`], before the buffer is full.
const READ_BUFFER_LIMIT: usize = 2 * SMTP_MAX_REPLY_LEN;

// NOTE: both are protocol constants rather than client state, so they
// live next to the scheme table in the session module and stay reachable
// without the client feature. Re-exported here because config layers
// already reach for them through this path.
pub use crate::session::{default_alpn, default_port};

/// Std-blocking SMTP client wrapping a single boxed stream and the
/// buffer the coroutines read its replies in.
///
/// The buffer holds bytes read from the stream and not yet consumed, so
/// the two are swapped together: [`set_stream`] is the only way to
/// replace the stream, and it drops the buffer with the old one.
///
/// [`set_stream`]: SmtpClientStd::set_stream
pub struct SmtpClientStd {
    stream: Box<dyn SmtpStream>,
    buffer: ReadBuffer,
}

impl SmtpClient for SmtpClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, SmtpClientError>
    where
        F: Future<Output = Result<T, E>>,
        SmtpClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Smtp, F, _>::new(coroutine, &mut self.buffer);

        while let Some((ask, answer)) = pump.resume() {
            match ask {
                SmtpYield::Read((handle, _)) => {
                    read(answer, handle, |spare| {
                        self.stream.read(spare).map_err(NetError::failed)
                    });
                }
                SmtpYield::Write((_, bytes)) => {
                    let written = write(&mut *self.stream, &bytes);
                    answer.reply(SmtpReply::Write(written));
                }
                SmtpYield::Connect(_) => answer.fail::<NetConnect>(other_transport()),
                SmtpYield::TlsUpgrade(_) => answer.fail::<NetTlsUpgrade>(other_transport()),
            }
        }

        Ok(pump.output()?)
    }
}

/// A connected client answering a request for another transport.
fn other_transport() -> NetError {
    let err = io::Error::other("SMTP command asked for another transport");
    NetError::failed(err)
}

impl SmtpClientStd {
    /// Builds a client around `stream`. The caller is responsible for opening
    /// the connection (TCP, TLS handshake if needed, STARTTLS upgrade if
    /// needed).
    pub fn new<S: Read + Write + Send + 'static>(stream: S) -> Self {
        Self {
            stream: Box::new(stream),
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
        }
    }

    /// Default ALPN protocol identifier offered during the TLS handshake for
    /// SMTP submission connections (RFC 7595 registers the `smtp` token).
    /// Exposed so config-based callers can use it as a serde default and so
    /// wizard/discovery code shares a single source of truth.
    ///
    /// Delegates to [`session::default_alpn`], where the protocol
    /// constants live; a caller without the client feature reaches them
    /// there.
    ///
    /// [`session::default_alpn`]: crate::session::default_alpn
    pub fn default_alpn() -> Vec<String> {
        default_alpn()
    }

    /// Default SMTP port for `scheme`: 465 for `smtps`, 25 otherwise.
    ///
    /// Delegates to [`session::default_port`], where the scheme table
    /// lives.
    ///
    /// [`session::default_port`]: crate::session::default_port
    pub fn default_port(scheme: &str) -> u16 {
        default_port(scheme)
    }

    /// The wrapped stream every coroutine is pumped against, to tune it
    /// (a read timeout through [`as_any_mut`], for instance).
    ///
    /// Bytes read from it here bypass the client's buffer and are lost to
    /// the coroutines. Replace the stream with [`set_stream`] only, not
    /// through a downcast: the buffer would keep the old stream's bytes.
    ///
    /// [`as_any_mut`]: SmtpStream::as_any_mut
    /// [`set_stream`]: SmtpClientStd::set_stream
    pub fn stream_mut(&mut self) -> &mut dyn SmtpStream {
        self.stream.as_mut()
    }

    /// Replaces the underlying stream; useful after a caller-managed TLS
    /// upgrade or reconnection. Bytes read from the old stream and left
    /// unread are dropped with it, so none is ever read as the new
    /// stream's, the plaintext a STARTTLS injection left included.
    pub fn set_stream<S: Read + Write + Send + 'static>(&mut self, stream: S) {
        self.stream = Box::new(stream);
        self.buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
    }
}

impl fmt::Debug for SmtpClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpClientStd").finish_non_exhaustive()
    }
}

/// Marker for everything the client can run against; auto-implemented for any
/// blocking `Read + Write + Send + 'static` impl. The `Send` supertrait flows
/// the auto-trait through the `Box<dyn SmtpStream>` type erasure so
/// `SmtpClientStd` can travel between threads.  [`as_any_mut`] lets specialized
/// callers (e.g. byte-level proxies that need [`Stream::set_read_timeout`])
/// downcast the stream [`stream_mut`] lends back to its concrete type.
///
/// [`as_any_mut`]: SmtpStream::as_any_mut
/// [`stream_mut`]: SmtpClientStd::stream_mut
/// [`Stream::set_read_timeout`]: pimalaya_stream::stream::Stream::set_read_timeout
pub trait SmtpStream: Read + Write + Send + Any {
    /// Downcasts the boxed stream back to its concrete type.
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

impl<T: Read + Write + Send + Any> SmtpStream for T {
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Answers a read with what `read` put in the free space of `handle`.
///
/// A full buffer or a failed read goes to the coroutine as a [`NetError`].
pub(crate) fn read<V, B>(
    mut answer: Answer<'_, V, B>,
    handle: Handle,
    read: impl FnOnce(&mut [u8]) -> Result<usize, NetError>,
) where
    V: Yields<NetRead>,
    B: HostBuffers,
{
    match answer.spare(handle) {
        Ok(spare) => match read(spare) {
            Ok(n) => answer.filled(handle, n),
            Err(err) => answer.fail::<NetRead>(err),
        },
        Err(err) => answer.fail::<NetRead>(err.into()),
    }
}

/// Writes `bytes` whole, then flushes them.
///
/// The coroutine reads the reply once its write is answered, so a write
/// answered `Ok` must have reached the transport: a stream buffering its
/// writes, as a TLS session does, would otherwise keep the command from
/// the peer, or report its failure only on the next call.
pub(crate) fn write<S: Write + ?Sized>(stream: &mut S, bytes: &[u8]) -> Result<(), NetError> {
    stream.write_all(bytes).map_err(NetError::failed)?;
    stream.flush().map_err(NetError::failed)
}
