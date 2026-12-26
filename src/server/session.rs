//! # SMTP and LMTP server session
//!
//! [`SmtpServerSession::serve`] runs a whole SMTP submission or LMTP session
//! over the [`SmtpServer`] requests: the reads, writes and TLS upgrade of the
//! stream, and what only the host decides (credentials, sender, recipient,
//! message).
//!
//! The host ends the session with a 421, given as a reply to any decision or
//! on [`SmtpServerClose`], asked once it interrupted a read
//! (`NetError::Interrupted`).
//!
//! What the host decides routes to one slot, [`SmtpServerHost`], so an
//! application's catalogue (io-free's `app!`) holds a session with a net
//! module and a module serving that slot.
//!
//! Pipelined commands (RFC 2920) are answered in order, in one write before
//! each read. Message data is dot-unstuffed across reads, a line or message
//! over its cap dropped as it comes: the host's buffer stays bounded.

use core::{error::Error, fmt, mem, pin::pin};

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use base64_codec::codec::Base64Codec;
use bounded_static::IntoBoundedStatic;
use io_free::{
    buffer::{Handle, ReadBufferNone, ReadView},
    io::Io,
    pump::{Pump, PumpState},
    slot::Route,
    vocab,
    vocab::{Request, Yields},
};
use io_net::{NetAsk, NetError, NetRead, NetWrite, tls::NetTlsAccept};
use io_sasl::server::{
    SaslClientResponse, SaslServerCredentials, SaslServerError, SaslServerIdentity,
    SaslServerMechanism, SaslServerReply, SaslServerVocab, SaslServerYield, sasl_server,
};
use log::debug;
use memchr::memchr;

use crate::{
    rfc5321::{
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
    },
    server::{
        command::{
            SmtpServerBody, SmtpServerCommand, SmtpServerCommandError, SmtpServerMailParams,
            SmtpServerRcptParams,
        },
        reply::SmtpServerReply,
    },
};

/// Line length cap of `AUTH` commands and responses (RFC 4954 §4).
pub const SMTP_SERVER_MAX_AUTH_LINE_LEN: usize = 12288;

/// Why a session ended other than by QUIT.
#[derive(Clone, Debug)]
pub enum SmtpServerError {
    /// The client closed the stream without QUIT.
    Eof,
    /// The client failed too many commands; 421 was written.
    TooManyErrors,
    /// An SMTP message was answered with no reply or with several.
    UnexpectedVerdict,
    /// The session already served its connection.
    Closed,
    /// The host failed a read, a write or the TLS upgrade.
    Net(NetError),
}

impl fmt::Display for SmtpServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("SMTP client closed the connection"),
            Self::TooManyErrors => f.write_str("SMTP client failed too many commands"),
            Self::UnexpectedVerdict => {
                f.write_str("SMTP message answered with no reply or with several")
            }
            Self::Closed => f.write_str("SMTP server session already ended"),
            Self::Net(_) => f.write_str("SMTP server session failed"),
        }
    }
}

impl Error for SmtpServerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for SmtpServerError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

/// The protocol a session speaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmtpServerMode {
    /// SMTP, submission included (RFC 5321, RFC 6409).
    Smtp,
    /// LMTP (RFC 2033): `LHLO`, one reply per recipient after DATA.
    Lmtp,
}

/// Extensions a session advertises.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerExtensions {
    /// PIPELINING (RFC 2920).
    pub pipelining: bool,
    /// 8BITMIME (RFC 6152).
    pub eight_bit_mime: bool,
    /// SMTPUTF8 (RFC 6531).
    pub smtputf8: bool,
    /// ENHANCEDSTATUSCODES (RFC 2034).
    pub enhanced_status_codes: bool,
    /// DSN (RFC 3461).
    pub dsn: bool,
    /// STARTTLS (RFC 3207), advertised while TLS is not active.
    pub starttls: bool,
}

impl Default for SmtpServerExtensions {
    fn default() -> Self {
        Self {
            pipelining: true,
            eight_bit_mime: true,
            smtputf8: true,
            enhanced_status_codes: true,
            dsn: true,
            starttls: false,
        }
    }
}

/// Session configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerConfig {
    /// The host name of the greeting, the EHLO reply and the TLS upgrade.
    pub hostname: String,
    /// The SIZE cap in bytes (RFC 1870), 0 for none.
    pub max_message_size: u64,
    /// The recipient cap of one transaction.
    pub max_recipients: usize,
    /// The command line cap, CRLF included (RFC 5321 §4.5.3.1.4).
    ///
    /// AUTH lines get [`SMTP_SERVER_MAX_AUTH_LINE_LEN`] at least.
    pub max_line_len: usize,
    /// Failed commands before a 421 that closes the session, 0 for none.
    pub max_errors: usize,
    /// The extensions advertised.
    pub extensions: SmtpServerExtensions,
    /// The SASL mechanisms advertised, none disabling AUTH.
    pub auth_mechanisms: Vec<SaslServerMechanism>,
    /// Whether MAIL needs a prior successful AUTH.
    pub auth_required: bool,
    /// Whether AUTH needs TLS.
    pub auth_requires_tls: bool,
    /// Whether the stream is already TLS (implicit TLS).
    pub tls_active: bool,
}

impl Default for SmtpServerConfig {
    fn default() -> Self {
        Self {
            hostname: String::from("localhost"),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            max_line_len: 512,
            max_errors: 10,
            extensions: SmtpServerExtensions::default(),
            auth_mechanisms: vec![SaslServerMechanism::Plain, SaslServerMechanism::Login],
            auth_required: false,
            auth_requires_tls: true,
            tls_active: false,
        }
    }
}

/// An authenticated identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerIdentity {
    /// The authorization identity, if the client asked for one.
    pub authzid: Option<String>,
    /// The authentication identity.
    pub authcid: String,
}

/// A sender, as MAIL gives it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerSender {
    /// The sender.
    pub reverse_path: SmtpReversePath<'static>,
    /// The MAIL parameters.
    pub params: SmtpServerMailParams,
}

/// A recipient, as RCPT gives it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerRecipient {
    /// The recipient.
    pub forward_path: SmtpForwardPath<'static>,
    /// Its parameters.
    pub params: SmtpServerRcptParams,
}

/// The envelope of a received message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerEnvelope {
    /// The domain the client greeted with.
    pub helo: String,
    /// The authenticated identity, if any.
    pub identity: Option<SmtpServerIdentity>,
    /// Whether the message came over TLS.
    pub tls: bool,
    /// The sender.
    pub reverse_path: SmtpReversePath<'static>,
    /// The MAIL parameters.
    pub params: SmtpServerMailParams,
    /// The accepted recipients, in order.
    pub recipients: Vec<SmtpServerRecipient>,
}

/// A received message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpServerMessage {
    /// The envelope.
    pub envelope: SmtpServerEnvelope,
    /// The message, dot-unstuffed, without its terminator.
    pub data: Vec<u8>,
}

/// The host's answer to credentials, a sender or a recipient.
///
/// A 421 ends the session (RFC 5321 §3.8).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmtpServerVerdict {
    /// Accepts, with the default reply.
    Accept,
    /// Answers with this reply, a 2xx one accepting.
    Reply(SmtpServerReply),
}

/// The host's answer to a message.
///
/// A 421 ends the session (RFC 5321 §3.8), once every reply is written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmtpServerDelivery {
    /// Accepts, with the default reply, once per recipient in LMTP.
    Accept,
    /// Answers with this reply, once per recipient in LMTP.
    Reply(SmtpServerReply),
    /// One reply per accepted recipient, a missing one written as `451 4.3.0`.
    ///
    /// SMTP takes exactly one.
    Replies(Vec<SmtpServerReply>),
}

/// Asks whether credentials are valid.
pub enum SmtpServerCredentialsVerify {}

impl Request for SmtpServerCredentialsVerify {
    type Params = SaslServerCredentials;
    type Output<'a> = SmtpServerVerdict;
}

/// Asks whether to accept a sender.
pub enum SmtpServerSenderAccept {}

impl Request for SmtpServerSenderAccept {
    type Params = SmtpServerSender;
    type Output<'a> = SmtpServerVerdict;
}

/// Asks whether to accept a recipient.
pub enum SmtpServerRecipientAccept {}

impl Request for SmtpServerRecipientAccept {
    type Params = SmtpServerRecipient;
    type Output<'a> = SmtpServerVerdict;
}

/// Asks whether to accept a message, one reply per recipient in LMTP.
pub enum SmtpServerMessageDeliver {}

impl Request for SmtpServerMessageDeliver {
    type Params = SmtpServerMessage;
    type Output<'a> = SmtpServerDelivery;
}

/// Asks, after the host interrupted a read, the reply ending the session, a
/// 421 (RFC 5321 §3.8), or none to read on.
pub enum SmtpServerClose {}

impl Request for SmtpServerClose {
    type Params = ();
    type Output<'a> = Option<SmtpServerReply>;
}

/// What serving a session asks of a host.
///
/// STARTTLS asks the server side of the handshake with no ALPN protocol: the
/// host brings its own certificate.
pub trait SmtpServerIo:
    Yields<NetRead>
    + Yields<NetWrite>
    + Yields<NetTlsAccept>
    + Yields<SmtpServerCredentialsVerify>
    + Yields<SmtpServerSenderAccept>
    + Yields<SmtpServerRecipientAccept>
    + Yields<SmtpServerMessageDeliver>
    + Yields<SmtpServerClose>
{
}

impl<V> SmtpServerIo for V where
    V: Yields<NetRead>
        + Yields<NetWrite>
        + Yields<NetTlsAccept>
        + Yields<SmtpServerCredentialsVerify>
        + Yields<SmtpServerSenderAccept>
        + Yields<SmtpServerRecipientAccept>
        + Yields<SmtpServerMessageDeliver>
        + Yields<SmtpServerClose>
{
}

vocab! {
    SmtpServer, SmtpServerYield, SmtpServerOutput {
        Read(NetRead),
        Write(NetWrite),
        TlsAccept(NetTlsAccept),
        CredentialsVerify(SmtpServerCredentialsVerify),
        SenderAccept(SmtpServerSenderAccept),
        RecipientAccept(SmtpServerRecipientAccept),
        MessageDeliver(SmtpServerMessageDeliver),
        Close(SmtpServerClose),
    }
}

vocab! {
    SmtpServerHost, SmtpServerHostYield, SmtpServerHostOutput {
        CredentialsVerify(SmtpServerCredentialsVerify),
        SenderAccept(SmtpServerSenderAccept),
        RecipientAccept(SmtpServerRecipientAccept),
        MessageDeliver(SmtpServerMessageDeliver),
        Close(SmtpServerClose),
    }
}

/// What only the host decides goes to [`SmtpServerHost`], the network
/// requests to io-net's own slot.
macro_rules! host_route {
    ($($q:ty),* $(,)?) => {
        $(
            impl Route for $q {
                type Slot = SmtpServerHost;
            }
        )*
    };
}

host_route!(
    SmtpServerCredentialsVerify,
    SmtpServerSenderAccept,
    SmtpServerRecipientAccept,
    SmtpServerMessageDeliver,
    SmtpServerClose,
);

/// I/O-free SMTP and LMTP server session, for one connection.
pub struct SmtpServerSession {
    mode: SmtpServerMode,
    config: SmtpServerConfig,
    output: Vec<u8>,
    helo: Option<String>,
    extended: bool,
    identity: Option<SmtpServerIdentity>,
    tls: bool,
    txn: Option<Transaction>,
    errors: usize,
    discarding: bool,
    served: bool,
    close: Option<Result<(), SmtpServerError>>,
}

impl SmtpServerSession {
    /// Builds a session; serving it writes the greeting first.
    pub fn new(mode: SmtpServerMode, config: SmtpServerConfig) -> Self {
        Self {
            mode,
            tls: config.tls_active,
            config,
            output: Vec::new(),
            helo: None,
            extended: false,
            identity: None,
            txn: None,
            errors: 0,
            discarding: false,
            served: false,
            close: None,
        }
    }

    /// The protocol spoken.
    pub fn mode(&self) -> SmtpServerMode {
        self.mode
    }

    /// The domain of the last hello command.
    pub fn helo(&self) -> Option<&str> {
        self.helo.as_deref()
    }

    /// The authenticated identity.
    pub fn identity(&self) -> Option<&SmtpServerIdentity> {
        self.identity.as_ref()
    }

    /// Whether the stream is TLS.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Serves the connection of `handle` to its end, `Ok` after QUIT or once
    /// the host ended it.
    ///
    /// A session serves once: serving it again fails with
    /// [`SmtpServerError::Closed`], asking nothing.
    pub async fn serve<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), SmtpServerError> {
        if mem::replace(&mut self.served, true) {
            return Err(SmtpServerError::Closed);
        }

        let protocol = match self.mode {
            SmtpServerMode::Smtp => "ESMTP",
            SmtpServerMode::Lmtp => "LMTP",
        };
        let text = format!("{} {protocol} ready", self.config.hostname);
        self.reply(220, None, &text);

        let mut phase = Phase::Command;

        loop {
            if let Some(result) = self.close.take() {
                self.flush(io, handle).await?;
                return result;
            }

            phase = match phase {
                Phase::Command => self.read_command(io, handle).await?,
                Phase::Data(data) => self.read_data(io, handle, data).await?,
            };
        }
    }

    async fn read_command<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<Phase, SmtpServerError> {
        let max_line_len = self.config.max_line_len;
        let discarding = &mut self.discarding;

        let line = io.peek(handle, |mut view| {
            let rest = view.data();
            let is_auth = rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"AUTH ");
            let limit = if is_auth {
                max_line_len.max(SMTP_SERVER_MAX_AUTH_LINE_LEN)
            } else {
                max_line_len
            };

            take_line(&mut view, discarding, limit, SmtpServerCommand::parse)
        });

        match line.await {
            Line::Incomplete => self.fill(io, handle).await?,
            Line::TooLong => self.error(500, (5, 5, 2), "Line too long"),
            Line::Complete(command) => return self.command(io, handle, command).await,
        }

        Ok(Phase::Command)
    }

    /// Reads one response of an AUTH exchange, `None` when it was refused or
    /// the host ended the session.
    async fn read_auth_response<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<Option<SaslClientResponse>, SmtpServerError> {
        loop {
            let discarding = &mut self.discarding;

            let line = io.peek(handle, |mut view| {
                take_line(
                    &mut view,
                    discarding,
                    SMTP_SERVER_MAX_AUTH_LINE_LEN,
                    |line| {
                        if line == b"*" {
                            return Some(SaslClientResponse::Cancel);
                        }

                        let mut decoded = Vec::new();

                        Base64Codec::default()
                            .decode_vec(line, &mut decoded)
                            .then_some(SaslClientResponse::Response(decoded))
                    },
                )
            });

            match line.await {
                Line::Incomplete => {
                    self.fill(io, handle).await?;

                    if self.close.is_some() {
                        return Ok(None);
                    }
                }
                Line::TooLong => {
                    self.error(500, (5, 5, 2), "Line too long");
                    return Ok(None);
                }
                Line::Complete(None) => {
                    self.error(501, (5, 5, 2), "Invalid base64 data");
                    return Ok(None);
                }
                Line::Complete(Some(response)) => return Ok(Some(response)),
            }
        }
    }

    async fn read_data<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        mut data: Data,
    ) -> Result<Phase, SmtpServerError> {
        let max = self.config.max_message_size;

        if !io.peek(handle, |mut view| data.read(&mut view, max)).await {
            self.fill(io, handle).await?;
            return Ok(Phase::Data(data));
        }

        self.message(io, data).await?;
        Ok(Phase::Command)
    }

    /// Writes the pending replies, then reads more bytes, or asks an
    /// interrupting host whether the session ends.
    async fn fill<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), SmtpServerError> {
        self.flush(io, handle).await?;

        match io.read(handle, |view| view.eof()).await {
            Ok(false) => Ok(()),
            Ok(true) => {
                debug!("smtp client closed the connection");
                Err(SmtpServerError::Eof)
            }
            Err(NetError::Interrupted) => {
                let close = io.r#yield::<SmtpServerClose, _, _>((), |reply| reply);

                if let Some(reply) = close.await {
                    self.write(&reply);
                    self.end();
                }

                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    async fn flush<V: SmtpServerIo>(&mut self, io: Io<V>, handle: Handle) -> Result<(), NetError> {
        let output = mem::take(&mut self.output);
        io.write_owned(handle, output).await
    }

    async fn message<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        data: Data,
    ) -> Result<(), SmtpServerError> {
        let Some(txn) = self.txn.take() else {
            return Ok(());
        };

        if data.too_big {
            debug!("smtp message over the size cap refused");
            let text = "Message size exceeds fixed maximum message size";
            self.reply(552, Some((5, 3, 4)), text);
            return Ok(());
        }

        debug!("smtp message received");
        let count = txn.recipients.len();

        let envelope = SmtpServerEnvelope {
            helo: self.helo.clone().unwrap_or_default(),
            identity: self.identity.clone(),
            tls: self.tls,
            reverse_path: txn.reverse_path,
            params: txn.params,
            recipients: txn.recipients,
        };
        let message = SmtpServerMessage {
            envelope,
            data: data.bytes,
        };
        let check = io.r#yield::<SmtpServerMessageDeliver, _, _>(message, |verdict| verdict);

        match (self.mode, check.await) {
            (SmtpServerMode::Smtp, SmtpServerDelivery::Accept) => {
                self.reply(250, Some((2, 0, 0)), "Message accepted");
            }
            (SmtpServerMode::Smtp, SmtpServerDelivery::Reply(reply)) => self.answer(&reply),
            (SmtpServerMode::Smtp, SmtpServerDelivery::Replies(replies)) => {
                let [reply] = replies.as_slice() else {
                    return Err(SmtpServerError::UnexpectedVerdict);
                };

                self.answer(reply);
            }
            (SmtpServerMode::Lmtp, SmtpServerDelivery::Accept) => {
                for _ in 0..count {
                    self.reply(250, Some((2, 1, 5)), "Delivered");
                }
            }
            (SmtpServerMode::Lmtp, SmtpServerDelivery::Reply(reply)) => {
                for _ in 0..count {
                    self.answer(&reply);
                }
            }
            (SmtpServerMode::Lmtp, SmtpServerDelivery::Replies(replies)) => {
                for i in 0..count {
                    match replies.get(i) {
                        Some(reply) => self.answer(reply),
                        None => self.reply(451, Some((4, 3, 0)), "No delivery status"),
                    }
                }
            }
        }

        Ok(())
    }

    async fn command<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        command: Result<SmtpServerCommand, SmtpServerCommandError>,
    ) -> Result<Phase, SmtpServerError> {
        let command = match command {
            Ok(command) => command,
            Err(err) => {
                self.refuse(err);
                return Ok(Phase::Command);
            }
        };

        let lmtp = self.mode == SmtpServerMode::Lmtp;

        match command {
            SmtpServerCommand::Ehlo(_) | SmtpServerCommand::Helo(_) if lmtp => {
                self.error(500, (5, 5, 1), "Use LHLO");
            }
            SmtpServerCommand::Lhlo(_) if !lmtp => {
                self.error(500, (5, 5, 1), "Command unrecognized");
            }
            SmtpServerCommand::Ehlo(domain) | SmtpServerCommand::Lhlo(domain) => {
                self.reset_hello();
                self.helo = Some(domain);
                self.extended = true;
                let reply = self.ehlo_reply();
                self.write(&reply);
            }
            SmtpServerCommand::Helo(domain) => {
                self.reset_hello();
                self.helo = Some(domain);
                let text = self.config.hostname.clone();
                self.reply(250, None, &text);
            }
            SmtpServerCommand::Mail {
                reverse_path,
                params,
            } => self.mail(io, reverse_path, params).await,
            SmtpServerCommand::Rcpt {
                forward_path,
                params,
            } => self.rcpt(io, forward_path, params).await,
            SmtpServerCommand::Data => match &self.txn {
                None => self.error(503, (5, 5, 1), "Need MAIL command"),
                Some(txn) if txn.recipients.is_empty() => {
                    self.error(554, (5, 5, 1), "No valid recipients");
                }
                Some(_) => {
                    self.reply(354, None, "Start mail input; end with <CRLF>.<CRLF>");
                    return Ok(Phase::Data(Data::default()));
                }
            },
            SmtpServerCommand::Rset => {
                self.txn = None;
                self.reply(250, Some((2, 0, 0)), "OK");
            }
            SmtpServerCommand::Noop => self.reply(250, Some((2, 0, 0)), "OK"),
            SmtpServerCommand::Quit => {
                let text = format!("{} closing connection", self.config.hostname);
                self.reply(221, Some((2, 0, 0)), &text);
                self.close = Some(Ok(()));
            }
            SmtpServerCommand::Vrfy(_) => {
                let text = "Cannot VRFY user, but will accept message and attempt delivery";
                self.reply(252, Some((2, 5, 0)), text);
            }
            SmtpServerCommand::Help(_) => {
                self.reply(214, Some((2, 0, 0)), "See RFC 5321");
            }
            SmtpServerCommand::StartTls => self.starttls(io, handle).await?,
            SmtpServerCommand::Auth {
                mechanism,
                initial_response,
            } => self.auth(io, handle, &mechanism, initial_response).await?,
        }

        Ok(Phase::Command)
    }

    fn refuse(&mut self, err: SmtpServerCommandError) {
        match err {
            SmtpServerCommandError::Unknown => {
                self.error(500, (5, 5, 1), "Command unrecognized");
            }
            SmtpServerCommandError::NotImplemented => {
                self.error(502, (5, 5, 1), "Command not implemented");
            }
            SmtpServerCommandError::Syntax => {
                self.error(501, (5, 5, 2), "Syntax error in parameters or arguments");
            }
            SmtpServerCommandError::Address => {
                self.error(501, (5, 1, 3), "Invalid address syntax");
            }
            SmtpServerCommandError::UnknownParam(_) => {
                self.error(555, (5, 5, 4), "Parameter not recognized");
            }
            SmtpServerCommandError::InvalidParam(_) => {
                self.error(501, (5, 5, 4), "Invalid parameter");
            }
        }
    }

    async fn mail<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        reverse_path: SmtpReversePath<'static>,
        params: SmtpServerMailParams,
    ) {
        let ext = &self.config.extensions;
        let unadvertised = (params.smtputf8 && !ext.smtputf8)
            || (params.body == Some(SmtpServerBody::EightBitMime) && !ext.eight_bit_mime)
            || ((params.ret.is_some() || params.envid.is_some()) && !ext.dsn)
            || (params.auth.is_some() && self.config.auth_mechanisms.is_empty());

        if self.helo.is_none() {
            self.error(503, (5, 5, 1), "Send hello first");
        } else if self.txn.is_some() {
            self.error(503, (5, 5, 1), "Nested MAIL command");
        } else if self.config.auth_required && self.identity.is_none() {
            self.error(530, (5, 7, 0), "Authentication required");
        } else if unadvertised {
            self.error(555, (5, 5, 4), "Parameter not supported");
        } else if params.body == Some(SmtpServerBody::BinaryMime) {
            self.error(504, (5, 5, 4), "BINARYMIME requires CHUNKING");
        } else if self.config.max_message_size > 0
            && params
                .size
                .is_some_and(|s| s > self.config.max_message_size)
        {
            let text = "Message size exceeds fixed maximum message size";
            self.reply(552, Some((5, 3, 4)), text);
        } else if !params.smtputf8 && !reverse_path.to_string().is_ascii() {
            self.reply(553, Some((5, 6, 7)), "Address requires SMTPUTF8");
        } else {
            let sender = SmtpServerSender {
                reverse_path,
                params,
            };
            let check = io.r#yield::<SmtpServerSenderAccept, _, _>(sender.clone(), verdict_reply);
            let reply = check.await;

            if reply.as_ref().is_none_or(SmtpServerReply::is_positive) {
                self.txn = Some(Transaction {
                    reverse_path: sender.reverse_path,
                    params: sender.params,
                    recipients: Vec::new(),
                });
            }

            self.reply_or(reply, 250, (2, 1, 0), "Sender OK");
        }
    }

    async fn rcpt<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        forward_path: Option<SmtpForwardPath<'static>>,
        params: SmtpServerRcptParams,
    ) {
        let Some(txn) = &self.txn else {
            self.error(503, (5, 5, 1), "Need MAIL command");
            return;
        };

        let smtputf8 = txn.params.smtputf8;

        if txn.recipients.len() >= self.config.max_recipients {
            self.reply(452, Some((4, 5, 3)), "Too many recipients");
            return;
        }

        if (params.notify.is_some() || params.orcpt.is_some()) && !self.config.extensions.dsn {
            self.error(555, (5, 5, 4), "Parameter not supported");
            return;
        }

        let forward_path = match forward_path {
            Some(forward_path) => forward_path,
            None => {
                let postmaster = format!("postmaster@{}", self.config.hostname);

                match SmtpMailbox::try_from(postmaster.as_str()) {
                    Ok(mailbox) => SmtpForwardPath(mailbox.into_static()),
                    Err(_) => {
                        self.reply(550, Some((5, 1, 1)), "Mailbox unavailable");
                        return;
                    }
                }
            }
        };

        if !smtputf8 && !forward_path.to_string().is_ascii() {
            self.reply(553, Some((5, 6, 7)), "Address requires SMTPUTF8");
            return;
        }

        let recipient = SmtpServerRecipient {
            forward_path,
            params,
        };
        let check = io.r#yield::<SmtpServerRecipientAccept, _, _>(recipient.clone(), verdict_reply);
        let reply = check.await;

        if reply.as_ref().is_none_or(SmtpServerReply::is_positive)
            && let Some(txn) = &mut self.txn
        {
            txn.recipients.push(recipient);
        }

        self.reply_or(reply, 250, (2, 1, 5), "Recipient OK");
    }

    /// Answers STARTTLS: the 220, then the upgrade, nothing left unread.
    ///
    /// The session then forgets its hello, identity and transaction (RFC 3207
    /// §4.2).
    async fn starttls<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), SmtpServerError> {
        if self.tls {
            self.error(503, (5, 5, 1), "TLS already active");
            return Ok(());
        }

        if !self.config.extensions.starttls {
            self.error(502, (5, 5, 1), "Command not implemented");
            return Ok(());
        }

        self.reply(220, Some((2, 0, 0)), "Ready to start TLS");

        io.peek(handle, |mut view| {
            let unread = view.data().len();
            view.consume(unread);
        })
        .await;

        self.flush(io, handle).await?;

        io.tls_accept(handle, Vec::new()).await?;

        debug!("smtp stream upgraded to tls");
        self.tls = true;
        self.identity = None;
        self.reset_hello();

        Ok(())
    }

    async fn auth<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        mechanism: &str,
        initial: Option<String>,
    ) -> Result<(), SmtpServerError> {
        let mechanism = SaslServerMechanism::from_name(mechanism)
            .filter(|m| self.config.auth_mechanisms.contains(m));

        if self.config.auth_mechanisms.is_empty() {
            self.error(502, (5, 5, 1), "Command not implemented");
        } else if self.helo.is_none() || !self.extended {
            self.error(503, (5, 5, 1), "Send EHLO first");
        } else if self.identity.is_some() {
            self.error(503, (5, 5, 1), "Already authenticated");
        } else if self.txn.is_some() {
            let text = "AUTH not permitted during a mail transaction";
            self.error(503, (5, 5, 1), text);
        } else if self.config.auth_requires_tls && !self.tls {
            self.error(530, (5, 7, 0), "Must issue a STARTTLS command first");
        } else if let Some(mechanism) = mechanism {
            let initial = match initial.as_deref() {
                None => None,
                Some("=") => Some(Vec::new()),
                Some(encoded) => {
                    let mut decoded = Vec::new();

                    if !Base64Codec::default().decode_vec(encoded.as_bytes(), &mut decoded) {
                        self.error(501, (5, 5, 2), "Invalid base64 data");
                        return Ok(());
                    }

                    Some(decoded)
                }
            };

            debug!("smtp auth {} started", mechanism.name());
            self.auth_exchange(io, handle, mechanism, initial).await?;
        } else {
            self.error(504, (5, 5, 4), "Unrecognized authentication type");
        }

        Ok(())
    }

    /// Runs the exchange, one 334 and one response line per challenge.
    async fn auth_exchange<V: SmtpServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        mechanism: SaslServerMechanism,
        initial: Option<Vec<u8>>,
    ) -> Result<(), SmtpServerError> {
        let sasl = pin!(sasl_server(
            Io::<SaslServerVocab>::new(),
            mechanism,
            initial
        ));
        let mut sasl = Pump::<SaslServerVocab, _, _>::new(sasl, ReadBufferNone::default());
        let mut reply = None;

        let result = loop {
            match sasl.resume() {
                PumpState::Yielded { request, answer } => match request {
                    SaslServerYield::Challenge(bytes) => {
                        self.output.extend_from_slice(b"334 ");
                        Base64Codec::default().encode_vec(&bytes, &mut self.output);
                        self.output.extend_from_slice(b"\r\n");

                        let Some(response) = self.read_auth_response(io, handle).await? else {
                            return Ok(());
                        };

                        answer.reply(SaslServerReply::Challenge(response));
                    }
                    SaslServerYield::Verify(creds) => {
                        let verdict = verdict_reply;
                        let check = io.r#yield::<SmtpServerCredentialsVerify, _, _>(creds, verdict);
                        reply = check.await;

                        let accepted = reply.as_ref().is_none_or(SmtpServerReply::is_positive);
                        answer.reply(SaslServerReply::Verify(accepted));
                    }
                },
                PumpState::Complete(result) => break result,
            }
        };

        match result {
            Ok(SaslServerIdentity { authzid, authcid }) => {
                debug!("smtp auth succeeded");
                self.identity = Some(SmtpServerIdentity { authzid, authcid });
                self.reply_or(reply, 235, (2, 7, 0), "Authentication successful");
            }
            Err(SaslServerError::Cancelled) => {
                self.error(501, (5, 0, 0), "Authentication cancelled");
            }
            Err(SaslServerError::Malformed) => {
                self.error(501, (5, 5, 2), "Malformed authentication response");
            }
            Err(SaslServerError::Rejected) => {
                debug!("smtp auth failed");
                self.reply_or(reply, 535, (5, 7, 8), "Authentication credentials invalid");
                self.failed();
            }
        }

        Ok(())
    }

    fn ehlo_reply(&self) -> SmtpServerReply {
        let ext = &self.config.extensions;
        let mut reply = SmtpServerReply::from_codes(250, None, &self.config.hostname)
            .expect("250 is a valid reply code");

        if ext.pipelining {
            reply = reply.with_line("PIPELINING");
        }

        reply = match self.config.max_message_size {
            0 => reply.with_line("SIZE"),
            max => reply.with_line(format!("SIZE {max}")),
        };

        if ext.eight_bit_mime {
            reply = reply.with_line("8BITMIME");
        }

        if ext.smtputf8 {
            reply = reply.with_line("SMTPUTF8");
        }

        if ext.enhanced_status_codes {
            reply = reply.with_line("ENHANCEDSTATUSCODES");
        }

        if ext.dsn {
            reply = reply.with_line("DSN");
        }

        if ext.starttls && !self.tls {
            reply = reply.with_line("STARTTLS");
        }

        let auth_offered =
            !self.config.auth_mechanisms.is_empty() && (self.tls || !self.config.auth_requires_tls);

        if auth_offered {
            let names: Vec<&str> = self
                .config
                .auth_mechanisms
                .iter()
                .map(SaslServerMechanism::name)
                .collect();
            reply = reply.with_line(format!("AUTH {}", names.join(" ")));
        }

        reply
    }

    fn reset_hello(&mut self) {
        self.helo = None;
        self.extended = false;
        self.txn = None;
    }

    fn write(&mut self, reply: &SmtpServerReply) {
        let enhanced = self.config.extensions.enhanced_status_codes;
        reply.encode(enhanced, &mut self.output);
    }

    /// Writes a reply of the host, a 421 ending the session.
    fn answer(&mut self, reply: &SmtpServerReply) {
        self.write(reply);

        if reply.code.code() == 421 {
            self.end();
        }
    }

    fn end(&mut self) {
        debug!("smtp session ended by the host");
        self.close = Some(Ok(()));
    }

    fn reply(&mut self, code: u16, enhanced: Option<(u8, u16, u16)>, text: &str) {
        let reply = SmtpServerReply::from_codes(code, enhanced, text).expect("valid reply code");
        self.write(&reply);
    }

    fn reply_or(
        &mut self,
        reply: Option<SmtpServerReply>,
        code: u16,
        enhanced: (u8, u16, u16),
        text: &str,
    ) {
        match reply {
            Some(reply) => self.answer(&reply),
            None => self.reply(code, Some(enhanced), text),
        }
    }

    fn error(&mut self, code: u16, enhanced: (u8, u16, u16), text: &str) {
        self.reply(code, Some(enhanced), text);
        self.failed();
    }

    /// Counts a failed command, refused credentials included, the last one
    /// allowed ending a session the host did not end itself.
    fn failed(&mut self) {
        self.errors += 1;

        let spent = self.config.max_errors > 0 && self.errors >= self.config.max_errors;
        if spent && self.close.is_none() {
            debug!("smtp client failed too many commands");
            self.reply(421, Some((4, 7, 0)), "Too many errors, closing connection");
            self.close = Some(Err(SmtpServerError::TooManyErrors));
        }
    }
}

impl fmt::Debug for SmtpServerSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpServerSession")
            .field("mode", &self.mode)
            .field("helo", &self.helo)
            .field("identity", &self.identity)
            .field("tls", &self.tls)
            .field("errors", &self.errors)
            .finish_non_exhaustive()
    }
}

enum Phase {
    Command,
    Data(Data),
}

struct Transaction {
    reverse_path: SmtpReversePath<'static>,
    params: SmtpServerMailParams,
    recipients: Vec<SmtpServerRecipient>,
}

struct Data {
    bytes: Vec<u8>,
    size: u64,
    too_big: bool,
    line_start: bool,
    cr: bool,
}

impl Data {
    /// Takes message data from `view`, whether the terminator was found.
    ///
    /// Lines go in runs: only a line ending followed by a dot or by the end of
    /// the view stops one, a dot being the only line start needing a look.
    fn read(&mut self, view: &mut ReadView<'_>, max: u64) -> bool {
        loop {
            let rest = view.data();

            if self.line_start {
                match rest {
                    [] | [b'.'] | [b'.', b'\r'] => return false,
                    [b'.', b'\r', b'\n', ..] => {
                        view.consume(3);
                        return true;
                    }
                    [b'.', ..] => view.consume(1),
                    _ => (),
                }

                self.line_start = false;
                continue;
            }

            let mut len = 0;

            let line_end = loop {
                let Some(i) = memchr(b'\n', &rest[len..]) else {
                    len = rest.len();
                    break false;
                };

                let i = len + i;
                len = i + 1;

                let line_end = match i {
                    0 => self.cr,
                    i => rest[i - 1] == b'\r',
                };

                if line_end && rest.get(len).is_none_or(|&b| b == b'.') {
                    break true;
                }
            };

            let chunk = &rest[..len];

            if chunk.is_empty() {
                return false;
            }

            self.size += chunk.len() as u64;

            if max > 0 && self.size > max {
                self.too_big = true;
                self.bytes = Vec::new();
            }

            if !self.too_big {
                self.append(chunk, max);
            }

            view.consume(chunk.len());
            self.line_start = line_end;
            self.cr = chunk.last() == Some(&b'\r');
        }
    }

    /// Appends `chunk` to the message, never past `max` bytes (0 for no cap).
    ///
    /// Doubling as `Vec` does but capped, a message under the cap holds at most
    /// the cap, whatever the lengths of the reads.
    fn append(&mut self, chunk: &[u8], max: u64) {
        let need = self.bytes.len() + chunk.len();

        if need > self.bytes.capacity() {
            let max = match usize::try_from(max) {
                Ok(0) | Err(_) => usize::MAX,
                Ok(max) => max,
            };
            let capacity = self.bytes.capacity().saturating_mul(2).min(max).max(need);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }

        self.bytes.extend_from_slice(chunk);
    }
}

impl Default for Data {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            size: 0,
            too_big: false,
            line_start: true,
            cr: false,
        }
    }
}

enum Line<T> {
    Complete(T),
    TooLong,
    Incomplete,
}

/// Takes the next line of `view`, CRLF or LF stripped, through `line`.
///
/// A line reaching `limit` without its end is dropped as it comes, then
/// refused once its end arrives, so the view holds less than `limit` plus
/// one read.
fn take_line<T>(
    view: &mut ReadView<'_>,
    discarding: &mut bool,
    limit: usize,
    line: impl FnOnce(&[u8]) -> T,
) -> Line<T> {
    let rest = view.data();

    match memchr(b'\n', rest) {
        Some(i) => {
            view.consume(i + 1);

            if mem::take(discarding) || i + 1 > limit {
                return Line::TooLong;
            }

            let end = match i {
                0 => 0,
                i if rest[i - 1] == b'\r' => i - 1,
                i => i,
            };

            Line::Complete(line(&rest[..end]))
        }
        None => {
            if rest.len() >= limit {
                *discarding = true;
                view.consume(rest.len());
            }

            Line::Incomplete
        }
    }
}

/// The reply of a verdict, `None` for the default one.
fn verdict_reply(verdict: SmtpServerVerdict) -> Option<SmtpServerReply> {
    match verdict {
        SmtpServerVerdict::Accept => None,
        SmtpServerVerdict::Reply(reply) => Some(reply),
    }
}

#[cfg(test)]
mod tests {
    use io_free::{buffer::Handle, io::Io};

    use crate::server::session::{SmtpServer, SmtpServerConfig, SmtpServerMode, SmtpServerSession};

    /// A multi-thread runtime moves a session between threads while it waits.
    #[test]
    fn the_session_future_is_send() {
        fn send<T: Send>(_: T) {}

        let config = SmtpServerConfig {
            hostname: "foo.com".into(),
            auth_requires_tls: false,
            ..Default::default()
        };
        let mut session = SmtpServerSession::new(SmtpServerMode::Smtp, config);
        send(session.serve(Io::<SmtpServer>::new(), Handle(0)));
    }
}
