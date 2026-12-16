//! # PIM
//!
//! SMTP as a backend of io-pim's contract: [`SmtpPimBackend`] submits a
//! message, opening a session of its own each time, its credentials
//! resolved through io-pim's secret when the session opens.

use core::iter;

use alloc::{format, string::String, vec::Vec};

use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_net::NetAsk;
use io_pim::{
    error::{PimError, PimErrorCode, Result},
    mail::message::PimSubmit,
    sasl::PimSasl,
};
use io_process::ProcessExec;
use mime::{
    header::marker::{BCC, CC, FROM, TO},
    tree::cst::MimeCst,
    value::address::MimeAddressList,
};

use crate::{
    client::SmtpRunIo,
    message::{SmtpMessageSendError, smtp_message_send},
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
        quit::smtp_quit,
    },
    rfc7628::auth_oauthbearer::SmtpAuthOauthbearerError,
    rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error,
    sasl::{
        auth_login::SmtpAuthLoginError, auth_plain::SmtpAuthPlainError,
        auth_xoauth2::SmtpAuthXoauth2Error,
    },
    send::{SmtpCommandError, SmtpCommandFailure},
    session::{
        SmtpSessionOpenOptions, error::SmtpSessionOpenError, smtp_session_connect,
        smtp_session_start, transport::SmtpSessionTransport,
    },
};

/// The SMTP account: where to connect, the domain the client greets
/// with, the session options (STARTTLS, ALPN, the network profile) and
/// the SASL mechanism, skipped over a local socket. It keeps no session:
/// each submission opens its own.
pub struct SmtpPimBackend {
    /// Where to connect.
    pub transport: SmtpSessionTransport,
    /// The domain the client greets with.
    pub domain: SmtpEhloDomain<'static>,
    /// How the session opens.
    pub session: SmtpSessionOpenOptions,
    /// How the session authenticates.
    pub sasl: Option<PimSasl>,
}

impl SmtpPimBackend {
    /// A session opened and authenticated. A start failing closes its
    /// stream, and forgets the secret the server refused.
    async fn open<V: SmtpRunIo + Yields<ProcessExec>>(&self, io: Io<V>) -> Result<Handle> {
        let sasl = match (&self.transport, &self.sasl) {
            (SmtpSessionTransport::Unix(_), _) | (_, None) => None,
            (
                SmtpSessionTransport::Tcp { host, port } | SmtpSessionTransport::Tls { host, port },
                Some(sasl),
            ) => Some(sasl.creds(io, host, *port).await?),
        };

        let session = |err: SmtpSessionOpenError| PimError::caused(PimErrorCode::Session, &err);
        let handle = smtp_session_connect(io, &self.transport, &self.session)
            .await
            .map_err(session)?;
        let (transport, domain) = (&self.transport, &self.domain);
        let started = smtp_session_start(io, handle, transport, domain, sasl, &self.session).await;

        let Err(err) = started else {
            return Ok(handle);
        };

        let _ = io.close(handle).await;

        let refused = matches!(
            &err,
            SmtpSessionOpenError::AuthLogin(SmtpAuthLoginError::Rejected { .. })
                | SmtpSessionOpenError::AuthPlain(SmtpAuthPlainError::Rejected { .. })
                | SmtpSessionOpenError::AuthOauthbearer(
                    SmtpAuthOauthbearerError::Rejected { .. }
                        | SmtpAuthOauthbearerError::RejectedWithError { .. }
                )
                | SmtpSessionOpenError::AuthXoauth2(
                    SmtpAuthXoauth2Error::Rejected { .. }
                        | SmtpAuthXoauth2Error::RejectedWithError { .. }
                )
                | SmtpSessionOpenError::AuthScramSha256(SmtpAuthScramSha256Error::Rejected { .. })
        );

        if refused && let Some(user) = self.sasl.as_ref().and_then(PimSasl::user) {
            user.secret.forget();
        }

        Err(session(err))
    }
}

impl<V: SmtpRunIo + Yields<ProcessExec>> PimSubmit<V> for SmtpPimBackend {
    /// The envelope read off the header, refused before any I/O when SMTP
    /// cannot carry it; then a session opened, the message sent without
    /// its `Bcc:` field, `QUIT` and the stream closed. A failed send
    /// closes the stream at once; a refused recipient is coded.
    async fn submit(&mut self, io: Io<V>, message: &[u8]) -> Result<()> {
        let (from, rcpts) = envelope(message)?;
        let from = SmtpReversePath::SmtpMailbox(mailbox(&from)?);
        let mut to = Vec::with_capacity(rcpts.len());
        for rcpt in &rcpts {
            to.push(SmtpForwardPath::from(mailbox(rcpt)?));
        }

        let handle = self.open(io).await?;
        let opts = Default::default();

        if let Err(err) = smtp_message_send(io, handle, &from, &to, message, &opts).await {
            let _ = io.close(handle).await;
            return Err(sent(err));
        }

        let _ = smtp_quit(io, handle).await;
        let _ = io.close(handle).await;
        Ok(())
    }
}

/// The envelope of a message: its first `From:` address, and every `To:`,
/// `Cc:` and `Bcc:` one in header order, bare; a message lacking either
/// is refused.
fn envelope(message: &[u8]) -> Result<(String, Vec<String>)> {
    let message = MimeCst::parse(message);
    let root = &message.root;
    let invalid = |text| PimError::new(PimErrorCode::MessageInvalid, text);
    let addresses = |list: MimeAddressList| {
        let addresses = list
            .mailboxes()
            .filter_map(|mailbox| mailbox.address.clone());
        Vec::from_iter(addresses.filter(|address| !address.is_empty()))
    };

    let from = root.header::<FROM>().map(addresses).unwrap_or_default();
    let from = from.into_iter().next();
    let from = from.ok_or_else(|| invalid("No `From:` header found in raw message"))?;

    let lists = [
        root.header::<TO>(),
        root.header::<CC>(),
        root.header::<BCC>(),
    ];
    let rcpts = Vec::from_iter(lists.into_iter().flatten().flat_map(addresses));

    if rcpts.is_empty() {
        let text = "No `To:` / `Cc:` / `Bcc:` recipients found in raw message";
        return Err(invalid(text));
    }

    let mut all = iter::once(&from).chain(&rcpts);
    if let Some(address) = all.find(|address| address.contains(char::is_control)) {
        let address = address.escape_debug();
        let text =
            format!("Invalid email address `{address}` in envelope: it holds a control character");
        return Err(PimError::new(PimErrorCode::MessageInvalid, text));
    }

    Ok((from, rcpts))
}

/// An envelope address as an SMTP mailbox (RFC 5321 section 4.1.2),
/// refused when SMTP cannot carry it.
fn mailbox(address: &str) -> Result<SmtpMailbox<'_>> {
    SmtpMailbox::try_from(address).map_err(|err| {
        let address = address.escape_debug();
        let text = format!("Invalid email address `{address}` in envelope: {err}");
        PimError::new(PimErrorCode::MessageInvalid, text)
    })
}

/// The failure of a send: a recipient the server refused under
/// `recipient-refused`, its reply text made safe to print (each control
/// or bidi character replaced); any other under `backend`.
fn sent(err: SmtpMessageSendError) -> PimError {
    let SmtpMessageSendError::RcptTo {
        forward_path,
        error:
            SmtpCommandError {
                failure: SmtpCommandFailure::Rejected { code, message },
                ..
            },
    } = &err
    else {
        return PimError::caused(PimErrorCode::Backend, &err);
    };

    let unsafe_char =
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let message = message.trim_end().replace(unsafe_char, "\u{fffd}");
    let text = format!("SMTP server refused recipient {forward_path}: {code} {message}");
    PimError::new(PimErrorCode::RecipientRefused, text)
}
