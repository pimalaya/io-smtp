//! # PIM
//!
//! SMTP as a backend of io-pim's contract: [`SmtpPimConfig`] submits a
//! message on the [`SmtpSession`] its caller lends, on which the caller may
//! also run any SMTP command.
//!
//! It declares what it serves, each capability with its level and its
//! note (io-pim's `PimCapabilities`), the others answered `Unsupported`.
//! It opens the session with the secret given in clear and closes it with
//! `QUIT` (`PimSessionOpen`); a session a failure lost is never reopened,
//! its commands failing.

use core::{iter, time::Duration};

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use io_net::{NetAsk, NetError, NetTimeoutRefused};
use io_pim::{
    capability::{
        PimCapabilities, PimCapability,
        PimSupport::{self, Full, Partial},
    },
    error::{PimError, PimErrorCode, Result},
    mail::{
        envelope::PimEnvelopeList,
        flag::PimFlagWrite,
        mailbox::{PimMailboxCreate, PimMailboxDelete, PimMailboxList, PimMailboxRename},
        message::{
            PimMessageAdd, PimMessageCopy, PimMessageGet, PimMessageMove, PimMessageTrash,
            PimSubmit, PimSubmitOutput, PimSubmitParams,
        },
        search::PimEnvelopeSearch,
        vacation::{PimVacationGet, PimVacationSet},
    },
    sasl::PimSasl,
    session::{PimBackend, PimSession, PimSessionOpen},
};
use log::debug;
use mime::{
    header::marker::{BCC, CC, FROM, TO},
    tree::cst::MimeCst,
    value::address::MimeAddressList,
};
use secrecy::SecretString;

use crate::{
    client::{SmtpRunIo, SmtpSession, error::SmtpClientError},
    message::{SmtpMessageSendError, smtp_message_send},
    rfc5321::{
        ehlo_domain::SmtpEhloDomain,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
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

/// How long the closing of a session waits for the reply to its `QUIT`.
const QUIT_TIMEOUT: Duration = Duration::from_secs(5);

/// The SMTP account: where to connect, the domain the client greets
/// with, the session options (STARTTLS, ALPN, the network profile) and
/// the SASL mechanism, skipped over a local socket.
pub struct SmtpPimConfig {
    /// Where to connect.
    pub transport: SmtpSessionTransport,
    /// The domain the client greets with.
    pub domain: SmtpEhloDomain<'static>,
    /// How the session opens.
    pub session: SmtpSessionOpenOptions,
    /// How the session authenticates.
    pub sasl: Option<PimSasl>,
}

/// A session closed after each call, a server dropping it when idle.
impl PimBackend for SmtpPimConfig {
    type Session = SmtpSession;
    const KEEP: bool = false;
}

impl PimSession for SmtpSession {
    /// Whether a command lost the connection.
    fn is_lost(&self) -> bool {
        self.lost
    }

    /// The one stream the commands run on.
    fn handles(&self) -> Vec<Handle> {
        vec![self.handle]
    }
}

impl<V: SmtpRunIo> PimSessionOpen<V> for SmtpPimConfig {
    /// Connects, then starts the session with the credentials of `secret`,
    /// none over a local socket or without SASL. A start failing closes its
    /// stream, coded `secret` when the server refused the credentials.
    async fn session_open(&self, io: Io<V>, secret: Option<SecretString>) -> Result<SmtpSession> {
        let sasl = match (&self.transport, &self.sasl) {
            (SmtpSessionTransport::Unix(_), _) | (_, None) => None,
            (
                SmtpSessionTransport::Tcp { host, port } | SmtpSessionTransport::Tls { host, port },
                Some(sasl),
            ) => Some(sasl.creds(secret, host, *port)),
        };

        let session = |err: SmtpSessionOpenError| PimError::caused(PimErrorCode::Session, &err);
        let handle = smtp_session_connect(io, &self.transport, &self.session)
            .await
            .map_err(session)?;
        let (transport, domain) = (&self.transport, &self.domain);
        let started = smtp_session_start(io, handle, transport, domain, sasl, &self.session).await;

        let err = match started {
            Ok(data) => {
                let (lost, capabilities) = (false, data.capabilities);
                return Ok(SmtpSession {
                    handle,
                    lost,
                    capabilities,
                });
            }
            Err(err) => err,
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

        match refused {
            true => Err(PimError::caused(PimErrorCode::Secret, &err)),
            false => Err(session(err)),
        }
    }

    /// `QUIT` unless the session is lost, its reply waited for a few seconds
    /// at most, then closes its stream in any case: the `QUIT` failure
    /// first, else the close's.
    async fn session_close(&self, io: Io<V>, session: SmtpSession) -> Result<()> {
        let quit = match session.lost {
            true => Ok(()),
            false => quit(io, session.handle).await,
        };
        let closed = io.close(session.handle).await;
        let closed = closed.map_err(|err| PimError::caused(PimErrorCode::Session, &err));

        quit.and(closed)
    }
}

/// Writes `QUIT` and reads the reply, whatever it says: what the session
/// sent is accepted already. A host refusing a deadline waits as it does
/// for any read.
async fn quit<V: SmtpRunIo>(io: Io<V>, handle: Handle) -> Result<()> {
    let failed = |err| PimError::wrapped(PimErrorCode::Session, "SMTP QUIT failed", &err);
    debug!("send quit");
    io.write(handle, &[b"QUIT\r\n"]).await.map_err(failed)?;

    let reply = match io.read_timeout(handle, QUIT_TIMEOUT, |_| ()).await {
        Err(NetError::Failed(err)) if err.is::<NetTimeoutRefused>() => {
            io.read(handle, |_| ()).await
        }
        reply => reply,
    };

    reply.map_err(failed)
}

/// Sending only (RFC 5321).
impl PimCapabilities for SmtpPimConfig {
    const CAPABILITIES: &'static [(PimCapability, PimSupport)] = &[
        (PimCapability::Submit, Full),
        (
            PimCapability::SubmitCopy,
            Partial("copy filed by the storage backend"),
        ),
    ];
}

impl<V> PimMailboxList<V> for SmtpPimConfig {}

impl<V> PimMailboxCreate<V> for SmtpPimConfig {}

impl<V> PimMailboxRename<V> for SmtpPimConfig {}

impl<V> PimMailboxDelete<V> for SmtpPimConfig {}

impl<V> PimEnvelopeList<V> for SmtpPimConfig {}

impl<V> PimEnvelopeSearch<V> for SmtpPimConfig {}

impl<V> PimMessageGet<V> for SmtpPimConfig {}

impl<V> PimMessageAdd<V> for SmtpPimConfig {}

impl<V> PimMessageCopy<V> for SmtpPimConfig {}

impl<V> PimMessageMove<V> for SmtpPimConfig {}

impl<V> PimMessageTrash<V> for SmtpPimConfig {}

impl<V> PimFlagWrite<V> for SmtpPimConfig {}

impl<V> PimVacationGet<V> for SmtpPimConfig {}

impl<V> PimVacationSet<V> for SmtpPimConfig {}

impl<V: SmtpRunIo> PimSubmit<V> for SmtpPimConfig {
    /// The envelope read off the header, refused before any I/O when SMTP
    /// cannot carry it; then the message sent on the session without its
    /// `Bcc:` field, the session left open. A refused recipient is coded;
    /// a failure losing the connection loses the session.
    async fn submit(
        &self,
        io: Io<V>,
        session: &mut SmtpSession,
        params: &PimSubmitParams<'_>,
    ) -> Result<PimSubmitOutput> {
        let message = params.message;
        let (from, rcpts) = envelope(message)?;
        let from = SmtpReversePath::SmtpMailbox(mailbox(&from)?);
        let mut to = Vec::with_capacity(rcpts.len());
        for rcpt in &rcpts {
            to.push(SmtpForwardPath::from(mailbox(rcpt)?));
        }

        let opts = Default::default();
        let send = smtp_message_send(io, session.handle, &from, &to, message, &opts);
        match session.run(send).await {
            Ok(_) => Ok(PimSubmitOutput::default()),
            Err(err) => Err(sent(err)),
        }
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
/// or bidi character replaced); any other under `backend`. The error is
/// kept as the origin, for a host telling a refusal from a lost reply.
fn sent(err: SmtpClientError) -> PimError {
    let SmtpClientError::MessageSend(SmtpMessageSendError::RcptTo {
        forward_path,
        error:
            SmtpCommandError {
                failure: SmtpCommandFailure::Rejected { code, message },
                ..
            },
    }) = &err
    else {
        return PimError::originated(PimErrorCode::Backend, err);
    };

    let unsafe_char =
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let message = message.trim_end().replace(unsafe_char, "\u{fffd}");
    let text = format!("SMTP server refused recipient {forward_path}: {code} {message}");
    let mut refused = PimError::new(PimErrorCode::RecipientRefused, text);
    refused.origin = Some(Box::new(err));
    refused
}

#[cfg(test)]
mod tests {
    use core::{fmt, future::Future, pin::pin};

    use alloc::{collections::VecDeque, string::String, vec, vec::Vec};

    use io_free::{
        buffer::{Handle, ReadBuffer},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::{NetAnswer, NetOutput, NetRead, NetYield};
    use io_pim::{
        error::PimError,
        mail::message::{PimSubmit, PimSubmitOutput, PimSubmitParams},
        sasl::PimSasl,
        session::{PimSession, PimSessionOpen},
    };
    use io_random::RandomBytes;
    use secrecy::SecretString;

    use crate::{
        client::SmtpSession,
        pim::*,
        rfc5321::{data::SmtpDataError, ehlo_domain::SmtpEhloDomain},
        session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group io_net::net_group),
            Random(RandomBytes),
        }
    }

    const IO: Io<Hand> = Io::new();

    /// A read of [`hand`] refused for the deadline it asks.
    const REFUSED: &[u8] = b"<refused>";

    /// A read of [`hand`] failing with the stream.
    const FAILED: &[u8] = b"<failed>";

    /// A configuration greeting as `client.x`, without SASL.
    fn config() -> SmtpPimConfig {
        SmtpPimConfig {
            transport: SmtpSessionTransport::Tcp {
                host: String::from("localhost"),
                port: 25,
            },
            domain: SmtpEhloDomain::try_from("client.x").unwrap(),
            session: SmtpSessionOpenOptions::default(),
            sasl: None,
        }
    }

    /// A session opened elsewhere, lent to the configuration.
    fn session() -> SmtpSession {
        SmtpSession {
            handle: Handle(0),
            lost: false,
            capabilities: Vec::new(),
        }
    }

    /// Submits `message` on `session` as [`hand`] runs it.
    fn submit(
        reads: &[&str],
        session: &mut SmtpSession,
        message: &[u8],
    ) -> (Result<PimSubmitOutput>, Vec<String>) {
        let config = config();
        let params = PimSubmitParams { message };
        hand(reads, config.submit(IO, session, &params))
    }

    /// Runs `coroutine` over [`Hand`], each connect answered `Handle(0)`,
    /// each read the next of `reads`, then the end of the stream, a read
    /// asking a timeout timing out: its output and the lines it wrote,
    /// with a line in angle brackets for each connection and closing.
    fn hand<F: Future>(reads: &[&str], coroutine: F) -> (F::Output, Vec<String>) {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(1024, 64 * 1024);
        let mut pump = Pump::<Hand, _, _>::new(coroutine, &mut buffer);
        let mut reads = VecDeque::from_iter(reads.iter().map(|read| read.as_bytes()));
        let mut written = Vec::new();

        let output = loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                HandYield::Net(NetYield::Connect(_)) => {
                    written.extend_from_slice(b"<connect>\r\n");
                    answer.reply(HandOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                }
                HandYield::Net(NetYield::Write(params)) => {
                    written.extend_from_slice(&params.bytes);
                    answer.reply(HandOutput::Net(NetOutput::Write(Ok(()))));
                }
                HandYield::Net(NetYield::Read(params)) => {
                    let chunk = reads.pop_front();

                    if chunk == Some(REFUSED) {
                        assert!(params.timeout.is_some());
                        answer.fail::<NetRead>(NetError::failed(NetTimeoutRefused));
                        continue;
                    }

                    if chunk == Some(FAILED) {
                        answer.fail::<NetRead>(NetError::failed(fmt::Error));
                        continue;
                    }

                    if chunk.is_none() && params.timeout.is_some() {
                        answer.fail::<NetRead>(NetError::TimedOut);
                        continue;
                    }

                    let chunk = chunk.unwrap_or_default();
                    let spare = answer.spare(params.handle).expect("read buffer full");
                    spare[..chunk.len()].copy_from_slice(chunk);
                    answer.filled(params.handle, chunk.len());
                }
                HandYield::Net(NetYield::Close(_)) => {
                    written.extend_from_slice(b"<close>\r\n");
                    answer.reply(HandOutput::Net(NetOutput::Close(Ok(()))));
                }
                _ => panic!("a binding asks no other request"),
            }
        };

        assert!(reads.is_empty(), "{} reads never asked", reads.len());
        let written = String::from_utf8(written).unwrap();
        let lines = written.split_terminator("\r\n").map(String::from).collect();
        (output, lines)
    }

    fn refused(message: &[u8]) -> (&'static str, String) {
        let (submitted, lines) = submit(&[], &mut session(), message);
        assert!(lines.is_empty(), "refused after I/O");
        let err: PimError = submitted.unwrap_err();
        (err.code.name(), err.text)
    }

    #[test]
    fn an_envelope_smtp_cannot_carry_is_refused_before_any_io() {
        let text = String::from("No `From:` header found in raw message");
        assert_eq!(("message-invalid", text), refused(b"To: b@x\r\n\r\nhi\r\n"));
        let text = String::from("No `To:` / `Cc:` / `Bcc:` recipients found in raw message");
        assert_eq!(
            ("message-invalid", text),
            refused(b"From: a@x\r\n\r\nhi\r\n")
        );
        let text = String::from("Invalid email address `a@` in envelope: Invalid SMTP domain");
        assert_eq!(
            ("message-invalid", text),
            refused(b"From: a@x\r\nTo: a@\r\n\r\nhi\r\n")
        );
    }

    /// As v3: a control character is refused first, with its own text,
    /// even where SMTP would carry it quoted.
    #[test]
    fn an_address_holding_a_control_character_is_refused_first() {
        let message = b"From: a@x\r\nTo: b@x, \"a\tb\"@x\r\n\r\nhi\r\n";
        let text = "Invalid email address `\\\"a\\tb\\\"@x` in envelope: it holds a control \
            character";
        assert_eq!(("message-invalid", String::from(text)), refused(message));
    }

    /// A session opens on the stream it connected, left open.
    #[test]
    fn a_session_opens_and_keeps_its_stream() {
        let reads = ["220 server.x ESMTP\r\n", "250-server.x\r\n250 DSN\r\n"];
        let (opened, lines) = hand(&reads, config().session_open(IO, None));
        let session = opened.unwrap();
        assert!(!session.is_lost());
        assert_eq!(vec![Handle(0)], session.handles());
        assert_eq!(vec!["DSN"], session.capabilities);
        assert_eq!(vec!["<connect>", "EHLO client.x"], lines);
    }

    /// The `Bcc:` recipient gets an envelope, not a header field; the
    /// session is left open.
    #[test]
    fn a_submission_sends_every_recipient_without_the_bcc_field() {
        let reads = [
            "250 2.1.0 Ok\r\n",
            "250 2.1.5 Ok\r\n",
            "250 2.1.5 Ok\r\n",
            "354 go\r\n",
            "250 2.0.0 queued\r\n",
        ];
        let message = b"From: A <a@x>\r\nTo: b@x\r\nBcc: c@x\r\n\r\nhi\r\n";
        let (submitted, lines) = submit(&reads, &mut session(), message);
        assert_eq!(None, submitted.unwrap().id);
        let expected = [
            "MAIL FROM:<a@x>",
            "RCPT TO:<b@x>",
            "RCPT TO:<c@x>",
            "DATA",
            "From: A <a@x>",
            "To: b@x",
            "",
            "hi",
            ".",
        ];
        assert_eq!(expected.as_slice(), lines);
    }

    /// The reply text is made safe to print on a terminal; `RSET` keeps
    /// the session.
    #[test]
    fn a_refused_recipient_is_coded_and_its_text_sanitized() {
        let reads = [
            "250 2.1.0 Ok\r\n",
            "550 5.1.1 user\u{202e} \tunknown\r\n",
            "250 2.0.0 Ok\r\n",
        ];
        let mut session = session();
        let message = b"From: a@x\r\nTo: b@x\r\n\r\nhi\r\n";
        let (submitted, lines) = submit(&reads, &mut session, message);
        assert!(!session.is_lost());
        assert_eq!(vec!["MAIL FROM:<a@x>", "RCPT TO:<b@x>", "RSET"], lines);
        let err = submitted.unwrap_err();
        assert_eq!("recipient-refused", err.code.name());
        let text = "SMTP server refused recipient <b@x>: 550 5.1.1 user\u{fffd} \u{fffd}unknown";
        assert_eq!(text, err.text);
        assert!(err.sources.is_empty());
    }

    /// The error a submission of one message to `b@x` fails with, as the
    /// session gave it, beside the code and texts it is told with.
    fn failure(reads: &[&str]) -> (&'static str, String, Vec<String>, SmtpClientError) {
        let message = b"From: a@x\r\nTo: b@x\r\n\r\nhi\r\n";
        let err = submit(reads, &mut session(), message).0.unwrap_err();
        let origin = err.origin.expect("an origin").downcast().unwrap();
        (err.code.name(), err.text, err.sources, *origin)
    }

    /// The origin tells what the code does not: refused for good, refused
    /// for now, or taken maybe, the reply to the body lost.
    #[test]
    fn a_failed_send_keeps_its_error_as_the_origin() {
        use SmtpMessageSendError::{Data, MailFrom, RcptTo};

        let refused = ["250 ok\r\n", "550 no\r\n", "250 ok\r\n"];
        let (code, .., origin) = failure(&refused);
        assert_eq!("recipient-refused", code);
        let SmtpClientError::MessageSend(RcptTo { error, .. }) = &origin else {
            panic!("not the recipient's refusal: {origin:?}");
        };
        let rejected = |err: &SmtpCommandError| match &err.failure {
            SmtpCommandFailure::Rejected { code, .. } => Some(*code),
            SmtpCommandFailure::Send(_) => None,
        };
        assert_eq!(Some(550), rejected(error));

        let (code, text, sources, origin) = failure(&["451 later\r\n"]);
        assert_eq!("backend", code);
        assert_eq!("SMTP MAIL FROM failed: rejected 451 later", text);
        assert!(sources.is_empty(), "{sources:?}");
        let SmtpClientError::MessageSend(MailFrom(error)) = &origin else {
            panic!("not the sender's refusal: {origin:?}");
        };
        assert_eq!(Some(451), rejected(error));

        let (code, text, sources, origin) =
            failure(&["250 ok\r\n", "250 ok\r\n", "354 go\r\n", ""]);
        assert_eq!("backend", code);
        assert_eq!("SMTP DATA body sent, reply failed", text);
        assert_eq!(vec!["Reached unexpected EOF on SMTP stream"], sources);
        let SmtpClientError::MessageSend(Data(SmtpDataError::Unconfirmed(_))) = &origin else {
            panic!("not a reply lost past the message: {origin:?}");
        };
    }

    /// A submission on a lost session says so in its origin, nothing sent.
    #[test]
    fn a_submission_on_a_lost_session_says_so_in_its_origin() {
        let mut session = SmtpSession {
            lost: true,
            ..session()
        };
        let message = b"From: a@x\r\nTo: b@x\r\n\r\nhi\r\n";
        let err = submit(&[], &mut session, message).0.unwrap_err();
        assert_eq!("backend", err.code.name());
        let text = "SMTP connection lost: reconnect before sending a command";
        assert_eq!(text, err.text);
        let origin = err.origin.unwrap().downcast::<SmtpClientError>().unwrap();
        assert!(matches!(*origin, SmtpClientError::ConnectionLost));
    }

    /// A session a failure lost sends nothing: the submission fails
    /// without a line written nor a connection asked.
    #[test]
    fn a_submission_on_a_lost_session_fails_without_opening_one() {
        let mut session = SmtpSession {
            lost: true,
            ..session()
        };
        let (submitted, lines) = submit(&[], &mut session, b"From: a@x\r\nTo: b@x\r\n\r\nhi\r\n");
        assert!(submitted.is_err());
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// `QUIT`, then the stream closed; a lost session is only closed.
    #[test]
    fn a_session_closes_with_quit_then_its_stream() {
        let (closed, lines) = hand(&["221 bye\r\n"], config().session_close(IO, session()));
        assert!(closed.is_ok());
        assert_eq!(vec!["QUIT", "<close>"], lines);

        let lost = SmtpSession {
            lost: true,
            ..session()
        };
        let (closed, lines) = hand(&[], config().session_close(IO, lost));
        assert!(closed.is_ok());
        assert_eq!(vec!["<close>"], lines);
    }

    /// A server that never answers `QUIT` holds the closing for a time
    /// only, whatever the host waits for a reply.
    #[test]
    fn a_closing_does_not_wait_for_ever() {
        let (closed, lines) = hand(&[], config().session_close(IO, session()));
        let err = closed.unwrap_err();
        assert_eq!("SMTP QUIT failed", err.text);
        assert_eq!(vec!["Network request timed out"], err.sources);
        assert_eq!(vec!["QUIT", "<close>"], lines);
    }

    /// A host refusing a deadline reads the reply to `QUIT` under its own.
    #[test]
    fn a_closing_reads_on_a_host_without_deadlines() {
        let reads = ["<refused>", "221 2.0.0 bye\r\n"];
        let (closed, lines) = hand(&reads, config().session_close(IO, session()));
        closed.unwrap();
        assert_eq!(vec!["QUIT", "<close>"], lines);
    }

    /// A stream that failed is not read again: its next read could wait as
    /// long as the host does.
    #[test]
    fn a_closing_reads_a_failed_stream_once() {
        let (closed, lines) = hand(&["<failed>"], config().session_close(IO, session()));
        assert_eq!("SMTP QUIT failed", closed.unwrap_err().text);
        assert_eq!(vec!["QUIT", "<close>"], lines);
    }

    /// A configuration authenticating with PLAIN as `me`.
    fn plain() -> SmtpPimConfig {
        let sasl = Some(PimSasl::Plain {
            authzid: None,
            authcid: String::from("me"),
        });
        SmtpPimConfig { sasl, ..config() }
    }

    const GREETED: [&str; 2] = [
        "220 server.x ESMTP\r\n",
        "250-server.x\r\n250 AUTH PLAIN\r\n",
    ];

    /// The secret given in clear reaches the `AUTH PLAIN` line,
    /// `\0me\0pass` in base64.
    #[test]
    fn a_session_opens_with_the_secret_given_in_clear() {
        let mut reads = Vec::from(GREETED);
        reads.push("235 2.7.0 accepted\r\n");
        let secret = Some(SecretString::from("pass"));
        let (opened, lines) = hand(&reads, plain().session_open(IO, secret));
        assert!(opened.is_ok());
        let expected = ["<connect>", "EHLO client.x", "AUTH PLAIN AG1lAHBhc3M="];
        assert_eq!(expected.as_slice(), lines);
    }

    /// The credentials refused, the stream is closed and nothing follows.
    #[test]
    fn a_refused_authentication_fails_coded_secret() {
        let mut reads = Vec::from(GREETED);
        reads.push("535 5.7.8 refused\r\n");
        let secret = Some(SecretString::from("pass"));
        let (opened, lines) = hand(&reads, plain().session_open(IO, secret));
        let Err(err) = opened else {
            panic!("a refused authentication opened a session");
        };
        assert_eq!("secret", err.code.name());
        assert_eq!(Some("<close>"), lines.last().map(String::as_str));
    }

    /// A start failing other than by a refusal, the greeting refused or
    /// the stream ending before it, keeps the `session` code.
    #[test]
    fn a_failed_start_fails_coded_session() {
        for reads in [["554 no service\r\n"].as_slice(), &[]] {
            let secret = Some(SecretString::from("pass"));
            let (opened, lines) = hand(reads, plain().session_open(IO, secret));
            let Err(err) = opened else {
                panic!("a failed start opened a session");
            };
            assert_eq!("session", err.code.name());
            assert_eq!(Some("<close>"), lines.last().map(String::as_str));
        }
    }
}
