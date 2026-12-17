//! # PIM
//!
//! SMTP as a backend of io-pim's contract: [`SmtpPimBackend`] submits a
//! message, opening a session of its own each time, its secret asked of
//! the host when the session opens. A caller may open one to run SMTP
//! commands on.
//!
//! It declares what it serves, each capability with its level and its
//! note (io-pim's `PimCapabilities`), the others answered `Unsupported`.

use core::iter;

use alloc::{format, string::String, vec::Vec};

use io_free::io::Io;
use io_net::NetAsk;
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
            PimSubmit,
        },
        search::PimEnvelopeSearch,
        vacation::{PimVacationGet, PimVacationSet},
    },
    sasl::PimSasl,
    secret::{PimSecretForget, PimSecretIo},
    session::PimSession,
};
use mime::{
    header::marker::{BCC, CC, FROM, TO},
    tree::cst::MimeCst,
    value::address::MimeAddressList,
};

use crate::{
    client::{SmtpRunIo, SmtpSession},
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
        SmtpSessionOpenData, SmtpSessionOpenOptions, error::SmtpSessionOpenError,
        smtp_session_connect, smtp_session_start, transport::SmtpSessionTransport,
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
    /// A session opened and authenticated, on which a caller may also run
    /// any SMTP command, and the capabilities of its last EHLO.
    ///
    /// Its secret is asked of the host before connecting. A start failing
    /// closes its stream, and tells the host of the secret the server
    /// refused.
    pub async fn session<V: SmtpRunIo + PimSecretIo>(
        &self,
        io: Io<V>,
    ) -> Result<(SmtpSession, SmtpSessionOpenData)> {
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

        let err = match started {
            Ok(data) => {
                return Ok((
                    SmtpSession {
                        handle,
                        lost: false,
                    },
                    data,
                ));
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

        if refused && let Some(user) = self.sasl.as_ref().and_then(PimSasl::user) {
            io.r#yield::<PimSecretForget, _, _>(user.secret, |()| ())
                .await;
        }

        Err(session(err))
    }
}

/// Sending only (RFC 5321).
impl PimCapabilities for SmtpPimBackend {
    const CAPABILITIES: &'static [(PimCapability, PimSupport)] = &[
        (PimCapability::Submit, Full),
        (
            PimCapability::SubmitCopy,
            Partial(
                "himalaya files the copy into the storage backend after the send, two operations",
            ),
        ),
    ];
}

/// Stateless: each submission opens and closes its own session.
impl<V> PimSession<V> for SmtpPimBackend {}

impl<V> PimMailboxList<V> for SmtpPimBackend {}

impl<V> PimMailboxCreate<V> for SmtpPimBackend {}

impl<V> PimMailboxRename<V> for SmtpPimBackend {}

impl<V> PimMailboxDelete<V> for SmtpPimBackend {}

impl<V> PimEnvelopeList<V> for SmtpPimBackend {}

impl<V> PimEnvelopeSearch<V> for SmtpPimBackend {}

impl<V> PimMessageGet<V> for SmtpPimBackend {}

impl<V> PimMessageAdd<V> for SmtpPimBackend {}

impl<V> PimMessageCopy<V> for SmtpPimBackend {}

impl<V> PimMessageMove<V> for SmtpPimBackend {}

impl<V> PimMessageTrash<V> for SmtpPimBackend {}

impl<V> PimFlagWrite<V> for SmtpPimBackend {}

impl<V> PimVacationGet<V> for SmtpPimBackend {}

impl<V> PimVacationSet<V> for SmtpPimBackend {}

impl<V: SmtpRunIo + PimSecretIo> PimSubmit<V> for SmtpPimBackend {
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

        let (SmtpSession { handle, .. }, _) = self.session(io).await?;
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

#[cfg(test)]
mod tests {
    use core::{future::Future, pin::pin};

    use alloc::{borrow::Cow, collections::VecDeque, format, string::String, vec, vec::Vec};

    use io_free::{
        buffer::{Handle, ReadBuffer},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::{NetAnswer, NetOutput, NetYield};
    use io_pim::{
        error::PimError,
        mail::message::PimSubmit,
        sasl::{PimSasl, PimSaslUser},
        secret::{PimSecretForget, PimSecretGet, PimSecretKey},
    };
    use io_random::RandomBytes;
    use secrecy::SecretString;

    use crate::{
        pim::*,
        rfc5321::ehlo_domain::SmtpEhloDomain,
        session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group io_net::net_group),
            Random(RandomBytes),
            SecretGet(PimSecretGet),
            SecretForget(PimSecretForget),
        }
    }

    const IO: Io<Hand> = Io::new();

    /// What a coroutine did: its output, the lines it wrote and whether it
    /// closed its stream.
    struct Run<T> {
        output: T,
        lines: Vec<String>,
        closed: bool,
    }

    /// A backend greeting as `client.x`, without SASL.
    fn backend() -> SmtpPimBackend {
        SmtpPimBackend {
            transport: SmtpSessionTransport::Tcp {
                host: String::from("localhost"),
                port: 25,
            },
            domain: SmtpEhloDomain::try_from("client.x").unwrap(),
            session: SmtpSessionOpenOptions::default(),
            sasl: None,
        }
    }

    /// Submits `message` as [`hand`] runs it.
    fn submit(reads: &[&str], message: &[u8]) -> Run<Result<()>> {
        hand(reads, backend().submit(IO, message))
    }

    /// Runs `coroutine` over [`Hand`], each connect answered `Handle(0)`,
    /// each read the next of `reads`, each secret asked `pass`, a line in
    /// angle brackets written for each secret request.
    fn hand<F: Future>(reads: &[&str], coroutine: F) -> Run<F::Output> {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(1024, 64 * 1024);
        let mut pump = Pump::<Hand, _, _>::new(coroutine, &mut buffer);
        let mut reads = VecDeque::from_iter(reads.iter().map(|read| read.as_bytes()));
        let (mut written, mut closed) = (Vec::new(), false);

        let output = loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                HandYield::Net(NetYield::Connect(_)) => {
                    answer.reply(HandOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                }
                HandYield::Net(NetYield::Write(params)) => {
                    written.extend_from_slice(&params.bytes);
                    answer.reply(HandOutput::Net(NetOutput::Write(Ok(()))));
                }
                HandYield::Net(NetYield::Read(params)) => {
                    let chunk = reads.pop_front().unwrap_or_default();
                    let spare = answer.spare(params.handle).expect("read buffer full");
                    spare[..chunk.len()].copy_from_slice(chunk);
                    answer.filled(params.handle, chunk.len());
                }
                HandYield::Net(NetYield::Close(_)) => {
                    closed = true;
                    answer.reply(HandOutput::Net(NetOutput::Close(Ok(()))));
                }
                HandYield::SecretGet(PimSecretKey(key)) => {
                    written.extend_from_slice(format!("<get {key}>\r\n").as_bytes());
                    let secret = SecretString::from("pass");
                    answer.reply(HandOutput::SecretGet(Ok(secret)));
                }
                HandYield::SecretForget(PimSecretKey(key)) => {
                    written.extend_from_slice(format!("<forget {key}>\r\n").as_bytes());
                    answer.reply(HandOutput::SecretForget(()));
                }
                _ => panic!("a binding asks no other request"),
            }
        };

        assert!(reads.is_empty(), "{} reads never asked", reads.len());
        let written = String::from_utf8(written).unwrap();
        let lines = written.split_terminator("\r\n").map(String::from).collect();
        Run {
            output,
            lines,
            closed,
        }
    }

    fn refused(message: &[u8]) -> (&'static str, String) {
        let run = submit(&[], message);
        assert!(run.lines.is_empty() && !run.closed, "refused after I/O");
        let err: PimError = run.output.unwrap_err();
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

    const OPENED: [&str; 3] = [
        "220 server.x ESMTP\r\n",
        "250 server.x\r\n",
        "250 2.1.0 Ok\r\n",
    ];

    /// A caller's session stays open, with the capabilities of its EHLO.
    #[test]
    fn a_session_opened_for_a_caller_keeps_its_stream_and_capabilities() {
        let reads = ["220 server.x ESMTP\r\n", "250-server.x\r\n250 DSN\r\n"];
        let backend = backend();
        let run = hand(&reads, backend.session(IO));
        let (session, data) = run.output.unwrap();
        assert!(!run.closed && !session.lost);
        assert_eq!(Handle(0), session.handle);
        assert_eq!(vec![Cow::Borrowed("DSN")], data.capabilities);
        assert_eq!(vec!["EHLO client.x"], run.lines);
    }

    /// The `Bcc:` recipient gets an envelope, not a header field.
    #[test]
    fn a_submission_sends_every_recipient_without_the_bcc_field() {
        let mut reads = Vec::from(OPENED);
        reads.extend([
            "250 2.1.5 Ok\r\n",
            "250 2.1.5 Ok\r\n",
            "354 go\r\n",
            "250 2.0.0 queued\r\n",
            "221 bye\r\n",
        ]);
        let message = b"From: A <a@x>\r\nTo: b@x\r\nBcc: c@x\r\n\r\nhi\r\n";
        let run = submit(&reads, message);
        run.output.unwrap();
        assert!(run.closed);
        let expected = [
            "EHLO client.x",
            "MAIL FROM:<a@x>",
            "RCPT TO:<b@x>",
            "RCPT TO:<c@x>",
            "DATA",
            "From: A <a@x>",
            "To: b@x",
            "",
            "hi",
            ".",
            "QUIT",
        ];
        assert_eq!(expected.as_slice(), run.lines);
    }

    /// The reply text is made safe to print on a terminal.
    #[test]
    fn a_refused_recipient_is_coded_and_its_text_sanitized() {
        let mut reads = Vec::from(OPENED);
        reads.extend(["550 5.1.1 user\u{202e} \tunknown\r\n", "250 2.0.0 Ok\r\n"]);
        let run = submit(&reads, b"From: a@x\r\nTo: b@x\r\n\r\nhi\r\n");
        assert!(run.closed);
        assert_eq!(vec!["RCPT TO:<b@x>", "RSET"], run.lines[2..]);
        let err = run.output.unwrap_err();
        assert_eq!("recipient-refused", err.code.name());
        let text = "SMTP server refused recipient <b@x>: 550 5.1.1 user\u{fffd} \u{fffd}unknown";
        assert_eq!(text, err.text);
    }

    /// A backend authenticating with PLAIN under the secret of key 1.
    fn plain() -> SmtpPimBackend {
        let user = PimSaslUser {
            username: String::from("me"),
            secret: PimSecretKey(1),
        };
        let sasl = Some(PimSasl::Plain {
            authzid: None,
            user,
        });
        SmtpPimBackend { sasl, ..backend() }
    }

    const GREETED: [&str; 2] = [
        "220 server.x ESMTP\r\n",
        "250-server.x\r\n250 AUTH PLAIN\r\n",
    ];

    /// The secret is asked before connecting, and kept when accepted.
    #[test]
    fn a_session_asks_its_secret_before_connecting() {
        let mut reads = Vec::from(GREETED);
        reads.push("235 2.7.0 accepted\r\n");
        let run = hand(&reads, plain().session(IO));
        assert!(run.output.is_ok() && !run.closed);
        assert_eq!("<get 1>", run.lines[0]);
        assert!(!run.lines.iter().any(|line| line.starts_with("<forget")));
    }

    /// The host is told of a refused secret once the stream is closed.
    #[test]
    fn a_refused_authentication_tells_the_host_of_its_secret() {
        let mut reads = Vec::from(GREETED);
        reads.push("535 5.7.8 refused\r\n");
        let run = hand(&reads, plain().session(IO));
        let Err(err) = run.output else {
            panic!("a refused authentication opened a session");
        };
        assert_eq!("session", err.code.name());
        assert!(run.closed);
        assert_eq!("<get 1>", run.lines[0]);
        assert_eq!(Some("<forget 1>"), run.lines.last().map(String::as_str));
    }
}
