//! SMTP composite coroutine; chains MAIL FROM, one RCPT TO per
//! recipient, then DATA.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     message::{SmtpMessageSendOptions, smtp_message_send},
//!     rfc5321::{SmtpForwardPath, SmtpMailbox, SmtpReversePath},
//! };
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negociated, AUTH consumed)
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let alice = SmtpMailbox::try_from("alice@example.org").unwrap();
//! let bob = SmtpMailbox::try_from("bob@example.org").unwrap();
//! let message = b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: hi\r\n\r\nhello\r\n";
//!
//! let reverse_path = SmtpReversePath::SmtpMailbox(alice);
//! let forward_paths = [SmtpForwardPath(bob)];
//! let options = SmtpMessageSendOptions::default();
//!
//! let coroutine = pin!(smtp_message_send(
//!     Io::<Smtp>::new(),
//!     Handle(0),
//!     &reverse_path,
//!     &forward_paths,
//!     message,
//!     &options,
//! ));
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request: ask, mut answer } => {
//!             match ask {
//!                 SmtpYield::Net(NetYield::Write((_, bytes))) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read((handle, _))) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
//!                 }
//!                 _ => unreachable!("a send only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! let _refused = output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

use bounded_static::IntoBoundedStatic;
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{
        SmtpForwardPath, SmtpParameter, SmtpReversePath,
        data::{SmtpDataError, smtp_data},
        mail::smtp_mail,
        rcpt::smtp_rcpt,
        rset::smtp_rset,
    },
    scan::position,
    send::{SmtpCommandError, SmtpCommandFailure, SmtpCommandSendError},
};
use io_free::{io::Io, net::Handle};

const CR: u8 = b'\r';
const LF: u8 = b'\n';
const CRLF: &[u8] = b"\r\n";

/// The reply code of a server closing the connection.
pub(crate) const CLOSING: u16 = 421;

/// Failure causes during the SMTP send composite coroutine.
///
/// The message reached nobody, except after
/// [`SmtpDataError::Unconfirmed`], where it may have. When the server
/// refused a recipient or the DATA command, RSET was sent first, so the
/// connection is ready for another transaction, unless that RSET failed
/// ([`ResetFailed`](Self::ResetFailed)); after any other failure, drop
/// it.
#[derive(Debug)]
pub enum SmtpMessageSendError {
    /// The MAIL FROM step failed.
    MailFrom(SmtpCommandError),
    /// A RCPT TO step failed.
    RcptTo {
        /// The forward path of the recipient, boxed to keep the error
        /// small.
        forward_path: Box<SmtpForwardPath<'static>>,
        /// What the step failed with.
        error: SmtpCommandError,
    },
    /// The server refused every recipient, leaving none to send to.
    NoRecipient(Vec<SmtpMessageSendRefusal>),
    /// The DATA step failed.
    Data(SmtpDataError),
    /// The transaction was aborted after `failure`, and the RSET was not
    /// written, or its reply not read whole: the stream is out of step.
    ResetFailed {
        /// Why the transaction was aborted.
        failure: Box<SmtpMessageSendError>,
        /// Why the RSET failed.
        cause: SmtpCommandSendError,
    },
}

impl fmt::Display for SmtpMessageSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MailFrom(err) => fmt::Display::fmt(err, f),
            Self::RcptTo { forward_path, .. } => write!(f, "Recipient {forward_path}"),
            Self::NoRecipient(_) => f.write_str("SMTP server refused every recipient"),
            Self::Data(err) => fmt::Display::fmt(err, f),
            Self::ResetFailed { failure, .. } => {
                write!(f, "{failure}, and the RSET after it failed")
            }
        }
    }
}

impl Error for SmtpMessageSendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MailFrom(err) => err.source(),
            Self::RcptTo { error, .. } => Some(error),
            Self::NoRecipient(_) => None,
            Self::Data(err) => err.source(),
            Self::ResetFailed { cause, .. } => Some(cause),
        }
    }
}

impl From<SmtpDataError> for SmtpMessageSendError {
    fn from(err: SmtpDataError) -> Self {
        Self::Data(err)
    }
}

/// A recipient the server refused, with its reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmtpMessageSendRefusal {
    /// The forward path of the recipient.
    pub forward_path: SmtpForwardPath<'static>,
    /// The reply code.
    pub code: u16,
    /// The reply text.
    pub message: String,
}

/// Options for [`smtp_message_send`].
#[derive(Clone, Debug, Default)]
pub struct SmtpMessageSendOptions {
    /// Transmit the `Bcc` and `Resent-Bcc` fields instead of removing
    /// them (RFC 5322 3.6.3, 3.6.6).
    pub keep_bcc: bool,
    /// ESMTP parameters of the MAIL FROM command (RFC 5321 4.1.1.2), such
    /// as the DSN `RET` and `ENVID` (RFC 3461 4.3, 4.4).
    pub mail_parameters: Vec<SmtpParameter<'static>>,
    /// ESMTP parameters of every RCPT TO command (RFC 5321 4.1.1.3), such
    /// as the DSN `NOTIFY` (RFC 3461 4.1).
    pub rcpt_parameters: Vec<SmtpParameter<'static>>,
    /// Send to the recipients the server accepts when it refuses others,
    /// instead of sending to none.
    pub skip_refused_recipients: bool,
}

/// Sends `message` (headers plus body): `MAIL FROM`, one `RCPT TO` per
/// recipient, then `DATA`.
///
/// It submits a message rather than relaying one: unless told to keep
/// them, the `Bcc` and `Resent-Bcc` fields are removed from the
/// transmitted header section, so the blind recipients reached through
/// the forward paths stay hidden. The message is copied only then.
///
/// One refused recipient fails the whole send, naming it, unless
/// [`SmtpMessageSendOptions::skip_refused_recipients`] is set: the
/// refused recipients are then returned once the others got the
/// message. When the server refused a recipient or the DATA command,
/// `RSET` is sent before failing, whatever it answers; an RSET whose reply
/// never comes whole fails with [`SmtpMessageSendError::ResetFailed`].
pub async fn smtp_message_send<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    reverse_path: &SmtpReversePath<'_>,
    forward_paths: &[SmtpForwardPath<'_>],
    message: &[u8],
    options: &SmtpMessageSendOptions,
) -> Result<Vec<SmtpMessageSendRefusal>, SmtpMessageSendError> {
    let message = match options.keep_bcc {
        true => Cow::Borrowed(message),
        false => strip_bcc(message),
    };

    let mail = smtp_mail(io, handle, reverse_path, &options.mail_parameters).await;
    mail.map_err(SmtpMessageSendError::MailFrom)?;

    let mut accepted = false;
    let mut refused = Vec::new();

    for forward_path in forward_paths {
        let error = match smtp_rcpt(io, handle, forward_path, &options.rcpt_parameters).await {
            Ok(()) => {
                accepted = true;
                continue;
            }
            Err(error) => error,
        };

        let forward_path = forward_path.clone().into_static();

        let reset = match &error.failure {
            SmtpCommandFailure::Rejected { code, .. } => *code != CLOSING,
            SmtpCommandFailure::Send(_) => false,
        };

        match error.failure {
            SmtpCommandFailure::Rejected { code, message }
                if reset && options.skip_refused_recipients =>
            {
                debug!("rcpt to refused, skipped");

                refused.push(SmtpMessageSendRefusal {
                    forward_path,
                    code,
                    message,
                });
            }
            _ => {
                let error = SmtpMessageSendError::RcptTo {
                    forward_path: Box::new(forward_path),
                    error,
                };

                return Err(abort(io, handle, reset, error).await);
            }
        }
    }

    if !accepted && !refused.is_empty() {
        let error = SmtpMessageSendError::NoRecipient(refused);
        return Err(abort(io, handle, true, error).await);
    }

    match smtp_data(io, handle, &message).await {
        Ok(()) => {
            debug!("message sent");
            Ok(refused)
        }
        Err(error) => {
            let reset =
                matches!(error, SmtpDataError::CommandRejected { code, .. } if code != CLOSING);
            Err(abort(io, handle, reset, error.into()).await)
        }
    }
}

/// Closes the transaction with `RSET` when `reset`, then fails with
/// `error`, whether the server accepted the RSET or refused it.
///
/// An RSET not written, or whose reply was not read whole, gives back
/// [`SmtpMessageSendError::ResetFailed`] around `error`: the stream is out
/// of step.
async fn abort<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    reset: bool,
    error: SmtpMessageSendError,
) -> SmtpMessageSendError {
    if !reset {
        return error;
    }

    debug!("rset after: {error}");

    let rset = smtp_rset(io, handle).await;

    match rset.map_err(|err| err.failure) {
        Err(SmtpCommandFailure::Send(cause)) => SmtpMessageSendError::ResetFailed {
            failure: Box::new(error),
            cause,
        },
        Ok(()) | Err(SmtpCommandFailure::Rejected { .. }) => error,
    }
}

/// Removes every `Bcc` and `Resent-Bcc` field, folded lines included,
/// from the header section of `message`, leaving the body untouched.
///
/// A line ends where `DATA` ends it: at CRLF, a bare CR or a bare LF.
/// `message` is returned as is when it carries no such field.
fn strip_bcc(message: &[u8]) -> Cow<'_, [u8]> {
    let mut out = Vec::new();
    // NOTE: message[..copied] is in out already, once a field was stripped.
    let mut copied = 0;
    let mut stripped = false;
    let mut in_bcc = false;
    let mut start = 0;

    while start < message.len() {
        let rest = &message[start..];

        let (len, end) = match position(rest, |b| (b == CR) | (b == LF)) {
            Some(i) if rest.get(i..i + 2) == Some(CRLF) => (i, start + i + 2),
            Some(i) => (i, start + i + 1),
            None => (rest.len(), message.len()),
        };

        if len == 0 {
            break;
        }

        let line = &rest[..len];

        if !matches!(line.first(), Some(b' ' | b'\t')) {
            in_bcc = is_bcc(line);
        }

        if in_bcc {
            if !stripped {
                out.reserve(message.len());
                stripped = true;
            }

            out.extend_from_slice(&message[copied..start]);

            // NOTE: a kept bare CR must not pair with an LF after the field
            if out.last() == Some(&CR) {
                out.push(LF);
            }

            copied = end;
        }

        start = end;
    }

    if !stripped {
        return Cow::Borrowed(message);
    }

    out.extend_from_slice(&message[copied..]);
    Cow::Owned(out)
}

/// Whether a header line opens a `Bcc` or `Resent-Bcc` field, allowing
/// the obsolete whitespace before the colon (RFC 5322 4.5.3).
fn is_bcc(line: &[u8]) -> bool {
    line.iter()
        .position(|&byte| byte == b':')
        .is_some_and(|colon| {
            let name = line[..colon].trim_ascii_end();
            name.eq_ignore_ascii_case(b"bcc") || name.eq_ignore_ascii_case(b"resent-bcc")
        })
}

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::{vec, vec::Vec};

    use crate::{
        coroutine::{Smtp, SmtpOutput, SmtpYield, script::HANDLE},
        message::*,
        rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet},
        rfc5321::{SmtpMailbox, data::SmtpDataPieces},
    };
    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        net::{NetOutput, NetYield},
        pump::{Pump, PumpState},
    };

    #[test]
    fn removes_the_bcc_field_and_keeps_everything_else() {
        let raw =
            b"From: a@x\r\nTo: b@x\r\nBcc: c@x\r\nSubject: s\r\n\r\nBcc: in the body stays\r\n";
        assert_eq!(
            &*strip_bcc(raw),
            b"From: a@x\r\nTo: b@x\r\nSubject: s\r\n\r\nBcc: in the body stays\r\n"
        );
    }

    #[test]
    fn removes_folded_continuation_lines_and_any_case() {
        let raw = b"From: a@x\r\nBCC: c@x,\r\n d@x,\r\n\te@x\r\nTo: b@x\r\n\r\nbody\r\n";
        assert_eq!(&*strip_bcc(raw), b"From: a@x\r\nTo: b@x\r\n\r\nbody\r\n");
    }

    #[test]
    fn removes_the_obsolete_spelling_with_space_before_the_colon() {
        let raw = b"From: a@x\r\nBcc : c@x\r\nTo: b@x\r\n\r\nbody\r\n";
        assert_eq!(&*strip_bcc(raw), b"From: a@x\r\nTo: b@x\r\n\r\nbody\r\n");
    }

    #[test]
    fn leaves_a_message_without_bcc_byte_identical() {
        let raw = b"From: a@x\nTo: b@x\nX-Bccish: keep\n\nbody\n";
        assert_eq!(&*strip_bcc(raw), raw);
    }

    #[test]
    fn removes_the_bcc_field_after_a_bare_cr() {
        let raw = b"To: b@x\rBcc: c@x\r\n\r\nbody\r\n";
        let written = transmitted(raw, SmtpMessageSendOptions::default());
        assert_eq!(written[3], b"To: b@x\r\n\r\nbody\r\n.\r\n");
    }

    #[test]
    fn keeps_the_empty_line_between_a_bare_cr_and_a_bare_lf() {
        let raw = b"To: b@x\rBcc: c@x\n\nbody\n";
        let written = transmitted(raw, SmtpMessageSendOptions::default());
        assert_eq!(written[3], b"To: b@x\r\n\r\nbody\r\n.\r\n");
    }

    #[test]
    fn removes_the_resent_bcc_field() {
        let raw = b"Resent-To: b@x\r\nResent-Bcc: c@x,\r\n d@x\r\nTo: e@x\r\n\r\nbody\r\n";
        assert_eq!(
            &*strip_bcc(raw),
            b"Resent-To: b@x\r\nTo: e@x\r\n\r\nbody\r\n"
        );
    }

    /// Every short message made of field names, blanks and line endings:
    /// what `DATA` transmits is what it would transmit with the blind
    /// fields kept, less every line of theirs and nothing else.
    #[test]
    fn matches_a_line_by_line_removal() {
        let alphabet: [&[u8]; 7] = [b"Bcc:", b"Resent-Bcc:", b"To:", b"x", b" ", b"\r", b"\n"];
        let mut message = Vec::new();

        for len in 0..=6u32 {
            for mut n in 0..alphabet.len().pow(len) {
                message.clear();

                for _ in 0..len {
                    message.extend_from_slice(alphabet[n % alphabet.len()]);
                    n /= alphabet.len();
                }

                let kept = body(&message);
                let sent = body(&strip_bcc(&message));
                let expected = line_by_line(&kept);

                assert_eq!(sent, expected, "{}", message.escape_ascii());
            }
        }
    }

    /// The `DATA` payload of `message`, its pieces joined.
    fn body(message: &[u8]) -> Vec<u8> {
        SmtpDataPieces::new(message).collect::<Vec<_>>().concat()
    }

    /// A `DATA` payload without the lines of its blind fields, an empty
    /// message being transmitted as one empty line.
    fn line_by_line(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut in_header = true;
        let mut in_blind = false;

        let message = payload.strip_suffix(b".\r\n").unwrap();

        for line in message.split_inclusive(|b| *b == b'\n') {
            let content = line.strip_suffix(b"\r\n").unwrap();

            if content.is_empty() {
                in_header = false;
            }

            if in_header && !matches!(content.first(), Some(b' ' | b'\t')) {
                let colon = content.iter().position(|b| *b == b':');
                let name = colon.map(|i| content[..i].trim_ascii_end().to_ascii_lowercase());
                in_blind = name.is_some_and(|name| name == b"bcc" || name == b"resent-bcc");
            }

            if in_header && in_blind {
                continue;
            }

            out.extend_from_slice(line);
        }

        if out.is_empty() {
            out.extend_from_slice(b"\r\n");
        }

        out.extend_from_slice(b".\r\n");
        out
    }

    #[test]
    fn transmits_the_bcc_field_only_when_kept() {
        let raw = b"From: a@x\r\nBcc: c@x\r\n\r\nbody\r\n";

        let removed = transmitted(raw, SmtpMessageSendOptions::default());
        assert!(!removed[3].windows(4).any(|w| w == b"Bcc:"));

        let options = SmtpMessageSendOptions {
            keep_bcc: true,
            ..Default::default()
        };
        let kept = transmitted(raw, options);
        assert!(kept[3].windows(4).any(|w| w == b"Bcc:"));
    }

    #[test]
    fn sends_the_parameters_on_mail_from_and_rcpt_to() {
        let notify = SmtpDsnNotify::SUCCESS | SmtpDsnNotify::FAILURE;
        let options = SmtpMessageSendOptions {
            mail_parameters: vec![
                SmtpDsnRet::Hdrs.into_parameter(),
                SmtpParameter::envid("abc123").unwrap(),
            ],
            rcpt_parameters: vec![notify.into_parameter()],
            ..Default::default()
        };

        let written = transmitted(b"\r\nbody\r\n", options);
        assert_eq!(written[0], b"MAIL FROM:<a@x> RET=HDRS ENVID=abc123\r\n");
        assert_eq!(written[1], b"RCPT TO:<c@x> NOTIFY=SUCCESS,FAILURE\r\n");
    }

    #[test]
    fn names_the_refused_recipient_and_resets() {
        let replies = [OK, OK, b"550-5.1.1 User\r\n550 unknown\r\n", OK];
        let (written, result) = sent(&["c@x", "d@x", "e@x"], Default::default(), &replies);

        let Err(SmtpMessageSendError::RcptTo {
            forward_path,
            error,
        }) = result
        else {
            panic!("expected SmtpMessageSendError::RcptTo, got {result:?}");
        };

        let SmtpCommandFailure::Rejected { code, message } = &error.failure else {
            panic!("expected Rejected, got {error:?}");
        };

        assert_eq!(*forward_path, path("d@x"));
        assert_eq!(error.command, "RCPT TO");
        assert_eq!(*code, 550);
        assert_eq!(message, "5.1.1 User unknown");

        let commands: [&[u8]; 4] = [
            b"MAIL FROM:<a@x>\r\n",
            b"RCPT TO:<c@x>\r\n",
            b"RCPT TO:<d@x>\r\n",
            b"RSET\r\n",
        ];
        assert_eq!(written, commands);
    }

    #[test]
    fn keeps_the_first_error_when_rset_fails() {
        let replies = [OK, b"550 no such user\r\n", b"500 what\r\n"];
        let (_, result) = sent(&["c@x"], Default::default(), &replies);
        assert!(matches!(result, Err(SmtpMessageSendError::RcptTo { .. })));
    }

    /// An RSET whose reply never came whole leaves the stream out of
    /// step, so the failure says so around the error it followed.
    #[test]
    fn a_lost_rset_wraps_the_first_error() {
        let replies = [OK, b"550 no such user\r\n", b""];
        let (_, result) = sent(&["c@x"], Default::default(), &replies);

        let Err(SmtpMessageSendError::ResetFailed { failure, cause }) = result else {
            panic!("expected SmtpMessageSendError::ResetFailed, got {result:?}");
        };

        assert!(matches!(*failure, SmtpMessageSendError::RcptTo { .. }));
        assert!(matches!(cause, SmtpCommandSendError::Eof));
    }

    #[test]
    fn sends_no_rset_when_the_session_state_is_unknown() {
        for rcpt_reply in [b"".as_slice(), b"421 closing\r\n", b"999 x\r\n"] {
            let replies = [OK, rcpt_reply];
            let (written, result) = sent(&["c@x"], Default::default(), &replies);
            assert!(matches!(result, Err(SmtpMessageSendError::RcptTo { .. })));
            assert_eq!(written.last().unwrap(), b"RCPT TO:<c@x>\r\n");
        }
    }

    #[test]
    fn sends_no_rset_after_a_refused_mail_from() {
        let replies = [b"550 sender refused\r\n".as_slice()];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        assert!(matches!(result, Err(SmtpMessageSendError::MailFrom(_))));
        assert_eq!(written.len(), 1);
    }

    #[test]
    fn resets_after_a_refused_data_command() {
        let replies = [OK, OK, b"554 no valid recipients\r\n", OK];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        let Err(SmtpMessageSendError::Data(error)) = result else {
            panic!("expected SmtpMessageSendError::Data, got {result:?}");
        };

        assert!(matches!(
            error,
            SmtpDataError::CommandRejected { code: 554, .. }
        ));
        assert_eq!(written.last().unwrap(), b"RSET\r\n");
    }

    #[test]
    fn sends_no_rset_once_the_body_was_answered() {
        let replies = [OK, OK, b"354 go\r\n", b"552 too large\r\n"];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        assert!(matches!(result, Err(SmtpMessageSendError::Data(_))));
        assert_eq!(written.len(), 4);
    }

    #[test]
    fn a_lost_reply_to_the_body_returns_unconfirmed() {
        let replies = [OK, OK, b"354 go\r\n", b""];
        let (written, result) = sent(&["c@x"], Default::default(), &replies);

        assert!(matches!(
            result,
            Err(SmtpMessageSendError::Data(SmtpDataError::Unconfirmed(_)))
        ));
        assert_eq!(written.len(), 4);
    }

    #[test]
    fn skips_the_refused_recipients_when_told_to() {
        let options = SmtpMessageSendOptions {
            skip_refused_recipients: true,
            ..Default::default()
        };

        let replies = [OK, b"550 no such user\r\n", OK, b"354 go\r\n", OK];
        let (written, result) = sent(&["c@x", "d@x"], options, &replies);

        let refused = SmtpMessageSendRefusal {
            forward_path: path("c@x"),
            code: 550,
            message: "no such user".into(),
        };
        assert_eq!(result.unwrap(), [refused]);
        assert_eq!(written[3], b"DATA\r\n");
        assert_eq!(written.len(), 5);
    }

    #[test]
    fn fails_when_every_recipient_is_refused() {
        let options = SmtpMessageSendOptions {
            skip_refused_recipients: true,
            ..Default::default()
        };

        let replies = [OK, b"550 no such user\r\n", b"551 not local\r\n", OK];
        let (written, result) = sent(&["c@x", "d@x"], options, &replies);

        let Err(SmtpMessageSendError::NoRecipient(refused)) = result else {
            panic!("expected SmtpMessageSendError::NoRecipient, got {result:?}");
        };

        let codes: Vec<u16> = refused.iter().map(|refusal| refusal.code).collect();
        assert_eq!(codes, [550, 551]);
        assert_eq!(written.last().unwrap(), b"RSET\r\n");
        assert_eq!(written.len(), 4);
    }

    const OK: &[u8] = b"250 ok\r\n";

    type SendResult = Result<Vec<SmtpMessageSendRefusal>, SmtpMessageSendError>;

    fn path(address: &'static str) -> SmtpForwardPath<'static> {
        SmtpForwardPath(SmtpMailbox::try_from(address).unwrap())
    }

    /// Runs the send of one message against canned replies, returning
    /// every write.
    fn transmitted(raw: &[u8], options: SmtpMessageSendOptions) -> Vec<Vec<u8>> {
        let replies = [OK, OK, b"354 go\r\n", OK];
        let (written, result) = run(&["c@x"], raw, options, &replies);
        result.unwrap();
        written
    }

    /// Runs a send to the given recipients against canned replies,
    /// returning every write and how it completed.
    fn sent(
        recipients: &[&'static str],
        options: SmtpMessageSendOptions,
        replies: &[&[u8]],
    ) -> (Vec<Vec<u8>>, SendResult) {
        run(recipients, b"body\r\n", options, replies)
    }

    /// Drives the send over a host recording every write, its pieces
    /// joined, and answering each read with the next canned reply, an
    /// empty one meaning EOF.
    fn run(
        recipients: &[&'static str],
        raw: &[u8],
        options: SmtpMessageSendOptions,
        replies: &[&[u8]],
    ) -> (Vec<Vec<u8>>, SendResult) {
        let SmtpForwardPath(sender) = path("a@x");
        let reverse_path = SmtpReversePath::SmtpMailbox(sender);
        let forward_paths: Vec<_> = recipients.iter().copied().map(path).collect();

        let io = Io::<Smtp>::new();
        let send = smtp_message_send(io, HANDLE, &reverse_path, &forward_paths, raw, &options);
        let send = pin!(send);

        let mut pump = Pump::<Smtp, _, _>::new(send, ReadBuffer::new(4096, 1024 * 1024));
        let mut replies = replies.iter().copied();
        let mut written = Vec::new();

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ask,
                    mut answer,
                } => match ask {
                    SmtpYield::Net(NetYield::Write((_, pieces))) => {
                        written.push(pieces);
                        answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    SmtpYield::Net(NetYield::Read((handle, _))) => {
                        let reply = replies.next().expect("no canned reply left");
                        let spare = answer.spare(handle).unwrap();
                        spare[..reply.len()].copy_from_slice(reply);
                        answer.filled(handle, reply.len());
                    }
                    _ => panic!("expected a read or a write"),
                },
                PumpState::Complete(output) => break output,
            }
        };

        (written, output)
    }
}
