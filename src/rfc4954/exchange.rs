//! # AUTH exchange
//!
//! The SASL exchange every AUTH mechanism shares (RFC 4954 §4): the mechanism
//! computes, this module writes and reads.

use core::pin::{Pin, pin};

use alloc::{borrow::Cow, string::String, vec::Vec};

use io_free::{
    buffer::{Handle, ReadBufferNone},
    io::Io,
    pump::{Pump, PumpState},
};
use io_sasl::exchange::{SaslAnswer, SaslExchange, SaslResponse};
use log::debug;
use secrecy::SecretBox;

use crate::{
    coroutine::SmtpIo,
    rfc4954::{
        auth::{SmtpAuthCommand, SmtpAuthMechanism},
        auth_data::{SmtpAuthChallengeError, SmtpAuthData, parse_challenge},
    },
    rfc5321::{
        ehlo::{SmtpEhloError, smtp_ehlo},
        ehlo_domain::SmtpEhloDomain,
        reply_code::SmtpReplyCode,
        response::SmtpResponse,
    },
    send::{SmtpCommandSendError, smtp_command_send},
};

/// The token of a mechanism, which asks the exchange and nothing else.
pub(crate) const SASL: Io<SaslExchange> = Io::new();

/// A mechanism run step by step, as the replies of the server come.
pub(crate) type SaslPump<'f, F> = Pump<'f, SaslExchange, F, ReadBufferNone>;

/// How a mechanism sending an initial response reports its failures, `M`
/// being its own.
pub(crate) trait SmtpAuthFailure<M>:
    From<M> + From<SmtpAuthChallengeError> + From<SmtpCommandSendError> + From<SmtpEhloError>
{
    /// The server refused the exchange; `cause` ends the mechanism, which may
    /// know why.
    fn rejected(cause: impl FnOnce() -> Option<M>, code: u16, message: String) -> Self;

    /// The server accepted before asking for the credentials held back.
    fn expected_continuation() -> Self;
}

/// Wraps a pinned mechanism, not started yet.
pub(crate) fn sasl_pump<F: Future>(auth: Pin<&mut F>) -> SaslPump<'_, F> {
    Pump::new(auth, ReadBufferNone::default())
}

/// Gives `answer` to the mechanism, `None` to start it, and runs it to the
/// next payload to write: `None` when it has none, or once it is over.
pub(crate) fn sasl_next<F, M>(
    auth: &mut SaslPump<'_, F>,
    answer: Option<SaslAnswer>,
) -> Result<Option<Vec<u8>>, M>
where
    F: Future<Output = Result<(), M>>,
{
    if let Some((asked, answer)) = auth.answer().zip(answer) {
        asked.reply(answer);
    }

    match auth.resume() {
        PumpState::Yielded { request, .. } => match request {
            SaslResponse::Send(payload) => Ok(Some(payload)),
            SaslResponse::Wait => Ok(None),
        },
        PumpState::Complete(result) => result.map(|()| None),
    }
}

/// Answers a 334 challenge with the mechanism's next payload.
pub(crate) fn sasl_answer<F, M, E>(
    auth: &mut SaslPump<'_, F>,
    response: &SmtpResponse<'_>,
) -> Result<Vec<u8>, E>
where
    F: Future<Output = Result<(), M>>,
    E: From<M> + From<SmtpAuthChallengeError>,
{
    let challenge = parse_challenge(&response.text().0)?;
    let payload = sasl_next(auth, Some(SaslAnswer::Input(challenge)))?;
    Ok(payload.unwrap_or_default())
}

/// Sends a continuation line carrying `payload`.
pub(crate) async fn auth_continue<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    payload: Vec<u8>,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    let data: Vec<u8> = SmtpAuthData::r#continue(payload.into_boxed_slice()).into();
    smtp_command_send(io, handle, data).await
}

/// Cancels the exchange and fails with `error`, whatever the server answers.
pub(crate) async fn auth_cancel<V: SmtpIo, E>(io: Io<V>, handle: Handle, error: E) -> E {
    debug!("cancel exchange");
    let data: Vec<u8> = SmtpAuthData::Cancel.into();
    let _ = smtp_command_send(io, handle, data).await;
    error
}

/// Cancels the exchange after a refusal read whole, then fails with `error`.
///
/// A cancellation not written, or its reply not read whole, fails with that
/// failure instead: the stream is out of step.
pub(crate) async fn auth_cancel_refused<V: SmtpIo, E>(io: Io<V>, handle: Handle, error: E) -> E
where
    E: From<SmtpCommandSendError>,
{
    debug!("cancel exchange");
    let data: Vec<u8> = SmtpAuthData::Cancel.into();

    match smtp_command_send(io, handle, data).await {
        Ok(_) => error,
        Err(err) => err.into(),
    }
}

/// Ends a successful exchange, refreshing the capabilities when asked.
pub(crate) async fn auth_done<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    domain: &SmtpEhloDomain<'_>,
    ensure_capabilities: bool,
) -> Result<(), SmtpEhloError> {
    debug!("authenticated");

    if ensure_capabilities {
        smtp_ehlo(io, handle, domain).await?;
        debug!("capabilities refreshed");
    }

    Ok(())
}

/// The exchange of a mechanism speaking first, inline (SASL-IR) or not.
///
/// Inlined, a 334 carries what only the mechanism reads (an OAuth rejection).
/// Held back, a 235 before any 334 never asked for it. The mechanism hears of
/// the end, so one with something left to verify refuses an unproved success.
pub(crate) async fn auth_initial_response<V, F, M, E>(
    io: Io<V>,
    handle: Handle,
    name: &'static str,
    mechanism: F,
    domain: &SmtpEhloDomain<'_>,
    initial_request: bool,
    ensure_capabilities: bool,
) -> Result<(), E>
where
    V: SmtpIo,
    F: Future<Output = Result<(), M>>,
    E: SmtpAuthFailure<M>,
{
    let mechanism = pin!(mechanism);
    let mut mechanism = sasl_pump(mechanism);
    let payload = sasl_next(&mut mechanism, None)?;

    let (initial_response, mut pending) = match payload {
        Some(payload) if initial_request => {
            (Some(SecretBox::new(payload.into_boxed_slice())), None)
        }
        payload => (None, payload),
    };

    let inlined = pending.is_none();

    let command: Vec<u8> = SmtpAuthCommand {
        mechanism: SmtpAuthMechanism(Cow::Borrowed(name)),
        initial_response,
    }
    .into();

    debug!("send auth {name}");
    let mut response = smtp_command_send(io, handle, command).await?;
    let mut first = true;

    loop {
        if response.code == SmtpReplyCode::AUTH_CONTINUE {
            let payload = match pending.take() {
                Some(payload) => payload,
                None => match sasl_answer::<_, _, E>(&mut mechanism, &response) {
                    Ok(payload) => payload,
                    Err(err) => return Err(auth_cancel(io, handle, err).await),
                },
            };

            debug!("send credentials");
            response = auth_continue(io, handle, payload).await?;
            first = false;
            continue;
        }

        if response.code == SmtpReplyCode::AUTH_SUCCESSFUL {
            if first && !inlined {
                return Err(E::expected_continuation());
            }

            sasl_next(&mut mechanism, Some(SaslAnswer::Done))?;
            auth_done(io, handle, domain, ensure_capabilities).await?;
            return Ok(());
        }

        let code = response.code.code();
        let message = response.message();
        let cause = || sasl_next(&mut mechanism, Some(SaslAnswer::Done)).err();
        return Err(E::rejected(cause, code, message));
    }
}
