//! The SASL exchange shared by every AUTH mechanism (RFC 4954 §4): the
//! mechanism computes, this module writes and reads.

use alloc::{borrow::Cow, string::String, vec::Vec};

use io_sasl::coroutine::{SaslArg, SaslCoroutine, SaslCoroutineState, SaslYield};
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
    send::{SmtpCommandSendError, smtp_command_send_owned},
};
use io_free::{io::Io, net::Handle};

/// Resumes a mechanism, returning the payload it wants written.
pub(crate) fn sasl_resume<M, E>(mechanism: &mut M, arg: SaslArg<'_>) -> Result<Option<Vec<u8>>, E>
where
    M: SaslCoroutine,
    E: From<M::Error>,
{
    match mechanism.resume(arg) {
        SaslCoroutineState::Yielded(SaslYield::WantsWrite(payload)) => Ok(Some(payload)),
        SaslCoroutineState::Yielded(SaslYield::WantsRead) => Ok(None),
        SaslCoroutineState::Complete(result) => result.map(|()| None).map_err(Into::into),
    }
}

/// Answers a 334 challenge with the mechanism's next payload.
pub(crate) fn sasl_answer<M, E>(
    mechanism: &mut M,
    response: &SmtpResponse<'_>,
) -> Result<Vec<u8>, E>
where
    M: SaslCoroutine,
    E: From<M::Error> + From<SmtpAuthChallengeError>,
{
    let challenge = parse_challenge(&response.text().0)?;
    let payload = sasl_resume::<M, E>(mechanism, SaslArg::Input(&challenge))?;
    Ok(payload.unwrap_or_default())
}

/// Sends a continuation line carrying `payload`.
pub(crate) async fn auth_continue<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    payload: Vec<u8>,
) -> Result<SmtpResponse<'static>, SmtpCommandSendError> {
    let data: Vec<u8> = SmtpAuthData::r#continue(payload.into_boxed_slice()).into();
    smtp_command_send_owned(io, handle, data).await
}

/// Cancels the exchange; whatever the server answers, it fails with
/// `error`.
pub(crate) async fn auth_cancel<V: SmtpIo, E>(io: Io<V>, handle: Handle, error: E) -> E {
    debug!("cancel exchange");
    let data: Vec<u8> = SmtpAuthData::Cancel.into();
    let _ = smtp_command_send_owned(io, handle, data).await;
    error
}

/// Cancels the exchange after a refusal read whole; whatever the server
/// answers, it fails with `error`, unless the cancellation was not
/// written or its reply not read whole, which fails with that failure:
/// the stream is then out of step.
pub(crate) async fn auth_cancel_refused<V: SmtpIo, E>(io: Io<V>, handle: Handle, error: E) -> E
where
    E: From<SmtpCommandSendError>,
{
    debug!("cancel exchange");
    let data: Vec<u8> = SmtpAuthData::Cancel.into();

    match smtp_command_send_owned(io, handle, data).await {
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

/// How a mechanism sending an initial response reports its failures.
pub(crate) trait SmtpAuthFailure<M: SaslCoroutine>:
    From<M::Error> + From<SmtpAuthChallengeError> + From<SmtpCommandSendError> + From<SmtpEhloError>
{
    /// The server refused the exchange.
    fn rejected(mechanism: &mut M, code: u16, message: String) -> Self;

    /// The server accepted before asking for the credentials it holds
    /// back.
    fn expected_continuation() -> Self;
}

/// The exchange of a mechanism speaking first: its initial response
/// travels inline (SASL-IR) or answers the empty challenge, then every
/// further challenge goes to the mechanism.
///
/// With the response inlined, a 334 carries what only the mechanism
/// reads (an OAuth rejection JSON). Without it, a server accepting first
/// never asked for what it is authenticating. The mechanism is told the
/// exchange ended rather than dropped, so that a mechanism with something
/// left to verify refuses a success it cannot prove.
pub(crate) async fn auth_initial_response<V, M, E>(
    io: Io<V>,
    handle: Handle,
    name: &'static str,
    mut mechanism: M,
    domain: &SmtpEhloDomain<'_>,
    initial_request: bool,
    ensure_capabilities: bool,
) -> Result<(), E>
where
    V: SmtpIo,
    M: SaslCoroutine,
    E: SmtpAuthFailure<M>,
{
    let payload = sasl_resume::<M, E>(&mut mechanism, SaslArg::None)?;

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
    let mut response = smtp_command_send_owned(io, handle, command).await?;
    let mut first = true;

    loop {
        if response.code == SmtpReplyCode::AUTH_CONTINUE {
            let payload = match pending.take() {
                Some(payload) => payload,
                None => match sasl_answer::<M, E>(&mut mechanism, &response) {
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

            sasl_resume::<M, E>(&mut mechanism, SaslArg::Done)?;
            auth_done(io, handle, domain, ensure_capabilities).await?;
            return Ok(());
        }

        let code = response.code.code();
        let message = response.message();
        return Err(E::rejected(&mut mechanism, code, message));
    }
}
