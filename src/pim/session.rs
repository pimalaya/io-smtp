//! # Session
//!
//! The session the backend keeps between submissions: reused while it
//! answers `RSET`, opened and authenticated otherwise, ended by `close`.

use io_free::buffer::Handle;
use io_net::NetAsk;
use io_pim::{error::PimError, secret::PimSecret};
use log::debug;

use crate::{
    pim::{
        SmtpPimBackend, SmtpPimVocab,
        sasl::{smtp_pim_auth_refused, smtp_pim_sasl, smtp_pim_sasl_forget},
    },
    rfc5321::{quit::smtp_quit, rset::smtp_rset},
    session::{smtp_session_connect, smtp_session_start, transport::SmtpSessionTransport},
};

/// An open, authenticated SMTP session.
#[derive(Clone, Debug)]
pub(crate) struct SmtpPimSession {
    pub(crate) handle: Handle,
}

/// Takes the kept session if it still answers `RSET`, else opens one.
///
/// A kept session failing its `RSET` is closed and reopened: nothing
/// was handed over on it yet.
pub(crate) async fn smtp_pim_session_open<S: PimSecret<V>, V: SmtpPimVocab>(
    backend: &mut SmtpPimBackend<S, V>,
) -> Result<SmtpPimSession, PimError> {
    let io = backend.io;

    if let Some(session) = backend.session.take() {
        match smtp_rset(io, session.handle).await {
            Ok(()) => return Ok(session),
            Err(_) => {
                debug!("reopen session failing its rset");
                let _ = io.close(session.handle).await;
            }
        }
    }

    let config = &backend.config;
    let sasl = match (&config.transport, &config.sasl) {
        (SmtpSessionTransport::Unix(_), _) | (_, None) => None,
        (transport, Some(sasl)) => Some(smtp_pim_sasl(io, transport, sasl).await?),
    };

    let handle = smtp_session_connect(io, &config.transport, &config.session)
        .await
        .map_err(PimError::failed)?;

    let started = smtp_session_start(
        io,
        handle,
        &config.transport,
        &config.domain,
        sasl,
        &config.session,
    )
    .await;

    if let Err(err) = started {
        let _ = io.close(handle).await;

        if smtp_pim_auth_refused(&err)
            && let Some(sasl) = &config.sasl
        {
            debug!("forget the secret the server refused");
            smtp_pim_sasl_forget(sasl);
        }

        return Err(PimError::failed(err));
    }

    Ok(SmtpPimSession { handle })
}

/// Ends the session the backend keeps, if any.
pub(crate) async fn smtp_pim_close<S: PimSecret<V>, V: SmtpPimVocab>(
    backend: &mut SmtpPimBackend<S, V>,
) {
    let Some(session) = backend.session.take() else {
        return;
    };

    debug!("close session");
    let _ = smtp_quit(backend.io, session.handle).await;
    let _ = backend.io.close(session.handle).await;
}
