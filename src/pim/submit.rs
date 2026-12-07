//! # Submit
//!
//! The `mail.submit` capability of the backend: the envelope checked
//! before any I/O, then the message sent on the session it keeps.

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_pim::{
    error::PimError,
    mail::submit::{PimMailSubmitOutput, PimMailSubmitParams},
    secret::PimSecret,
};
use log::debug;

use crate::{
    message::{SmtpMessageSendOptions, smtp_message_send},
    pim::{SmtpPimBackend, SmtpPimVocab, session::smtp_pim_session_open},
    rfc5321::{
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
        syntax_error::SmtpSyntaxError,
    },
};

/// An envelope address SMTP cannot carry.
#[derive(Debug)]
pub struct SmtpPimAddressError {
    /// The address as given.
    pub address: String,
    /// Why it cannot be carried.
    pub err: SmtpSyntaxError,
}

impl fmt::Display for SmtpPimAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let address = self.address.escape_debug();
        write!(f, "Invalid email address `{address}` in envelope")
    }
}

impl Error for SmtpPimAddressError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.err)
    }
}

/// Submits a message: refuses an envelope address SMTP cannot carry
/// before any I/O, then sends it on the session the backend keeps, or on
/// one it opens.
///
/// A failed send closes the session: the next submission opens another.
pub(crate) async fn smtp_pim_submit<S: PimSecret<V>, V: SmtpPimVocab>(
    backend: &mut SmtpPimBackend<S, V>,
    params: &PimMailSubmitParams<'_>,
) -> Result<PimMailSubmitOutput, PimError> {
    let from = SmtpReversePath::SmtpMailbox(smtp_pim_mailbox(&params.from)?);
    let mut to = Vec::with_capacity(params.rcpts.len());
    for rcpt in &params.rcpts {
        to.push(SmtpForwardPath::from(smtp_pim_mailbox(rcpt)?));
    }

    let io = backend.io;
    let session = smtp_pim_session_open(backend).await?;
    let opts = SmtpMessageSendOptions::default();

    debug!("send message");
    let sent = smtp_message_send(io, session.handle, &from, &to, params.message, &opts).await;

    if let Err(err) = sent {
        let _ = io.close(session.handle).await;
        return Err(PimError::failed(err));
    }

    backend.session = Some(session);
    Ok(PimMailSubmitOutput::default())
}

fn smtp_pim_mailbox(address: &str) -> Result<SmtpMailbox<'_>, PimError> {
    SmtpMailbox::try_from(address).map_err(|err| {
        PimError::refused(SmtpPimAddressError {
            address: String::from(address),
            err,
        })
    })
}
