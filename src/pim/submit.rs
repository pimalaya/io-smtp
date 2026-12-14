//! # Submit
//!
//! The `mail.submit` capability of the backend: the envelope checked
//! before any I/O, then the message sent on the session it keeps.

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_net::NetAsk;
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

/// Submits a message on the kept session, or on one it opens.
///
/// An envelope address SMTP cannot carry is refused before any I/O; a failed
/// send closes the session, the next submission opening another.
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

#[cfg(all(test, feature = "scram"))]
mod tests {
    use core::pin::pin;

    use alloc::{string::String, vec};

    use io_free::{
        buffer::ReadBuffer,
        pump::{Pump, PumpState},
    };
    use io_pim::{error::PimError, mail::submit::PimMailSubmitParams, secret::raw::PimSecretRaw};
    use io_random::RandomError;

    use crate::{
        coroutine::{Smtp, SmtpOutput, SmtpYield},
        pim::{SmtpPimBackend, SmtpPimConfig, sasl::SmtpPimSasl, submit::smtp_pim_submit},
        rfc5321::ehlo_domain::SmtpEhloDomain,
        session::{SmtpSessionOpenOptions, transport::SmtpSessionTransport},
    };

    /// A host without random bytes fails a SCRAM submission before any
    /// connection.
    #[test]
    fn a_scram_submission_fails_on_a_host_without_random_bytes() {
        let mut backend = SmtpPimBackend::<PimSecretRaw, Smtp>::new(SmtpPimConfig {
            transport: SmtpSessionTransport::Tcp {
                host: String::from("localhost"),
                port: 25,
            },
            domain: SmtpEhloDomain::try_from("localhost").unwrap(),
            session: SmtpSessionOpenOptions::default(),
            sasl: Some(SmtpPimSasl::ScramSha256 {
                username: String::from("alice"),
                password: PimSecretRaw("s3cret".into()),
            }),
        });
        let params = PimMailSubmitParams {
            from: String::from("alice@localhost"),
            rcpts: vec![String::from("bob@localhost")],
            message: b"Subject: hi\r\n\r\nHello.\r\n",
            copy: None,
        };

        let mut buffer = ReadBuffer::new(4096, 4096);
        let submit = pin!(smtp_pim_submit(&mut backend, &params));
        let mut pump = Pump::<Smtp, _, _>::new(submit, &mut buffer);

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: SmtpYield::Random(_),
                    answer,
                } => answer.reply(SmtpOutput::Random(Err(RandomError::Unavailable))),
                PumpState::Yielded {
                    request: SmtpYield::Net(_),
                    ..
                } => panic!("a submission without a nonce reached the network"),
                PumpState::Complete(output) => break output,
            }
        };

        assert!(matches!(output, Err(PimError::Failed(_))), "{output:?}");
    }
}
