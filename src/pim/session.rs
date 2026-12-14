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

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::{string::String, sync::Arc, vec, vec::Vec};

    use io_free::{
        buffer::{Handle, ReadBuffer},
        pump::{Pump, PumpState},
        vocab,
        vocab::Yields,
    };
    use io_net::{NetAnswer, NetClose, NetWrite, NetYield, connect::NetConnect, net_group};
    use io_pim::{
        error::PimError,
        secret::{
            command::PimSecretCommand,
            memo::{PimSecretMemo, PimSecretMemoCommand},
        },
    };
    use io_process::ProcessExec;
    use io_random::RandomBytes;
    use secrecy::SecretString;

    use crate::{
        pim::{SmtpPimBackend, SmtpPimConfig, sasl::SmtpPimSasl, session::smtp_pim_session_open},
        rfc5321::ehlo_domain::SmtpEhloDomain,
        session::{
            SmtpSessionOpenOptions, error::SmtpSessionOpenError, transport::SmtpSessionTransport,
        },
    };

    vocab! {
        Host, HostYield, HostOutput {
            Net(group net_group),
            Random(RandomBytes),
            Exec(ProcessExec),
        }
    }

    /// The program printing the password.
    fn pass() -> Vec<String> {
        vec![String::from("pass"), String::from("smtp")]
    }

    /// A PLAIN backend whose memo already holds the password.
    fn backend(memo: &Arc<PimSecretMemo>) -> SmtpPimBackend<PimSecretMemoCommand, Host> {
        memo.insert(pass(), SecretString::from("s3cret"));

        SmtpPimBackend::new(SmtpPimConfig {
            transport: SmtpSessionTransport::Tcp {
                host: String::from("localhost"),
                port: 25,
            },
            domain: SmtpEhloDomain::try_from("localhost").unwrap(),
            session: SmtpSessionOpenOptions::default(),
            sasl: Some(SmtpPimSasl::Plain {
                authzid: None,
                authcid: String::from("alice"),
                passwd: PimSecretMemoCommand {
                    memo: memo.clone(),
                    command: PimSecretCommand { argv: pass() },
                },
            }),
        })
    }

    /// Opens a session of `backend` on a connection answering each read
    /// with the next of `reads`, an empty one ending the stream.
    ///
    /// Returns the error, if any, and how many streams were closed.
    fn open(
        backend: &mut SmtpPimBackend<PimSecretMemoCommand, Host>,
        reads: &[&[u8]],
    ) -> (Option<PimError>, usize) {
        let mut reads = reads.iter();
        let mut closed = 0;
        let mut buffer = ReadBuffer::new(4096, 4096);
        let open = pin!(smtp_pim_session_open(backend));
        let mut pump = Pump::<Host, _, _>::new(open, &mut buffer);

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: HostYield::Net(NetYield::Connect(_)),
                    answer,
                } => answer.reply(<Host as Yields<NetConnect>>::reply(Ok(Handle(0)))),
                PumpState::Yielded {
                    request: HostYield::Net(NetYield::Write(_)),
                    answer,
                } => answer.reply(<Host as Yields<NetWrite>>::reply(Ok(()))),
                PumpState::Yielded {
                    request: HostYield::Net(NetYield::Read(params)),
                    mut answer,
                } => {
                    let read = reads.next().expect("a read past the script");
                    let spare = answer.spare(params.handle).expect("read buffer full");
                    spare[..read.len()].copy_from_slice(read);
                    answer.filled(params.handle, read.len());
                }
                PumpState::Yielded {
                    request: HostYield::Net(NetYield::Close(_)),
                    answer,
                } => {
                    closed += 1;
                    answer.reply(<Host as Yields<NetClose>>::reply(Ok(())));
                }
                PumpState::Yielded { .. } => panic!("unexpected request"),
                PumpState::Complete(output) => break output.err(),
            }
        };

        (output, closed)
    }

    /// The server refusing the password: the stream closes, the memo
    /// forgets it.
    #[test]
    fn a_session_failing_to_start_closes_its_handle_and_forgets_the_password() {
        let memo = Arc::new(PimSecretMemo::default());
        let mut backend = backend(&memo);
        let reads: [&[u8]; 3] = [
            b"220 localhost ready\r\n",
            b"250-localhost\r\n250 AUTH PLAIN\r\n",
            b"535 5.7.8 credentials invalid\r\n",
        ];

        let (err, closed) = open(&mut backend, &reads);

        let Some(PimError::Failed(err)) = err else {
            panic!("expected a failure, got {err:?}");
        };
        assert!(matches!(
            err.downcast_ref::<SmtpSessionOpenError>(),
            Some(SmtpSessionOpenError::AuthPlain(_))
        ));
        assert_eq!(closed, 1);
        assert!(memo.get(&pass()).is_none());
    }

    /// The stream ending mid-authentication: the stream closes, the memo
    /// keeps the password.
    #[test]
    fn an_authentication_cut_by_the_end_of_the_stream_keeps_the_password() {
        let memo = Arc::new(PimSecretMemo::default());
        let mut backend = backend(&memo);
        let reads: [&[u8]; 3] = [
            b"220 localhost ready\r\n",
            b"250-localhost\r\n250 AUTH PLAIN\r\n",
            b"",
        ];

        let (err, closed) = open(&mut backend, &reads);

        assert!(matches!(err, Some(PimError::Failed(_))), "{err:?}");
        assert_eq!(closed, 1);
        assert!(memo.get(&pass()).is_some());
    }
}
