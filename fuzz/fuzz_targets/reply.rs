#![no_main]

//! Coverage-guided fuzz target for the reply parsers. The oracle:
//! whatever a server sends, split however the transport splits it, the
//! coroutines answer or fail, never panic, never spin on EOF, and never
//! refuse a reply as too large before it outgrew the limit, nor fill the
//! host's read buffer before. A parsed reply is complete and reads as a
//! greeting and an EHLO response; a refused one points at a byte of it.
//! The greeting and EHLO coroutines never report 220 and 250 as refused.

use std::{future::Future, pin::pin};

use arbitrary::Arbitrary;
use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_net::{NetAnswer, NetOutput, NetYield};
use io_sasl::{
    rfc5801::SaslGs2ChannelBinding,
    rfc5802::{SaslScramCreds, SaslScramOptions},
};
use io_smtp::{
    coroutine::{Smtp, SmtpOutput, SmtpYield},
    rfc3207::starttls::smtp_start_tls,
    rfc4954::auth_data::{SmtpAuthData, parse_challenge},
    rfc5321::{
        ehlo::SmtpEhloResponse,
        ehlo::{SmtpEhloError, smtp_ehlo},
        ehlo_domain::SmtpEhloDomain,
        greeting::SmtpGreeting,
        greeting::{SmtpGreetingGetError, smtp_greeting_get},
        response::SmtpResponse,
    },
    rfc7677::auth_scram_sha_256::{SmtpAuthScramSha256Options, smtp_auth_scram_sha256},
    sasl::auth_login::{SmtpAuthLoginOptions, smtp_auth_login},
    send::{SMTP_MAX_REPLY_LEN, SmtpCommandSendError, smtp_command_send},
};
use libfuzzer_sys::fuzz_target;
use secrecy::SecretString;

/// How many reads a coroutine may still ask for once EOF was reported.
const MAX_READS_AFTER_EOF: usize = 2;

const IO: Io<Smtp> = Io::new();
const HANDLE: Handle = Handle(0);

#[derive(Arbitrary, Debug)]
struct Input {
    initial_request: bool,
    ensure_capabilities: bool,
    reads: Vec<Vec<u8>>,
}

fuzz_target!(|input: Input| {
    if let Some(first) = input.reads.first() {
        match SmtpResponse::parse(first) {
            Ok(response) => {
                assert!(
                    SmtpResponse::is_complete(first),
                    "parsed an incomplete reply"
                );
                let _ = SmtpGreeting::from_response(response.clone());
                let _ = SmtpEhloResponse::from_response(response);
            }
            Err(err) => {
                assert!(err.offset <= first.len(), "error past the input");
                assert_eq!(err.found, first.get(err.offset).copied());
                let _ = err.to_string();
            }
        }

        let _ = SmtpAuthData::parse(first);
        let _ = parse_challenge(&String::from_utf8_lossy(first));
    }

    let domain = SmtpEhloDomain::try_from("example.com").unwrap();

    let (_, result) = check(smtp_greeting_get(IO, HANDLE), &input.reads);

    if let Err(SmtpGreetingGetError::Rejected { code, .. }) = result {
        assert_ne!(code, 220, "refused a greeting");
    }

    let (_, result) = check(smtp_ehlo(IO, HANDLE, &domain), &input.reads);

    if let Err(SmtpEhloError::Rejected { code, .. }) = result {
        assert_ne!(code, 250, "refused an EHLO response");
    }

    let _ = check(smtp_start_tls(IO, HANDLE), &input.reads);

    let send = smtp_command_send(IO, HANDLE, b"NOOP\r\n");
    let (fed, result) = check(send, &input.reads);

    if let Err(SmtpCommandSendError::TooLarge(limit)) = result {
        assert_eq!(limit, SMTP_MAX_REPLY_LEN);
        assert!(fed > SMTP_MAX_REPLY_LEN, "refused {fed} bytes as too large");
    }

    let password = SecretString::from("secret");

    let opts = SmtpAuthLoginOptions {
        initial_request: input.initial_request,
        ensure_capabilities: input.ensure_capabilities,
    };
    let login = smtp_auth_login(IO, HANDLE, "alice", &password, &domain, &opts);
    let _ = check(login, &input.reads);

    let creds = SaslScramCreds {
        username: "user".into(),
        password,
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };
    // NOTE: a higher ceiling would spend the run deriving keys
    let scram = SaslScramOptions {
        min_iterations: None,
        max_iterations: Some(4096),
    };
    let opts = SmtpAuthScramSha256Options {
        initial_request: input.initial_request,
        ensure_capabilities: input.ensure_capabilities,
        scram,
    };
    let scram = smtp_auth_scram_sha256(IO, HANDLE, creds, &domain, &opts);
    let _ = check(scram, &input.reads);
});

/// Runs `coroutine` against the reads then EOF, each read handed as far
/// as the host's buffer has room, returning how many bytes it was fed and
/// how it completed.
fn check<F: Future>(coroutine: F, reads: &[Vec<u8>]) -> (usize, F::Output) {
    let coroutine = pin!(coroutine);
    let buffer = ReadBuffer::new(64, 2 * SMTP_MAX_REPLY_LEN);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
    let mut reads = reads.iter().filter(|r| !r.is_empty());
    let mut pending: &[u8] = &[];
    let mut reads_after_eof = 0;
    let mut fed = 0;

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                answer,
            } => match ask {
                SmtpYield::Net(NetYield::Write(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))))
                }
                SmtpYield::Net(NetYield::Connect(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(HANDLE))))
                }
                SmtpYield::Net(NetYield::TlsUpgrade(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::TlsUpgrade(Ok(()))))
                }
                SmtpYield::Net(NetYield::Close(_)) => {
                    answer.reply(SmtpOutput::Net(NetOutput::Close(Ok(()))))
                }
                SmtpYield::Net(NetYield::Read(params)) => {
                    if pending.is_empty() {
                        pending = reads.next().map(Vec::as_slice).unwrap_or_default();
                    }

                    let mut answer = answer;
                    let spare = answer
                        .spare(params.handle)
                        .expect("read buffer full before the reply limit");
                    let n = pending.len().min(spare.len());

                    if n == 0 {
                        reads_after_eof += 1;
                        assert!(reads_after_eof <= MAX_READS_AFTER_EOF, "spins on EOF");
                    }

                    spare[..n].copy_from_slice(&pending[..n]);
                    pending = &pending[n..];
                    fed += n;
                    answer.filled(params.handle, n);
                }
                SmtpYield::Net(_) => unreachable!("SMTP clients ask no other request"),
                SmtpYield::Random(_) => unreachable!("every nonce is given"),
            },
            PumpState::Complete(output) => break output,
        }
    };

    (fed, output)
}
