#![no_main]

//! Coverage-guided fuzz target for the server session. The oracle:
//! whatever a client sends, split however the transport splits it, and
//! whatever the host decides, the session never panics, never holds more
//! than a line cap plus one read in the host's buffer, every line it
//! writes is a reply line (three digits, then a space or a dash) or an
//! AUTH challenge, a message only ever comes with at least one
//! recipient, and once the session ends it serves no more.

use std::pin::pin;

use arbitrary::Arbitrary;
use io_free::{
    buffer::{Handle, HostBuffers, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_net::{NetAnswer, NetError, NetRead};
use io_smtp::server::{
    reply::SmtpServerReply,
    session::{
        SMTP_SERVER_MAX_AUTH_LINE_LEN, SmtpServer, SmtpServerConfig, SmtpServerDelivery,
        SmtpServerExtensions, SmtpServerMode, SmtpServerOutput, SmtpServerSession,
        SmtpServerVerdict, SmtpServerYield,
    },
};
use libfuzzer_sys::fuzz_target;

const HANDLE: Handle = Handle(0);

#[derive(Arbitrary, Debug)]
struct Input {
    lmtp: bool,
    starttls: bool,
    auth_required: bool,
    tls_active: bool,
    interrupts: bool,
    max_message_size: u16,
    reads: Vec<Vec<u8>>,
    verdicts: Vec<u16>,
}

/// The reply a verdict code stands for, `None` accepting, and whether a
/// message gets it as a list.
fn verdict(code: u16) -> (Option<SmtpServerReply>, bool) {
    match code % 600 {
        code if code < 200 => (None, false),
        code => match SmtpServerReply::from_codes(code, None, "fuzz") {
            Some(reply) => (Some(reply), code % 7 == 0),
            None => (None, false),
        },
    }
}

fuzz_target!(|input: Input| {
    let mode = if input.lmtp {
        SmtpServerMode::Lmtp
    } else {
        SmtpServerMode::Smtp
    };

    let config = SmtpServerConfig {
        hostname: "fuzz.example".into(),
        max_message_size: u64::from(input.max_message_size),
        max_recipients: 8,
        auth_required: input.auth_required,
        auth_requires_tls: !input.tls_active,
        tls_active: input.tls_active,
        extensions: SmtpServerExtensions {
            starttls: input.starttls,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut session = SmtpServerSession::new(mode, config);
    let mut verdicts = input.verdicts.iter().copied().cycle();
    let mut reads = input.reads.iter().map(Vec::as_slice).chain([&[][..]]);
    let mut carry: Option<&[u8]> = None;
    let mut buffer = ReadBuffer::new(4096, 1024 * 1024);
    let mut output = Vec::new();
    let mut turn = 0;

    {
        let serve = pin!(session.serve(Io::<SmtpServer>::new(), HANDLE));
        let mut pump = Pump::<SmtpServer, _, _>::new(serve, &mut buffer);

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(_) => break,
            };

            turn += 1;
            let (reply, replies) = verdict(verdicts.next().unwrap_or(250));
            let single = match reply.clone() {
                Some(reply) => SmtpServerVerdict::Reply(reply),
                None => SmtpServerVerdict::Accept,
            };

            match request {
                SmtpServerYield::Read(_) if input.interrupts && turn % 5 == 0 => {
                    answer.fail::<NetRead>(NetError::Interrupted);
                }
                SmtpServerYield::Read(params) => {
                    let unread = answer.buffers().view(params.handle).data().len();
                    assert!(
                        unread < SMTP_SERVER_MAX_AUTH_LINE_LEN,
                        "{unread} bytes held"
                    );

                    let bytes = carry
                        .take()
                        .or_else(|| reads.next())
                        .expect("a session past the end of its stream");

                    let spare = answer.spare(params.handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);

                    if n < bytes.len() {
                        carry = Some(&bytes[n..]);
                    }

                    answer.filled(params.handle, n);
                }
                SmtpServerYield::Write(params) => {
                    output.extend(params.bytes);
                    answer.reply(SmtpServerOutput::Write(Ok(())));
                }
                SmtpServerYield::TlsAccept(_) => {
                    answer.reply(SmtpServerOutput::TlsAccept(Ok(())));
                }
                SmtpServerYield::Close(()) => {
                    answer.reply(SmtpServerOutput::Close(reply));
                }
                SmtpServerYield::CredentialsVerify(_) => {
                    answer.reply(SmtpServerOutput::CredentialsVerify(single));
                }
                SmtpServerYield::SenderAccept(_) => {
                    answer.reply(SmtpServerOutput::SenderAccept(single));
                }
                SmtpServerYield::RecipientAccept(_) => {
                    answer.reply(SmtpServerOutput::RecipientAccept(single));
                }
                SmtpServerYield::MessageDeliver(message) => {
                    let recipients = &message.envelope.recipients;
                    assert!(!recipients.is_empty(), "message without recipient");

                    let verdict = match reply {
                        Some(reply) if replies => SmtpServerDelivery::Replies(vec![reply]),
                        Some(reply) => SmtpServerDelivery::Reply(reply),
                        None => SmtpServerDelivery::Accept,
                    };

                    answer.reply(SmtpServerOutput::MessageDeliver(verdict));
                }
            }
        }
    }

    let serve = pin!(session.serve(Io::<SmtpServer>::new(), HANDLE));
    let mut buffer = ReadBuffer::new(16, 16);
    assert!(matches!(
        Pump::<SmtpServer, _, _>::new(serve, &mut buffer).resume(),
        PumpState::Complete(Err(_))
    ));

    assert!(output.is_empty() || output.ends_with(b"\r\n"));

    for line in output.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let well_formed = line.len() >= 4
            && line[..3].iter().all(u8::is_ascii_digit)
            && matches!(line[3], b' ' | b'-' | b'\r');
        assert!(well_formed, "malformed reply line {line:?}");
        assert!(
            !line[..line.len() - 1].contains(&b'\r'),
            "CR inside a reply line"
        );
    }
});
