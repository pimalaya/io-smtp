//! Tests for the server side: transcripts from RFC 5321 appendix D,
//! RFC 2033 and RFC 3461 replayed against the session, the edges of
//! the DATA reader and of pipelining, and the crate's own client
//! coroutines pumped against the session in memory.

#![cfg(feature = "server")]

extern crate alloc;

use io_sasl::server::SaslServerMechanism;
use io_smtp::{
    coroutine::SmtpCoroutineState,
    rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet},
    server::{reply::SmtpServerReply, session::*},
};
use secrecy::ExposeSecret;

/// What the caller saw while driving a session.
#[derive(Debug, Default)]
struct Seen {
    output: Vec<u8>,
    messages: Vec<(SmtpServerEnvelope, Vec<u8>)>,
    closed: Option<Result<(), SmtpServerError>>,
    upgrades: usize,
}

/// The caller decisions, all accepting unless a test overrides one.
type Decide = dyn FnMut(&SmtpServerYield) -> SmtpServerArg<'static>;

fn accept_all(_: &SmtpServerYield) -> SmtpServerArg<'static> {
    SmtpServerArg::Accept
}

struct Harness {
    session: SmtpServerSession,
    seen: Seen,
    decide: Box<Decide>,
}

impl Harness {
    fn new(mode: SmtpServerMode, config: SmtpServerConfig) -> Self {
        let mut harness = Self {
            session: SmtpServerSession::new(mode, config),
            seen: Seen::default(),
            decide: Box::new(accept_all),
        };

        harness.drive(SmtpServerArg::None);
        harness
    }

    fn with(
        mut self,
        decide: impl FnMut(&SmtpServerYield) -> SmtpServerArg<'static> + 'static,
    ) -> Self {
        self.decide = Box::new(decide);
        self
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.drive(SmtpServerArg::Read(bytes));
    }

    fn drive(&mut self, first: SmtpServerArg<'_>) {
        let mut state = self.session.resume(first);

        loop {
            let arg = match state {
                SmtpCoroutineState::Complete(result) => {
                    self.seen.closed = Some(result);
                    return;
                }
                SmtpCoroutineState::Yielded(SmtpServerYield::WantsRead) => return,
                SmtpCoroutineState::Yielded(SmtpServerYield::WantsWrite(bytes)) => {
                    self.seen.output.extend(bytes);
                    SmtpServerArg::None
                }
                SmtpCoroutineState::Yielded(SmtpServerYield::WantsTlsUpgrade) => {
                    self.seen.upgrades += 1;
                    SmtpServerArg::None
                }
                SmtpCoroutineState::Yielded(yielded) => {
                    let arg = (self.decide)(&yielded);

                    if let SmtpServerYield::WantsMessage { envelope, data } = yielded {
                        self.seen.messages.push((envelope, data));
                    }

                    arg
                }
            };

            state = self.session.resume(arg);
        }
    }

    fn take_output(&mut self) -> String {
        String::from_utf8(std::mem::take(&mut self.seen.output)).unwrap()
    }

    /// The codes of the final line of every reply written so far.
    fn codes(&mut self) -> Vec<u16> {
        self.take_output()
            .split("\r\n")
            .filter(|line| line.len() >= 4 && line.as_bytes()[3] == b' ' || line.len() == 3)
            .map(|line| line[..3].parse().unwrap())
            .collect()
    }
}

fn config() -> SmtpServerConfig {
    SmtpServerConfig {
        hostname: "foo.com".into(),
        auth_requires_tls: false,
        ..Default::default()
    }
}

fn reply(code: u16, enhanced: Option<(u8, u16, u16)>, text: &str) -> SmtpServerReply {
    SmtpServerReply::from_codes(code, enhanced, text).unwrap()
}

#[test]
fn rfc5321_d1_a_typical_transaction() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config()).with(|y| match y {
        SmtpServerYield::WantsRcptTo { forward_path, .. }
            if forward_path.to_string() == "<Green@foo.com>" =>
        {
            SmtpServerArg::Reply(reply(550, Some((5, 1, 1)), "No such user here"))
        }
        _ => SmtpServerArg::Accept,
    });

    assert_eq!(smtp.take_output(), "220 foo.com ESMTP ready\r\n");

    smtp.feed(b"EHLO bar.com\r\n");
    let ehlo = smtp.take_output();
    assert!(ehlo.starts_with("250-foo.com\r\n"), "{ehlo}");
    for capability in [
        "PIPELINING",
        "SIZE 26214400",
        "8BITMIME",
        "SMTPUTF8",
        "ENHANCEDSTATUSCODES",
        "DSN",
        "AUTH PLAIN LOGIN",
    ] {
        assert!(
            ehlo.contains(capability),
            "{capability} missing from {ehlo}"
        );
    }
    assert!(!ehlo.contains("STARTTLS"));

    for line in [
        "MAIL FROM:<Smith@bar.com>\r\n",
        "RCPT TO:<Jones@foo.com>\r\n",
        "RCPT TO:<Green@foo.com>\r\n",
        "RCPT TO:<Brown@foo.com>\r\n",
        "DATA\r\n",
        "Blah blah blah...\r\n",
        "...etc. etc. etc.\r\n",
        ".\r\n",
        "QUIT\r\n",
    ] {
        smtp.feed(line.as_bytes());
    }

    assert_eq!(smtp.codes(), [250, 250, 550, 250, 354, 250, 221]);
    assert_eq!(smtp.seen.closed, Some(Ok(())));

    let (envelope, data) = &smtp.seen.messages[0];
    assert_eq!(envelope.helo, "bar.com");
    assert_eq!(envelope.reverse_path.to_string(), "<Smith@bar.com>");
    let recipients: Vec<_> = envelope
        .recipients
        .iter()
        .map(|r| r.forward_path.to_string())
        .collect();
    assert_eq!(recipients, ["<Jones@foo.com>", "<Brown@foo.com>"]);
    assert_eq!(data, b"Blah blah blah...\r\n..etc. etc. etc.\r\n");
}

#[test]
fn rfc5321_d2_aborted_transaction_and_d4_verify() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config()).with(|y| match y {
        SmtpServerYield::WantsRcptTo { .. } => {
            SmtpServerArg::Reply(reply(550, Some((5, 1, 1)), "No such user here"))
        }
        _ => SmtpServerArg::Accept,
    });

    smtp.feed(b"EHLO bar.com\r\n");
    smtp.take_output();
    smtp.feed(b"MAIL FROM:<Smith@bar.com>\r\nRCPT TO:<Jones@foo.com>\r\nDATA\r\nRSET\r\nVRFY Crispin\r\nQUIT\r\n");

    assert_eq!(smtp.codes(), [250, 550, 554, 250, 252, 221]);
    assert!(smtp.seen.messages.is_empty());
}

#[test]
fn rfc2033_lmtp_replies_once_per_recipient() {
    let config = SmtpServerConfig {
        hostname: "foo.edu".into(),
        ..config()
    };
    let mut lmtp = Harness::new(SmtpServerMode::Lmtp, config).with(|y| match y {
        SmtpServerYield::WantsRcptTo { forward_path, .. }
            if forward_path.to_string() == "<jones@foo.edu>" =>
        {
            SmtpServerArg::Reply(reply(550, Some((5, 1, 1)), "No such user here"))
        }
        SmtpServerYield::WantsMessage { .. } => SmtpServerArg::Replies(vec![
            reply(250, Some((2, 1, 5)), "OK"),
            reply(
                452,
                Some((4, 2, 2)),
                "<green@foo.edu> is temporarily over quota",
            ),
        ]),
        _ => SmtpServerArg::Accept,
    });

    assert_eq!(lmtp.take_output(), "220 foo.edu LMTP ready\r\n");

    lmtp.feed(b"EHLO foo.edu\r\n");
    assert_eq!(lmtp.codes(), [500]);

    lmtp.feed(b"LHLO foo.edu\r\n");
    assert!(lmtp.take_output().starts_with("250-foo.edu\r\n"));

    lmtp.feed(b"MAIL FROM:<chris@bar.com>\r\nRCPT TO:<pat@foo.edu>\r\nRCPT TO:<jones@foo.edu>\r\nRCPT TO:<green@foo.edu>\r\nDATA\r\n");
    assert_eq!(lmtp.codes(), [250, 250, 550, 250, 354]);

    lmtp.feed(b"Blah blah blah...\r\n.\r\n");
    assert_eq!(
        lmtp.take_output(),
        "250 2.1.5 OK\r\n452 4.2.2 <green@foo.edu> is temporarily over quota\r\n"
    );

    lmtp.feed(b"QUIT\r\n");
    assert_eq!(lmtp.codes(), [221]);
}

#[test]
fn lmtp_missing_replies_default_to_451() {
    let mut lmtp = Harness::new(SmtpServerMode::Lmtp, config()).with(|y| match y {
        SmtpServerYield::WantsMessage { .. } => SmtpServerArg::Replies(vec![]),
        _ => SmtpServerArg::Accept,
    });
    lmtp.feed(b"LHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<a@foo.com>\r\nRCPT TO:<b@foo.com>\r\nDATA\r\nx\r\n.\r\n");
    assert_eq!(lmtp.codes(), [220, 250, 250, 250, 250, 354, 451, 451]);
}

#[test]
fn rfc3461_dsn_parameters_reach_the_envelope() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(
        b"EHLO Example.ORG\r\n\
          MAIL FROM:<Alice@Example.ORG> RET=HDRS ENVID=QQ314159\r\n\
          RCPT TO:<Bob@Example.COM> NOTIFY=SUCCESS ORCPT=rfc822;Bob@Example.COM\r\n\
          RCPT TO:<Carol@Ivory.EDU> NOTIFY=FAILURE ORCPT=rfc822;Carol@Ivory.EDU\r\n\
          RCPT TO:<Dana@Ivory.EDU> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;Dana@Ivory.EDU\r\n\
          RCPT TO:<Fred@Bombs.AF.MIL> NOTIFY=NEVER\r\n\
          DATA\r\nhi\r\n.\r\n",
    );

    let (envelope, _) = &smtp.seen.messages[0];
    assert_eq!(envelope.params.ret, Some(SmtpDsnRet::Hdrs));
    assert_eq!(envelope.params.envid.as_deref(), Some("QQ314159"));

    let notify: Vec<_> = envelope
        .recipients
        .iter()
        .map(|r| r.params.notify.unwrap())
        .collect();
    assert_eq!(
        notify,
        [
            SmtpDsnNotify::SUCCESS,
            SmtpDsnNotify::FAILURE,
            SmtpDsnNotify::SUCCESS | SmtpDsnNotify::FAILURE,
            SmtpDsnNotify::NEVER,
        ]
    );

    let orcpt = envelope.recipients[0].params.orcpt.as_ref().unwrap();
    assert_eq!(
        (orcpt.addr_type.as_str(), orcpt.addr.as_str()),
        ("rfc822", "Bob@Example.COM")
    );

    let config = SmtpServerConfig {
        extensions: SmtpServerExtensions {
            dsn: false,
            ..Default::default()
        },
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\nMAIL FROM:<a@b.c> RET=FULL\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f> NOTIFY=NEVER\r\n");
    assert_eq!(smtp.codes(), [220, 250, 555, 250, 555]);
}

#[test]
fn pipelined_commands_get_their_replies_in_order_in_one_write() {
    let mut session = SmtpServerSession::new(SmtpServerMode::Smtp, config());

    let SmtpCoroutineState::Yielded(SmtpServerYield::WantsWrite(_)) =
        session.resume(SmtpServerArg::None)
    else {
        panic!("expected the greeting");
    };
    let SmtpCoroutineState::Yielded(SmtpServerYield::WantsRead) =
        session.resume(SmtpServerArg::None)
    else {
        panic!("expected a read");
    };

    let batch = b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nRCPT TO:<g@h.i>\r\nDATA\r\n";
    let mut state = session.resume(SmtpServerArg::Read(batch));
    let mut events = 0;

    let output = loop {
        state = match state {
            SmtpCoroutineState::Yielded(SmtpServerYield::WantsWrite(bytes)) => break bytes,
            SmtpCoroutineState::Yielded(_) => {
                events += 1;
                session.resume(SmtpServerArg::Accept)
            }
            state => panic!("unexpected {state:?}"),
        };
    };

    assert_eq!(events, 3);
    let output = String::from_utf8(output).unwrap();
    let codes: Vec<_> = output
        .split("\r\n")
        .filter(|l| l.len() > 3 && l.as_bytes()[3] == b' ')
        .map(|l| &l[..3])
        .collect();
    assert_eq!(codes, ["250", "250", "250", "250", "354"]);
}

#[test]
fn dot_unstuffing_and_terminator_survive_any_chunking() {
    let body = b"line one\r\n..leading dot\r\n.\r\n";
    let stream = [
        b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n".as_slice(),
        body,
        b"QUIT\r\n",
    ]
    .concat();

    for chunk in [1, 2, 3, 5, 7, 64] {
        let mut smtp = Harness::new(SmtpServerMode::Smtp, config());

        for bytes in stream.chunks(chunk) {
            smtp.feed(bytes);
        }

        assert_eq!(smtp.seen.messages.len(), 1, "chunk {chunk}");
        assert_eq!(
            smtp.seen.messages[0].1, b"line one\r\n.leading dot\r\n",
            "chunk {chunk}"
        );
        assert_eq!(smtp.seen.closed, Some(Ok(())), "chunk {chunk}");
    }
}

#[test]
fn bare_line_feeds_never_end_the_data() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n");
    smtp.feed(b"a\n.\nMAIL FROM:<evil@x.y>\r\nb\r\n.\r\n");

    assert_eq!(smtp.seen.messages.len(), 1);
    assert_eq!(
        smtp.seen.messages[0].1,
        b"a\n.\nMAIL FROM:<evil@x.y>\r\nb\r\n"
    );
}

#[test]
fn an_empty_message_is_received() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n.\r\n");
    assert_eq!(smtp.seen.messages[0].1, b"");
}

#[test]
fn an_oversized_message_is_read_to_its_end_then_refused() {
    let config = SmtpServerConfig {
        max_message_size: 10,
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(
        b"EHLO a\r\nMAIL FROM:<a@b.c> SIZE=11\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n",
    );
    smtp.feed(b"0123456789\r\nmore\r\n.\r\nNOOP\r\n");

    assert_eq!(smtp.codes(), [220, 250, 552, 250, 250, 354, 552, 250]);
    assert!(smtp.seen.messages.is_empty());
}

/// A peer picks its read length so that doubling the message buffer
/// would overshoot the cap: 256 reads of 4095 bytes, then one more byte
/// and the end of data, stay below a 1 MiB cap, yet would end in a buffer
/// of 2 MiB.
#[test]
fn a_message_below_the_cap_holds_no_more_than_the_cap() {
    let max = 1024 * 1024;
    let config = SmtpServerConfig {
        max_message_size: max,
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n");

    for _ in 0..256 {
        smtp.feed(&[b'x'; 4095]);
    }

    smtp.feed(b"x\r\n.\r\n");

    let data = &smtp.seen.messages[0].1;
    assert_eq!(data.len(), 256 * 4095 + 3);
    assert!(data.capacity() as u64 <= max, "{}", data.capacity());
}

/// The message a byte-by-byte reader takes from `data`, what follows
/// DATA: a dot opening a line dropped, a line opening after CRLF only,
/// up to the `.` line.
fn unstuff(data: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    let mut line_start = true;
    let mut cr = false;
    let mut i = 0;

    loop {
        if line_start {
            if data[i..].starts_with(b".\r\n") {
                return message;
            }

            if data[i] == b'.' {
                i += 1;
                cr = false;
            }
        }

        let b = data[i];
        message.push(b);
        line_start = b == b'\n' && cr;
        cr = b == b'\r';
        i += 1;
    }
}

/// Seeded bodies of `a`, dots, CR, LF and CRLF, fed in reads of 1 to
/// 40 bytes, received as [`unstuff`] reads them.
#[test]
fn random_bodies_in_random_reads_match_a_byte_by_byte_reader() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize
    };

    for _ in 0..3000 {
        let mut stream = b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n".to_vec();
        let start = stream.len();

        for _ in 0..next() % 200 {
            let piece: &[u8] = match next() % 16 {
                0 => b"\r",
                1 => b"\n",
                2..=4 => b".",
                5..=8 => b"\r\n",
                _ => b"a",
            };
            stream.extend_from_slice(piece);
        }

        stream.extend_from_slice(b"\r\n.\r\n");
        let expected = unstuff(&stream[start..]);
        let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
        let mut rest = stream.as_slice();

        while !rest.is_empty() {
            let n = (next() % 40 + 1).min(rest.len());
            smtp.feed(&rest[..n]);
            rest = &rest[n..];
        }

        assert_eq!(smtp.seen.messages.len(), 1, "{stream:?}");
        assert_eq!(smtp.seen.messages[0].1, expected, "{stream:?}");
    }
}

#[test]
fn sequence_syntax_and_unknown_commands_are_refused() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"MAIL FROM:<a@b.c>\r\nFOO\r\nEXPN list\r\nEHLO\r\nEHLO a\r\nRCPT TO:<d@e.f>\r\nDATA\r\nMAIL FROM:a@b.c\r\nMAIL FROM:<a@b.c> FOO=1\r\nMAIL FROM:<a@b.c>\r\nMAIL FROM:<a@b.c>\r\n");
    assert_eq!(
        smtp.codes(),
        [220, 503, 500, 502, 501, 250, 503, 503, 501, 555, 250, 503]
    );
}

#[test]
fn too_many_errors_close_with_421() {
    let config = SmtpServerConfig {
        max_errors: 3,
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"FOO\r\nBAR\r\nBAZ\r\nNOOP\r\n");

    assert_eq!(smtp.codes(), [220, 500, 500, 500, 421]);
    assert_eq!(smtp.seen.closed, Some(Err(SmtpServerError::TooManyErrors)));
}

#[test]
fn an_overlong_line_is_refused_and_the_next_one_read() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    let long = format!("NOOP {}\r\n", "x".repeat(600));
    smtp.feed(&long.as_bytes()[..300]);
    smtp.feed(&long.as_bytes()[300..]);
    smtp.feed(b"NOOP\r\n");

    assert_eq!(smtp.codes(), [220, 500, 250]);
}

#[test]
fn auth_plain_then_mail_when_auth_is_required() {
    let config = SmtpServerConfig {
        auth_required: true,
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config).with(|y| match y {
        SmtpServerYield::WantsAuth(creds) if creds.password.expose_secret() == "pencil" => {
            SmtpServerArg::Accept
        }
        SmtpServerYield::WantsAuth(_) => SmtpServerArg::Reply(reply(535, Some((5, 7, 8)), "No")),
        _ => SmtpServerArg::Accept,
    });

    smtp.feed(b"HELO a\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\nEHLO a\r\nMAIL FROM:<a@b.c>\r\n");
    smtp.feed(b"AUTH PLAIN AGFsaWNlAHdyb25n\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\nMAIL FROM:<a@b.c>\r\n");

    assert_eq!(smtp.codes(), [220, 250, 503, 250, 530, 535, 235, 503, 250]);
    assert_eq!(smtp.session.identity().unwrap().authcid, "alice");
}

#[test]
fn auth_login_runs_through_334_challenges_and_can_be_cancelled() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\nAUTH LOGIN\r\n");
    assert!(smtp.take_output().ends_with("334 VXNlcm5hbWU6\r\n"));

    smtp.feed(b"*\r\n");
    assert_eq!(smtp.take_output(), "501 5.0.0 Authentication cancelled\r\n");

    smtp.feed(b"AUTH LOGIN YWxpY2U=\r\n");
    assert_eq!(smtp.take_output(), "334 UGFzc3dvcmQ6\r\n");
    smtp.feed(b"cGVuY2ls\r\n");
    assert_eq!(
        smtp.take_output(),
        "235 2.7.0 Authentication successful\r\n"
    );

    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\nAUTH PLAIN\r\n");
    assert!(smtp.take_output().ends_with("334 \r\n"));
    smtp.feed(b"!!!\r\nAUTH CRAM-MD5\r\nAUTH PLAIN =\r\n");
    assert_eq!(smtp.codes(), [501, 504, 501]);
}

#[test]
fn starttls_upgrades_then_auth_is_offered() {
    let config = SmtpServerConfig {
        auth_requires_tls: true,
        extensions: SmtpServerExtensions {
            starttls: true,
            ..Default::default()
        },
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);

    smtp.feed(b"EHLO a\r\n");
    let ehlo = smtp.take_output();
    assert!(ehlo.contains("STARTTLS") && !ehlo.contains("AUTH"));

    smtp.feed(b"AUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\nSTARTTLS\r\nMAIL FROM:<injected@x.y>\r\n");
    assert_eq!(smtp.codes(), [530, 220]);
    assert_eq!(smtp.seen.upgrades, 1);
    assert!(smtp.session.is_tls());
    assert_eq!(smtp.session.helo(), None);

    smtp.feed(b"MAIL FROM:<a@b.c>\r\nEHLO a\r\n");
    let output = smtp.take_output();
    assert!(output.starts_with("503 "), "{output}");
    assert!(output.contains("AUTH PLAIN LOGIN") && !output.contains("STARTTLS"));

    smtp.feed(b"STARTTLS\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\n");
    assert_eq!(smtp.codes(), [503, 235]);
}

/// RFC 3207 section 4.2: the upgrade forgets a plaintext identity, or a man
/// in the middle authenticating as himself before forwarding STARTTLS would
/// have the victim submit under his name over TLS.
#[test]
fn starttls_forgets_a_plaintext_identity() {
    let config = SmtpServerConfig {
        auth_required: true,
        extensions: SmtpServerExtensions {
            starttls: true,
            ..Default::default()
        },
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.take_output();

    smtp.feed(b"EHLO a\r\nAUTH PLAIN AG1hbGxvcnkAc2VjcmV0\r\nSTARTTLS\r\n");
    assert_eq!(smtp.codes(), [250, 235, 220]);
    assert_eq!(smtp.seen.upgrades, 1);
    assert_eq!(smtp.session.identity(), None);

    smtp.feed(b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\n");
    smtp.feed(b"MAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\nx\r\n.\r\n");
    assert_eq!(smtp.codes(), [250, 530, 235, 250, 250, 354, 250]);

    let (envelope, _) = &smtp.seen.messages[0];
    assert!(envelope.tls);
    assert_eq!(envelope.identity.as_ref().unwrap().authcid, "alice");
}

#[test]
fn utf8_addresses_need_smtputf8() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed("EHLO a\r\nMAIL FROM:<jörg@bücher.example>\r\nMAIL FROM:<jörg@bücher.example> SMTPUTF8\r\nRCPT TO:<δοκιμή@παράδειγμα.δοκιμή>\r\n".as_bytes());
    assert_eq!(smtp.codes(), [220, 250, 553, 250, 250]);
}

#[test]
fn postmaster_resolves_to_the_server_host() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<Postmaster>\r\nDATA\r\nx\r\n.\r\n");
    let (envelope, _) = &smtp.seen.messages[0];
    assert_eq!(
        envelope.recipients[0].forward_path.to_string(),
        "<postmaster@foo.com>"
    );
}

#[test]
fn too_many_recipients_get_452() {
    let config = SmtpServerConfig {
        max_recipients: 1,
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nRCPT TO:<g@h.i>\r\n");
    assert_eq!(smtp.codes(), [220, 250, 250, 250, 452]);
}

#[test]
fn eof_and_misuse_end_the_session() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"");
    assert_eq!(smtp.seen.closed, Some(Err(SmtpServerError::Eof)));

    let mut session = SmtpServerSession::new(SmtpServerMode::Smtp, config());
    let _ = session.resume(SmtpServerArg::None);
    assert!(matches!(
        session.resume(SmtpServerArg::Accept),
        SmtpCoroutineState::Complete(Err(SmtpServerError::UnexpectedArg))
    ));
}

#[test]
fn enhanced_codes_follow_the_extension() {
    let config = SmtpServerConfig {
        extensions: SmtpServerExtensions {
            enhanced_status_codes: false,
            ..Default::default()
        },
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\n");
    assert!(!smtp.take_output().contains("ENHANCEDSTATUSCODES"));
    smtp.feed(b"NOOP\r\n");
    assert_eq!(smtp.take_output(), "250 OK\r\n");
}

#[test]
fn auth_can_be_disabled() {
    let config = SmtpServerConfig {
        auth_mechanisms: vec![],
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\n");
    assert!(!smtp.take_output().contains("AUTH"));
    smtp.feed(b"AUTH PLAIN\r\n");
    assert_eq!(smtp.codes(), [502]);

    let config = SmtpServerConfig {
        auth_mechanisms: vec![SaslServerMechanism::Plain],
        ..self::config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\nAUTH LOGIN\r\n");
    assert_eq!(smtp.codes(), [220, 250, 504]);
}

#[cfg(feature = "client")]
mod client {
    use std::pin::pin;

    use io_free::{buffer::*, io::*, net::*, pump::*};
    use io_sasl::rfc4616::plain::SaslPlainCreds;
    use io_smtp::{
        coroutine::*,
        message::{SmtpMessageSendOptions, smtp_message_send},
        rfc5321::{
            ehlo_domain::SmtpEhloDomain,
            mailbox::SmtpMailbox,
            path::{SmtpForwardPath, SmtpReversePath},
        },
        server::session::*,
        session::{SmtpSessionOpenOptions, smtp_session_open, transport::SmtpSessionTransport},
    };
    use secrecy::ExposeSecret;

    use crate::{Harness, config, reply};

    /// Feeds the client bytes to the server, returning nothing: the
    /// server output piles up in the harness for the client to read.
    fn to_server(server: &mut Harness, bytes: &[u8]) {
        server.feed(bytes);
    }

    fn to_client(server: &mut Harness) -> Vec<u8> {
        let bytes = std::mem::take(&mut server.seen.output);
        assert!(
            !bytes.is_empty(),
            "the client waits for a reply the server never wrote"
        );
        bytes
    }

    /// The client end of the in-memory wire: its read buffer, and the
    /// server bytes it did not take yet, both kept from one coroutine
    /// to the next.
    struct Wire {
        buffer: ReadBuffer,
        pending: Vec<u8>,
    }

    impl Wire {
        fn new() -> Self {
            Self {
                buffer: ReadBuffer::new(4096, 64 * 1024),
                pending: Vec::new(),
            }
        }

        /// Pumps a client coroutine against `server` until it completes.
        fn drive<F: Future>(&mut self, server: &mut Harness, coroutine: F) -> F::Output {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Smtp, _, _>::new(coroutine, &mut self.buffer);

            loop {
                match pump.resume() {
                    PumpState::Yielded {
                        request: ask,
                        mut answer,
                    } => match ask {
                        SmtpYield::Net(NetYield::Connect(_)) => {
                            answer.reply(SmtpOutput::Net(NetOutput::Connect(Ok(Handle(0)))))
                        }
                        SmtpYield::Net(NetYield::Write((_, pieces))) => {
                            to_server(server, &pieces);
                            answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                        }
                        SmtpYield::Net(NetYield::Read((handle, _))) => {
                            if self.pending.is_empty() {
                                self.pending = to_client(server);
                            }

                            let spare = answer.spare(handle).unwrap();
                            let n = spare.len().min(self.pending.len());
                            spare[..n].copy_from_slice(&self.pending[..n]);
                            self.pending.drain(..n);
                            answer.filled(handle, n);
                        }
                        SmtpYield::Net(NetYield::TlsUpgrade(_)) => panic!("unexpected TLS upgrade"),
                        SmtpYield::Net(NetYield::Close(_)) => panic!("unexpected close"),
                    },
                    PumpState::Complete(output) => break output,
                }
            }
        }
    }

    #[test]
    fn the_crate_client_sends_a_message_with_auth_plain() {
        let config = SmtpServerConfig {
            auth_required: true,
            ..config()
        };
        let mut server = Harness::new(SmtpServerMode::Smtp, config).with(|y| match y {
            SmtpServerYield::WantsAuth(creds)
                if creds.authcid == "alice" && creds.password.expose_secret() == "pencil" =>
            {
                SmtpServerArg::Accept
            }
            SmtpServerYield::WantsAuth(_) => {
                SmtpServerArg::Reply(reply(535, Some((5, 7, 8)), "No"))
            }
            _ => SmtpServerArg::Accept,
        });

        let creds = SaslPlainCreds {
            authzid: None,
            authcid: "alice".into(),
            passwd: "pencil".into(),
        };
        let transport = SmtpSessionTransport::Tcp {
            host: "foo.com".into(),
            port: 25,
        };
        let domain = SmtpEhloDomain::try_from("bar.com").unwrap();
        let opts = SmtpSessionOpenOptions::default();
        let io = Io::<Smtp>::new();
        let mut wire = Wire::new();

        let open = smtp_session_open(io, &transport, &domain, Some(creds), &opts);
        let (handle, session) = wire.drive(&mut server, open).unwrap();

        assert!(session.capabilities.iter().any(|c| c == "PIPELINING"));
        assert_eq!(server.session.identity().unwrap().authcid, "alice");

        let message = b"From: alice@bar.com\r\nTo: bob@foo.com\r\nSubject: hi\r\n\r\n.hidden\r\n..twice\r\nend\r\n".to_vec();
        let from = SmtpReversePath::from(SmtpMailbox::try_from("alice@bar.com").unwrap());
        let to = [
            SmtpForwardPath::from(SmtpMailbox::try_from("bob@foo.com").unwrap()),
            SmtpForwardPath::from(SmtpMailbox::try_from("carol@foo.com").unwrap()),
        ];
        let options = SmtpMessageSendOptions::default();

        let send = smtp_message_send(io, handle, &from, &to, &message, &options);
        let refusals = wire.drive(&mut server, send).unwrap();

        assert!(refusals.is_empty());
        let (envelope, data) = &server.seen.messages[0];
        assert_eq!(envelope.identity.as_ref().unwrap().authcid, "alice");
        assert_eq!(envelope.reverse_path.to_string(), "<alice@bar.com>");
        assert_eq!(envelope.recipients.len(), 2);
        assert_eq!(data, &message);
    }

    /// A message larger than one write request, dot-led lines on every
    /// side of the request boundaries, reaches the server byte for byte.
    #[test]
    fn a_message_past_one_write_request_arrives_whole() {
        let mut server = Harness::new(SmtpServerMode::Smtp, config());
        let transport = SmtpSessionTransport::Tcp {
            host: "foo.com".into(),
            port: 25,
        };
        let domain = SmtpEhloDomain::try_from("bar.com").unwrap();
        let opts = SmtpSessionOpenOptions::default();
        let io = Io::<Smtp>::new();
        let mut wire = Wire::new();

        let open = smtp_session_open(io, &transport, &domain, None::<SaslPlainCreds>, &opts);
        let (handle, _) = wire.drive(&mut server, open).unwrap();

        let mut message = b"Subject: big\r\n\r\n".to_vec();
        let mut line = 0;
        while message.len() < 3 * WRITE_CHUNK {
            let lead = if line % 3 == 0 { "." } else { "" };
            message.extend(format!("{lead}line {line} {}\r\n", "y".repeat(line % 97)).bytes());
            line += 1;
        }

        let from = SmtpReversePath::from(SmtpMailbox::try_from("alice@bar.com").unwrap());
        let to = [SmtpForwardPath::from(
            SmtpMailbox::try_from("bob@foo.com").unwrap(),
        )];
        let options = SmtpMessageSendOptions::default();

        let send = smtp_message_send(io, handle, &from, &to, &message, &options);
        assert!(wire.drive(&mut server, send).unwrap().is_empty());

        let (_, data) = &server.seen.messages[0];
        assert_eq!(data.len(), message.len());
        assert!(data == &message);
    }
}

/// Drives a session over `input`, accepting the first `skip` decisions,
/// and returns it at the next decision, unanswered.
fn session_at_decision(
    mode: SmtpServerMode,
    config: SmtpServerConfig,
    input: &[u8],
    mut skip: usize,
) -> SmtpServerSession {
    let mut session = SmtpServerSession::new(mode, config);
    let mut state = session.resume(SmtpServerArg::None);
    let mut input = Some(input);

    loop {
        let arg = match state {
            SmtpCoroutineState::Yielded(SmtpServerYield::WantsWrite(_)) => SmtpServerArg::None,
            SmtpCoroutineState::Yielded(SmtpServerYield::WantsRead) => {
                SmtpServerArg::Read(input.take().expect("input exhausted"))
            }
            SmtpCoroutineState::Yielded(_) if skip > 0 => {
                skip -= 1;
                SmtpServerArg::Accept
            }
            SmtpCoroutineState::Yielded(_) => return session,
            SmtpCoroutineState::Complete(result) => panic!("session ended: {result:?}"),
        };

        state = session.resume(arg);
    }
}

fn is_unexpected(state: SmtpServerState) -> bool {
    matches!(
        state,
        SmtpCoroutineState::Complete(Err(SmtpServerError::UnexpectedArg))
    )
}

/// Every decision refuses an argument meant for another, and the session
/// stays closed after.
#[test]
fn every_decision_refuses_an_argument_meant_for_another() {
    let mail = b"EHLO a\r\nMAIL FROM:<a@b.c>\r\n".as_slice();
    let rcpt = b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\n".as_slice();
    let auth = b"EHLO a\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==\r\n".as_slice();
    let data = b"EHLO a\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\nx\r\n.\r\n".as_slice();
    let two = SmtpServerArg::Replies(vec![reply(250, None, "a"), reply(250, None, "b")]);

    let cases = [
        (mail, 0, SmtpServerArg::Read(b"x")),
        (rcpt, 1, SmtpServerArg::None),
        (auth, 0, SmtpServerArg::Read(b"x")),
        (data, 2, two),
    ];

    for (input, skip, arg) in cases {
        let mut session = session_at_decision(SmtpServerMode::Smtp, config(), input, skip);
        assert!(is_unexpected(session.resume(arg)));
        assert!(is_unexpected(session.resume(SmtpServerArg::None)));
    }
}

/// The STARTTLS reply must be flushed, then the upgrade done, each
/// answered with nothing: anything else ends the session.
#[test]
fn the_tls_upgrade_refuses_any_other_argument() {
    let config = SmtpServerConfig {
        extensions: SmtpServerExtensions {
            starttls: true,
            ..Default::default()
        },
        ..config()
    };

    for step in 0..2 {
        let mut session = SmtpServerSession::new(SmtpServerMode::Smtp, config.clone());
        let _ = session.resume(SmtpServerArg::None);
        let _ = session.resume(SmtpServerArg::None);
        let state = session.resume(SmtpServerArg::Read(b"EHLO a\r\nSTARTTLS\r\n"));
        assert!(matches!(
            state,
            SmtpCoroutineState::Yielded(SmtpServerYield::WantsWrite(_))
        ));

        if step == 1 {
            let state = session.resume(SmtpServerArg::None);
            assert!(matches!(
                state,
                SmtpCoroutineState::Yielded(SmtpServerYield::WantsTlsUpgrade)
            ));
        }

        assert!(is_unexpected(session.resume(SmtpServerArg::Read(b"x"))));
        assert!(!session.is_tls());
    }
}

/// A message verdict is written as given, once in SMTP, once per
/// recipient in LMTP.
#[test]
fn message_verdicts_follow_the_mode() {
    let transaction =
        b"MAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nRCPT TO:<g@h.i>\r\nDATA\r\nx\r\n.\r\n";
    let refused = || reply(554, Some((5, 7, 1)), "Spam");

    let cases: [(SmtpServerMode, Box<Decide>, &str); 4] = [
        (
            SmtpServerMode::Smtp,
            Box::new(move |y| match y {
                SmtpServerYield::WantsMessage { .. } => SmtpServerArg::Reply(refused()),
                _ => SmtpServerArg::Accept,
            }),
            "554 5.7.1 Spam\r\n",
        ),
        (
            SmtpServerMode::Smtp,
            Box::new(move |y| match y {
                SmtpServerYield::WantsMessage { .. } => SmtpServerArg::Replies(vec![refused()]),
                _ => SmtpServerArg::Accept,
            }),
            "554 5.7.1 Spam\r\n",
        ),
        (
            SmtpServerMode::Lmtp,
            Box::new(accept_all),
            "250 2.1.5 Delivered\r\n250 2.1.5 Delivered\r\n",
        ),
        (
            SmtpServerMode::Lmtp,
            Box::new(move |y| match y {
                SmtpServerYield::WantsMessage { .. } => SmtpServerArg::Reply(refused()),
                _ => SmtpServerArg::Accept,
            }),
            "554 5.7.1 Spam\r\n554 5.7.1 Spam\r\n",
        ),
    ];

    for (mode, decide, expected) in cases {
        let mut server = Harness::new(mode, config());
        server.decide = decide;
        let hello: &[u8] = match mode {
            SmtpServerMode::Smtp => b"EHLO a\r\n",
            SmtpServerMode::Lmtp => b"LHLO a\r\n",
        };
        server.feed(hello);
        server.feed(transaction);
        let output = server.take_output();
        assert!(output.ends_with(expected), "{mode:?}: {output}");
        assert_eq!(server.seen.messages.len(), 1);
    }
}

/// An AUTH response past the AUTH line cap ends the exchange with 500,
/// and the next line is read as a command again.
#[test]
fn an_overlong_auth_response_is_refused_then_commands_resume() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\nAUTH LOGIN\r\n");
    assert!(smtp.take_output().ends_with("334 VXNlcm5hbWU6\r\n"));

    let long = format!("{}\r\nNOOP\r\n", "A".repeat(SMTP_SERVER_MAX_AUTH_LINE_LEN));
    smtp.feed(long.as_bytes());

    assert_eq!(
        smtp.take_output(),
        "500 5.5.2 Line too long\r\n250 2.0.0 OK\r\n"
    );
    assert_eq!(smtp.session.identity(), None);
}

/// A line longer than the cap coming in pieces, its end far later, is
/// refused once, when its end comes, and the next line is read.
#[test]
fn a_line_without_its_end_is_discarded_as_it_comes() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.take_output();

    smtp.feed(b"NOOP ");
    for _ in 0..1024 {
        smtp.feed(&[b'x'; 1024]);
    }
    assert_eq!(smtp.take_output(), "");

    smtp.feed(b"x\r\nNOOP\r\n");
    assert_eq!(
        smtp.take_output(),
        "500 5.5.2 Line too long\r\n250 2.0.0 OK\r\n"
    );
}

/// Each command refusal carries its own reply code and enhanced code.
#[test]
fn each_refusal_has_its_own_code() {
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config());
    smtp.feed(b"EHLO a\r\n");
    smtp.take_output();

    let cases = [
        ("RCPT TO:<>", "501 5.1.3 Invalid address syntax"),
        ("MAIL FROM:<a@b.c> SIZE=x", "501 5.5.4 Invalid parameter"),
        ("LHLO a", "500 5.5.1 Command unrecognized"),
        ("HELP", "214 2.0.0 See RFC 5321"),
        ("STARTTLS", "502 5.5.1 Command not implemented"),
        (
            "MAIL FROM:<a@b.c> BODY=BINARYMIME",
            "504 5.5.4 BINARYMIME requires CHUNKING",
        ),
        ("AUTH PLAIN !!!", "501 5.5.2 Invalid base64 data"),
        ("MAIL FROM:<a@b.c>", "250 2.1.0 Sender OK"),
        (
            "RCPT TO:<jörg@bücher.example>",
            "553 5.6.7 Address requires SMTPUTF8",
        ),
        (
            "AUTH PLAIN AGFsaWNlAHBlbmNpbA==",
            "503 5.5.1 AUTH not permitted during a mail transaction",
        ),
    ];

    for (line, expected) in cases {
        smtp.feed(format!("{line}\r\n").as_bytes());
        assert_eq!(smtp.take_output(), format!("{expected}\r\n"), "{line}");
    }
}

/// With a host name that makes no mailbox, the postmaster recipient is
/// refused rather than invented.
#[test]
fn postmaster_of_a_host_name_that_is_no_domain_is_unavailable() {
    let config = SmtpServerConfig {
        hostname: "not a domain".into(),
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\nMAIL FROM:<>\r\n");
    smtp.take_output();

    smtp.feed(b"RCPT TO:<Postmaster>\r\n");
    assert_eq!(smtp.take_output(), "550 5.1.1 Mailbox unavailable\r\n");
}

/// No size cap: SIZE is advertised bare and any declared size accepted.
#[test]
fn no_size_cap_advertises_size_without_a_value() {
    let config = SmtpServerConfig {
        max_message_size: 0,
        ..config()
    };
    let mut smtp = Harness::new(SmtpServerMode::Smtp, config);
    smtp.feed(b"EHLO a\r\n");
    assert!(smtp.take_output().contains("250-SIZE\r\n"));

    smtp.feed(b"MAIL FROM:<a@b.c> SIZE=18446744073709551615\r\n");
    assert_eq!(smtp.codes(), [250]);
}

/// The session's debug output names its state, never the client bytes it
/// holds, credentials included.
#[test]
fn the_session_debug_holds_no_client_bytes() {
    let mut smtp = Harness::new(SmtpServerMode::Lmtp, config());
    smtp.feed(b"LHLO a\r\nAUTH PLAIN AGFsaWNlAHBlbmNpbA==");

    assert_eq!(
        format!("{:?}", smtp.session),
        "SmtpServerSession { mode: Lmtp, helo: Some(\"a\"), identity: None, \
         tls: false, errors: 0, .. }"
    );
}

mod command {
    use alloc::{string::ToString, vec};

    use io_smtp::{
        rfc3461::parameter::{SmtpDsnNotify, SmtpDsnRet},
        rfc5321::path::SmtpReversePath,
        server::command::*,
    };

    fn parse(line: &str) -> Result<SmtpServerCommand, SmtpServerCommandError> {
        SmtpServerCommand::parse(line.as_bytes())
    }

    #[test]
    fn verbs_are_case_insensitive() {
        assert_eq!(
            parse("ehlo a.example").unwrap(),
            SmtpServerCommand::Ehlo("a.example".into())
        );
        assert_eq!(
            parse("HeLo a.example").unwrap(),
            SmtpServerCommand::Helo("a.example".into())
        );
        assert_eq!(
            parse("LHLO a.example").unwrap(),
            SmtpServerCommand::Lhlo("a.example".into())
        );
        assert_eq!(parse("data").unwrap(), SmtpServerCommand::Data);
        assert_eq!(parse("Rset").unwrap(), SmtpServerCommand::Rset);
        assert_eq!(parse("NOOP whatever").unwrap(), SmtpServerCommand::Noop);
        assert_eq!(parse("quit").unwrap(), SmtpServerCommand::Quit);
        assert_eq!(parse("StartTLS").unwrap(), SmtpServerCommand::StartTls);
        assert_eq!(parse("HELP").unwrap(), SmtpServerCommand::Help(None));
        assert_eq!(
            parse("VRFY Smith").unwrap(),
            SmtpServerCommand::Vrfy("Smith".into())
        );
    }

    #[test]
    fn unknown_and_unimplemented_verbs_are_told_apart() {
        assert_eq!(parse("FOO").unwrap_err(), SmtpServerCommandError::Unknown);
        assert_eq!(parse("").unwrap_err(), SmtpServerCommandError::Unknown);
        assert_eq!(
            parse("EXPN list").unwrap_err(),
            SmtpServerCommandError::NotImplemented
        );
        assert_eq!(
            parse("BDAT 10 LAST").unwrap_err(),
            SmtpServerCommandError::NotImplemented
        );
    }

    #[test]
    fn bare_commands_refuse_arguments() {
        for line in [
            "DATA x",
            "RSET x",
            "QUIT x",
            "STARTTLS x",
            "EHLO",
            "VRFY",
            "AUTH",
        ] {
            assert_eq!(
                parse(line).unwrap_err(),
                SmtpServerCommandError::Syntax,
                "{line}"
            );
        }
    }

    #[test]
    fn null_reverse_path_and_source_route() {
        let SmtpServerCommand::Mail { reverse_path, .. } = parse("MAIL FROM:<>").unwrap() else {
            panic!();
        };
        assert_eq!(reverse_path, SmtpReversePath::Null);

        let line = "RCPT TO:<@hosta.int,@jkl.org:userc@d.bar.org>";
        let SmtpServerCommand::Rcpt { forward_path, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert_eq!(forward_path.unwrap().to_string(), "<userc@d.bar.org>");
    }

    #[test]
    fn postmaster_and_utf8_addresses() {
        let SmtpServerCommand::Rcpt { forward_path, .. } = parse("RCPT TO:<Postmaster>").unwrap()
        else {
            panic!();
        };
        assert_eq!(forward_path, None);

        let line = "MAIL FROM:<jörg@bücher.example> SMTPUTF8";
        let SmtpServerCommand::Mail {
            reverse_path,
            params,
        } = parse(line).unwrap()
        else {
            panic!();
        };
        assert_eq!(reverse_path.to_string(), "<jörg@bücher.example>");
        assert!(params.smtputf8);
    }

    #[test]
    fn lenient_space_after_colon_and_quoted_local_part() {
        let line = r#"mail from: <"a>b"@example.org> size=100"#;
        let SmtpServerCommand::Mail {
            reverse_path,
            params,
        } = parse(line).unwrap()
        else {
            panic!();
        };
        assert_eq!(reverse_path.to_string(), r#"<"a>b"@example.org>"#);
        assert_eq!(params.size, Some(100));
    }

    #[test]
    fn mail_parameters_are_parsed() {
        let line =
            "MAIL FROM:<a@b.example> SIZE=1234 BODY=8BITMIME RET=HDRS ENVID=QQ+2B314 AUTH=<>";
        let SmtpServerCommand::Mail { params, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert_eq!(
            params,
            SmtpServerMailParams {
                size: Some(1234),
                body: Some(SmtpServerBody::EightBitMime),
                smtputf8: false,
                ret: Some(SmtpDsnRet::Hdrs),
                envid: Some("QQ+314".into()),
                auth: Some("<>".into()),
            }
        );

        let line = "MAIL FROM:<a@b.example> BODY=binarymime";
        let SmtpServerCommand::Mail { params, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert_eq!(params.body, Some(SmtpServerBody::BinaryMime));
    }

    #[test]
    fn rcpt_dsn_parameters_follow_rfc3461() {
        let line =
            "RCPT TO:<Bob@Example.COM> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;Bob+2BBobby@Example.COM";
        let SmtpServerCommand::Rcpt { params, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert_eq!(
            params.notify,
            Some(SmtpDsnNotify::SUCCESS | SmtpDsnNotify::FAILURE)
        );
        assert_eq!(
            params.orcpt,
            Some(SmtpServerOrcpt {
                addr_type: "rfc822".into(),
                addr: "Bob+Bobby@Example.COM".into(),
            })
        );

        let line = "RCPT TO:<a@b.example> NOTIFY=NEVER";
        let SmtpServerCommand::Rcpt { params, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert!(params.notify.unwrap().is_never());
    }

    #[test]
    fn invalid_parameters_are_refused() {
        let cases = vec![
            (
                "MAIL FROM:<a@b.example> SIZE=abc",
                SmtpServerCommandError::InvalidParam("SIZE".into()),
            ),
            (
                "MAIL FROM:<a@b.example> SIZE=1 SIZE=2",
                SmtpServerCommandError::InvalidParam("SIZE".into()),
            ),
            (
                "MAIL FROM:<a@b.example> BODY=9BIT",
                SmtpServerCommandError::InvalidParam("BODY".into()),
            ),
            (
                "MAIL FROM:<a@b.example> ENVID=a+2",
                SmtpServerCommandError::InvalidParam("ENVID".into()),
            ),
            (
                "MAIL FROM:<a@b.example> FOO=bar",
                SmtpServerCommandError::UnknownParam("FOO".into()),
            ),
            (
                "RCPT TO:<a@b.example> NOTIFY=NEVER,SUCCESS",
                SmtpServerCommandError::InvalidParam("NOTIFY".into()),
            ),
            (
                "RCPT TO:<a@b.example> NOTIFY=SUCCESS,SUCCESS",
                SmtpServerCommandError::InvalidParam("NOTIFY".into()),
            ),
            (
                "RCPT TO:<a@b.example> ORCPT=rfc822",
                SmtpServerCommandError::InvalidParam("ORCPT".into()),
            ),
            (
                "RCPT TO:<a@b.example> SIZE=1",
                SmtpServerCommandError::UnknownParam("SIZE".into()),
            ),
            ("RCPT TO:<>", SmtpServerCommandError::Address),
            ("RCPT TO:<a b@c>", SmtpServerCommandError::Address),
            ("MAIL FROM:a@b.example", SmtpServerCommandError::Syntax),
            ("MAIL FROM:<a@b.example", SmtpServerCommandError::Syntax),
            (
                "MAIL FROM:<a@b.example>SIZE=1",
                SmtpServerCommandError::Syntax,
            ),
            ("MAIL TO:<a@b.example>", SmtpServerCommandError::Syntax),
        ];

        for (line, expected) in cases {
            assert_eq!(parse(line).unwrap_err(), expected, "{line}");
        }
    }

    #[test]
    fn auth_takes_a_mechanism_and_an_optional_response() {
        assert_eq!(
            parse("AUTH PLAIN AGFsaWNlAHBlbmNpbA==").unwrap(),
            SmtpServerCommand::Auth {
                mechanism: "PLAIN".into(),
                initial_response: Some("AGFsaWNlAHBlbmNpbA==".into()),
            }
        );
        assert_eq!(
            parse("auth login").unwrap(),
            SmtpServerCommand::Auth {
                mechanism: "login".into(),
                initial_response: None,
            }
        );
        assert_eq!(
            parse("AUTH PLAIN a b").unwrap_err(),
            SmtpServerCommandError::Syntax
        );
    }

    #[test]
    fn invalid_utf8_is_a_syntax_error() {
        let err = SmtpServerCommand::parse(b"MAIL FROM:<\xff@b>").unwrap_err();
        assert_eq!(err, SmtpServerCommandError::Syntax);
    }

    #[test]
    fn edge_arguments_are_read_or_refused() {
        let line = r#"MAIL FROM:<"a\>b\"c"@x.example>"#;
        let SmtpServerCommand::Mail { reverse_path, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert_eq!(reverse_path.to_string(), r#"<"a\>b\"c"@x.example>"#);

        let line = "RCPT TO:<a@b.example> NOTIFY=delay,Failure";
        let SmtpServerCommand::Rcpt { params, .. } = parse(line).unwrap() else {
            panic!();
        };
        assert_eq!(
            params.notify,
            Some(SmtpDsnNotify::DELAY | SmtpDsnNotify::FAILURE)
        );

        let cases = vec![
            ("AUTH PLAIN ", SmtpServerCommandError::Syntax),
            ("HELO a\x01b", SmtpServerCommandError::Syntax),
            ("RCPT TO:<@a.example:>", SmtpServerCommandError::Address),
            ("RCPT TO:<@a.example>", SmtpServerCommandError::Address),
            (
                "MAIL FROM:<a@b.example> SMTPUTF8=yes",
                SmtpServerCommandError::InvalidParam("SMTPUTF8".into()),
            ),
            (
                "MAIL FROM:<a@b.example> SMTPUTF8 SMTPUTF8",
                SmtpServerCommandError::InvalidParam("SMTPUTF8".into()),
            ),
            (
                "MAIL FROM:<a@b.example> RET=BODY",
                SmtpServerCommandError::InvalidParam("RET".into()),
            ),
            (
                "RCPT TO:<a@b.example> ORCPT=rfc822;",
                SmtpServerCommandError::InvalidParam("ORCPT".into()),
            ),
            (
                "RCPT TO:<a@b.example> ORCPT=rfc_822;a@b.example",
                SmtpServerCommandError::InvalidParam("ORCPT".into()),
            ),
        ];

        for (line, expected) in cases {
            assert_eq!(parse(line).unwrap_err(), expected, "{line:?}");
        }
    }
}

mod reply {
    use io_smtp::server::reply::*;

    #[test]
    fn single_line_with_and_without_enhanced_code() {
        let reply = SmtpServerReply::from_codes(250, Some((2, 1, 0)), "Sender OK").unwrap();
        assert_eq!(reply.to_bytes(true), b"250 2.1.0 Sender OK\r\n");
        assert_eq!(reply.to_bytes(false), b"250 Sender OK\r\n");
    }

    #[test]
    fn multiline_marks_every_line_but_the_last() {
        let reply = SmtpServerReply::from_codes(250, None, "mx.example")
            .unwrap()
            .with_line("PIPELINING")
            .with_line("SIZE 1000");
        assert_eq!(
            reply.to_bytes(true),
            b"250-mx.example\r\n250-PIPELINING\r\n250 SIZE 1000\r\n"
        );
    }

    #[test]
    fn line_breaks_in_text_cannot_inject_a_reply() {
        let reply = SmtpServerReply::from_codes(550, Some((5, 1, 1)), "no\r\n250 ok").unwrap();
        assert_eq!(reply.to_bytes(true), b"550 5.1.1 no  250 ok\r\n");
    }

    #[test]
    fn empty_text_writes_the_bare_code() {
        let reply = SmtpServerReply::from_codes(250, None, "").unwrap();
        assert_eq!(reply.to_bytes(true), b"250\r\n");

        let mut reply = SmtpServerReply::from_codes(250, Some((2, 0, 0)), "").unwrap();
        assert_eq!(reply.to_bytes(true), b"250 2.0.0\r\n");
        reply.lines.clear();
        assert_eq!(reply.to_bytes(false), b"250\r\n");
    }

    #[test]
    fn out_of_range_codes_are_refused() {
        assert!(SmtpServerReply::from_codes(199, None, "").is_none());
        assert!(SmtpServerReply::from_codes(600, None, "").is_none());
        assert!(SmtpServerReply::from_codes(250, Some((3, 0, 0)), "").is_none());
    }
}
