//! # Opening a session
//!
//! The session-opening coroutine and the STARTTLS upgrade run on the
//! scripted host: transport, greeting, EHLO, TLS and SASL in order.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod session {
    use alloc::{borrow::Cow, string::ToString};

    use io_free::{
        io::Io,
        net::{Handle, NetEndpoint, NetError, NetProfile},
    };
    use io_sasl::{
        login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
        rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
        xoauth2::SaslXoauth2Creds,
    };
    use io_smtp::{
        coroutine::Smtp,
        rfc5321::ehlo_domain::SmtpEhloDomain,
        rfc7628::auth_oauthbearer::SmtpAuthOauthbearerError,
        sasl::{
            auth_anonymous::SmtpAuthAnonymousError, auth_login::SmtpAuthLoginError,
            auth_plain::SmtpAuthPlainError, auth_xoauth2::SmtpAuthXoauth2Error,
        },
        session::{error::*, transport::*, *},
    };
    #[cfg(feature = "url")]
    use url::Url;

    use crate::scripted::{Step, Step::*, script};

    fn domain() -> SmtpEhloDomain<'static> {
        SmtpEhloDomain::try_from("client.example.org").unwrap()
    }

    #[test]
    fn tcp_transport_yields_tcp_connect_then_greeting_and_ehlo() {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 25,
        };

        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 25,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250-server.example.org\r\n250 STARTTLS\r\n"),
        ];

        let (_, data) = open(&transport, None::<Sasl>, &Default::default(), &steps).unwrap();
        assert_eq!(data.capabilities, vec![Cow::Borrowed("STARTTLS")]);
    }

    /// The connection asks the profile of the options, so the host opens
    /// it with the network settings of this session's own configuration.
    #[test]
    fn the_connect_names_the_profile_of_the_options() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        let opts = SmtpSessionOpenOptions {
            profile: NetProfile(3),
            ..Default::default()
        };

        let steps = [
            ConnectWith(NetEndpoint::Unix("/run/sirup.sock".into()), NetProfile(3)),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 server.example.org\r\n"),
        ];

        open(&transport, None::<Sasl>, &opts, &steps).unwrap();
    }

    #[test]
    fn unix_transport_yields_unix_connect() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());

        let steps = [
            Connect(NetEndpoint::Unix("/run/sirup.sock".into())),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 server.example.org\r\n"),
        ];

        open(&transport, None::<Sasl>, &Default::default(), &steps).unwrap();
    }

    #[test]
    fn tls_transport_offers_the_alpn_protocols_on_connect() {
        let transport = SmtpSessionTransport::Tls {
            host: "smtp.example.org".to_string(),
            port: 465,
        };

        let opts = SmtpSessionOpenOptions {
            alpn: default_alpn(),
            ..Default::default()
        };

        let steps = [
            Connect(NetEndpoint::Tls {
                host: "smtp.example.org".into(),
                port: 465,
                alpn: vec!["smtp".into()],
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 server.example.org\r\n"),
        ];

        open(&transport, None::<Sasl>, &opts, &steps).unwrap();
    }

    #[test]
    fn starttls_over_unix_fails_before_opening_a_socket() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };

        let err = open(&transport, None::<Sasl>, &opts, &[]).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::StartTlsOverUnix));
    }

    #[test]
    fn starttls_over_tls_fails_before_opening_a_socket() {
        let transport = SmtpSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 465,
        };

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };

        let err = open(&transport, None::<Sasl>, &opts, &[]).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::StartTlsOverTls));
    }

    #[test]
    fn starttls_reaches_the_upgrade_then_reissues_ehlo() {
        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 587,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250-server.example.org\r\n250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\n"),
            TlsUpgrade("localhost", &["smtp"]),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250-server.example.org\r\n250 AUTH PLAIN\r\n"),
        ];

        let (_, data) = starttls_open(&steps).unwrap();
        assert_eq!(data.capabilities, vec![Cow::Borrowed("AUTH PLAIN")]);
    }

    /// The injected NOOP rides in the same TCP segment as the 220 reply,
    /// so the server would replay it inside the TLS session.
    #[test]
    fn starttls_trailing_bytes_refuse_the_upgrade() {
        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 587,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\nNOOP\r\n"),
        ];

        let err = starttls_open(&steps).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::StartTlsInjection));
    }

    #[cfg(feature = "url")]
    #[test]
    fn urls_map_onto_transports() {
        let url = Url::parse("smtp://example.org").unwrap();
        let expected = SmtpSessionTransport::Tcp {
            host: "example.org".to_string(),
            port: 25,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("smtps://example.org:1465").unwrap();
        let expected = SmtpSessionTransport::Tls {
            host: "example.org".to_string(),
            port: 1465,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("unix:///run/sirup.sock").unwrap();
        let expected = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("http://example.org").unwrap();
        let err = SmtpSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            SmtpSessionOpenError::UrlUnsupportedScheme(_, _)
        ));
    }

    /// A URL error shows the scheme, host and port only, never the
    /// userinfo, path or query, nor a username parsed as a scheme.
    #[cfg(feature = "url")]
    #[test]
    fn url_errors_show_no_credential() {
        for url in [
            "http://alice:hunter2@example.org:8080/p?token=hunter2",
            "alice:hunter2@example.org",
            "smtp:alice:hunter2@example.org",
        ] {
            let url = Url::parse(url).unwrap();
            let err = SmtpSessionTransport::from_url(&url).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("alice"), "{shown}");
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn an_ipv6_url_host_loses_its_brackets() {
        let url = Url::parse("smtp://[2001:db8::25]:587").unwrap();
        let expected = SmtpSessionTransport::Tcp {
            host: "2001:db8::25".to_string(),
            port: 587,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("smtps://192.0.2.25").unwrap();
        let expected = SmtpSessionTransport::Tls {
            host: "192.0.2.25".to_string(),
            port: 465,
        };
        assert_eq!(SmtpSessionTransport::from_url(&url).unwrap(), expected);
    }

    /// The ALPN token of RFC 7595, and the port each scheme defaults to,
    /// whatever the scheme's case.
    #[test]
    fn defaults_follow_the_scheme() {
        assert_eq!(default_alpn(), ["smtp"]);
        assert_eq!(default_port("smtps"), 465);
        assert_eq!(default_port("SMTPS"), 465);
        assert_eq!(default_port("smtp"), 25);
        assert_eq!(default_port("unix"), 25);
    }

    /// The challenge outgrows the 64 free bytes of the scripted host's
    /// first read, so it arrives in two reads.
    #[cfg(feature = "scram")]
    #[test]
    fn scram_iteration_bounds_follow_the_options() {
        use base64_codec::codec::Base64Codec;
        use io_sasl::{
            rfc5801::SaslGs2ChannelBinding,
            rfc5802::{SaslScramCreds, SaslScramError},
        };
        use io_smtp::rfc7677::auth_scram_sha_256::SmtpAuthScramSha256Error;

        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 25,
        };

        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: "pencil".to_string().into(),
            nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let opts = SmtpSessionOpenOptions {
            scram_max_iterations: Some(4096),
            ..Default::default()
        };

        let server_first = "r=fyko+d2lbbFgONRv9qkxdawLServerExtra,s=QSXCR+Q6sek8bf92,i=4097";
        let mut payload = Vec::new();
        Base64Codec::default().encode_vec(server_first.as_bytes(), &mut payload);
        let challenge = [b"334 ", payload.as_slice(), b"\r\n"].concat();

        let (first, rest) = challenge.split_at(64);

        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 25,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 AUTH SCRAM-SHA-256\r\n"),
            Write(b"AUTH SCRAM-SHA-256 biwsbj11c2VyLHI9ZnlrbytkMmxiYkZnT05Sdjlxa3hkYXdM\r\n"),
            Read(first),
            Read(rest),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let sasl = Some(Sasl::ScramSha256(creds));
        let err = open(&transport, sasl, &opts, &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpSessionOpenError::AuthScramSha256(SmtpAuthScramSha256Error::Mechanism(
                SaslScramError::IterationCountTooHigh {
                    count: 4097,
                    max: 4096,
                }
            ))
        ));
    }

    #[test]
    fn a_refused_connect_fails_the_session() {
        let transport = SmtpSessionTransport::Unix("/run/sirup.sock".to_string());
        let steps = [Fail(NetError::Interrupted)];

        let err = open(&transport, None::<Sasl>, &Default::default(), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpSessionOpenError::Net(NetError::Interrupted)
        ));
    }

    #[test]
    fn a_failed_upgrade_fails_the_session() {
        let steps = [
            Connect(NetEndpoint::Tcp {
                host: "localhost".into(),
                port: 587,
            }),
            Read(b"220 server.example.org ready\r\n"),
            Write(b"EHLO client.example.org\r\n"),
            Read(b"250 STARTTLS\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"220 go ahead\r\n"),
            Fail(NetError::TimedOut),
        ];

        let err = starttls_open(&steps).unwrap_err();
        assert!(matches!(err, SmtpSessionOpenError::Net(NetError::TimedOut)));
    }

    /// Opens a session over `transport` against `steps`.
    fn open(
        transport: &SmtpSessionTransport,
        sasl: Option<Sasl>,
        opts: &SmtpSessionOpenOptions,
        steps: &[Step<'_>],
    ) -> Result<(Handle, SmtpSessionOpenData), SmtpSessionOpenError> {
        let io = Io::<Smtp>::new();
        script(
            smtp_session_open(io, transport, &domain(), sasl, opts),
            steps,
        )
    }

    /// Opens a session over plain TCP on port 587, upgraded with
    /// STARTTLS, against `steps`.
    fn starttls_open(
        steps: &[Step<'_>],
    ) -> Result<(Handle, SmtpSessionOpenData), SmtpSessionOpenError> {
        let transport = SmtpSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 587,
        };

        let opts = SmtpSessionOpenOptions {
            starttls: true,
            alpn: default_alpn(),
            ..Default::default()
        };

        open(&transport, None, &opts, steps)
    }

    /// The credentials pick the exchange: each mechanism the session
    /// knows sends its own AUTH line, the credentials inside, and comes
    /// back rejected under its own error; the others are refused before
    /// any byte.
    #[test]
    fn the_credentials_pick_the_exchange() {
        use base64_codec::codec::Base64Codec;
        use io_sasl::rfc4422::external::SaslExternalCreds;

        fn line(prefix: &str, payload: &str) -> Vec<u8> {
            let mut encoded = Vec::new();
            Base64Codec::default().encode_vec(payload.as_bytes(), &mut encoded);
            [prefix.as_bytes(), &encoded, b"\r\n"].concat()
        }

        fn rejected(sasl: Sasl, exchange: &[Step<'_>]) -> SmtpSessionOpenError {
            let transport = SmtpSessionTransport::Tls {
                host: "localhost".to_string(),
                port: 465,
            };

            let hello = [
                Connect(NetEndpoint::Tls {
                    host: "localhost".into(),
                    port: 465,
                    alpn: Vec::new(),
                }),
                Read(b"220 server.example.org ready\r\n"),
                Write(b"EHLO client.example.org\r\n"),
                Read(b"250 AUTH ANONYMOUS PLAIN LOGIN OAUTHBEARER XOAUTH2 EXTERNAL\r\n"),
            ];

            let steps = [&hello[..], exchange].concat();
            let opts = SmtpSessionOpenOptions::default();
            open(&transport, Some(sasl), &opts, &steps).unwrap_err()
        }

        const NO: Step<'static> = Read(b"535 5.7.8 rejected\r\n");

        let anonymous = Sasl::Anonymous(SaslAnonymousCreds {
            message: Some("trace".to_string()),
        });
        let auth = line("AUTH ANONYMOUS ", "trace");
        let err = rejected(anonymous, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthAnonymous(SmtpAuthAnonymousError::Rejected {
                    code: 535,
                    ..
                })
            ),
            "{err:?}"
        );

        let plain = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "pencil".to_string().into(),
        });
        let auth = line("AUTH PLAIN ", "\0alice\0pencil");
        let err = rejected(plain, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthPlain(SmtpAuthPlainError::Rejected { code: 535, .. })
            ),
            "{err:?}"
        );

        let login = Sasl::Login(SaslLoginCreds {
            username: "alice".to_string(),
            password: "pencil".to_string().into(),
        });
        let username = line("", "alice");
        let password = line("", "pencil");
        let exchange = [
            Write(b"AUTH LOGIN\r\n"),
            Read(b"334 VXNlcm5hbWU6\r\n"),
            Write(&username),
            Read(b"334 UGFzc3dvcmQ6\r\n"),
            Write(&password),
            NO,
        ];
        let err = rejected(login, &exchange);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthLogin(SmtpAuthLoginError::Rejected { code: 535, .. })
            ),
            "{err:?}"
        );

        let oauthbearer = Sasl::Oauthbearer(SaslOauthbearerCreds {
            username: "alice".to_string(),
            host: "server.example.org".to_string(),
            port: 465,
            token: "token".to_string().into(),
        });
        let payload =
            "n,a=alice,\x01host=server.example.org\x01port=465\x01auth=Bearer token\x01\x01";
        let auth = line("AUTH OAUTHBEARER ", payload);
        let err = rejected(oauthbearer, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthOauthbearer(SmtpAuthOauthbearerError::Rejected {
                    code: 535,
                    ..
                })
            ),
            "{err:?}"
        );

        let xoauth2 = Sasl::Xoauth2(SaslXoauth2Creds {
            username: "alice".to_string(),
            token: "token".to_string().into(),
        });
        let auth = line("AUTH XOAUTH2 ", "user=alice\x01auth=Bearer token\x01\x01");
        let err = rejected(xoauth2, &[Write(&auth), NO]);
        assert!(
            matches!(
                err,
                SmtpSessionOpenError::AuthXoauth2(SmtpAuthXoauth2Error::Rejected { code: 535, .. })
            ),
            "{err:?}"
        );

        let external = Sasl::External(SaslExternalCreds { authzid: None });
        let err = rejected(external, &[]);
        assert!(
            matches!(err, SmtpSessionOpenError::UnsupportedMechanism(_)),
            "{err:?}"
        );
    }

    /// A URL without a host, or of a scheme with IPv4 hosts that is not
    /// SMTP, opens nothing; the error keeps the scheme, never the path.
    #[cfg(feature = "url")]
    #[test]
    fn urls_without_an_smtp_host_are_refused() {
        let url = Url::parse("smtp:relay").unwrap();
        let err = SmtpSessionTransport::from_url(&url).unwrap_err();
        assert!(
            matches!(&err, SmtpSessionOpenError::UrlMissingHost(url) if url == "smtp:"),
            "{err:?}"
        );

        let url = Url::parse("http://192.0.2.25").unwrap();
        let err = SmtpSessionTransport::from_url(&url).unwrap_err();
        assert!(
            matches!(&err, SmtpSessionOpenError::UrlUnsupportedScheme(_, s) if s == "http"),
            "{err:?}"
        );
    }
}

mod starttls {
    use alloc::{vec, vec::Vec};

    use io_free::{io::Io, net::NetError};
    use io_smtp::{
        coroutine::Smtp,
        rfc3207::starttls::*,
        send::{SMTP_MAX_REPLY_LEN, SmtpCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, run, script};

    #[test]
    fn ready_reply_succeeds() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"220 ready\r\n")];
        script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn multi_line_ready_reply_succeeds() {
        let steps = [
            Write(b"STARTTLS\r\n"),
            Read(b"220-server.example.com\r\n220 ready\r\n"),
        ];
        script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn bytes_past_a_bare_code_reply_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220\r\nRSET\r\n"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The injected command rides in the same TCP segment as the 220
    /// reply, so the server would replay it inside the TLS session; the
    /// coroutine refuses the upgrade and leaves it unread.
    #[test]
    fn bytes_past_the_reply_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220 ready\r\nRSET\r\n"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The reply ends in a later read than it started, the injected
    /// command riding in that later read.
    #[test]
    fn bytes_past_a_split_reply_refuse_the_upgrade() {
        let reads: [&[u8]; 3] = [b"220-server.example.com\r\n", b"220 rea", b"dy\r\nRSET\r\n"];

        let (output, unread) = starttls_over(&reads);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// The reply's CRLF is split across two reads, the injected command
    /// following its LF.
    #[test]
    fn bytes_past_a_split_crlf_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220 ready\r", b"\nRSET\r\n"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RSET\r\n");
    }

    /// Only the first bytes of the injected command came with the reply:
    /// they are enough to refuse the upgrade.
    #[test]
    fn partial_bytes_past_the_reply_refuse_the_upgrade() {
        let (output, unread) = starttls_over(&[b"220 ready\r\nRS"]);
        assert!(matches!(output, Err(SmtpStartTlsError::Injection)));
        assert_eq!(unread, b"RS");
    }

    /// A rejection followed by bytes is reported as the rejection: the
    /// code comes first, the injection only on a 220.
    #[test]
    fn a_rejection_comes_before_the_bytes_past_it() {
        let (output, unread) = starttls_over(&[b"454 not now\r\nRSET\r\n"]);
        assert!(matches!(
            output,
            Err(SmtpStartTlsError::Rejected { code: 454, .. })
        ));
        assert_eq!(unread, b"RSET\r\n");
    }

    #[test]
    fn endless_reply_returns_too_large() {
        let line = [b"220-".as_slice(), &[b'x'; 58], b"\r\n"].concat();
        let steps = [Write(b"STARTTLS\r\n"), ReadForever(&line)];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN))
        ));
    }

    #[test]
    fn partial_reply_re_yields_read() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"220 rea"), Read(b"dy\r\n")];
        script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"454 TLS not available\r\n")];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        let SmtpStartTlsError::Rejected { code, message } = err else {
            panic!("expected SmtpStartTlsError::Rejected, got {err:?}");
        };
        assert_eq!(code, 454);
        assert_eq!(message, "TLS not available");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"")];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// Runs STARTTLS over `reads`, returning its output and the bytes it
    /// left unread in the host's buffer.
    fn starttls_over(reads: &[&[u8]]) -> (Result<(), SmtpStartTlsError>, Vec<u8>) {
        let mut steps = vec![Write(b"STARTTLS\r\n")];
        steps.extend(reads.iter().map(|bytes| Read(bytes)));

        let run = run(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps);
        (run.output, run.unread)
    }

    #[test]
    fn a_failed_write_returns_net_error() {
        let steps = [Fail(NetError::Interrupted)];

        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::Net(NetError::Interrupted))
        ));
    }

    #[test]
    fn a_failed_read_returns_net_error() {
        let steps = [Write(b"STARTTLS\r\n"), Fail(NetError::TimedOut)];

        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(matches!(
            err,
            SmtpStartTlsError::Send(SmtpCommandSendError::Net(NetError::TimedOut))
        ));
    }

    /// A complete reply that is no SMTP reply fails as such, before any
    /// upgrade.
    #[test]
    fn an_unparsable_reply_fails_the_exchange() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"2x0 ready\r\n")];
        let err = script(smtp_start_tls(Io::<Smtp>::new(), HANDLE), &steps).unwrap_err();
        assert!(
            matches!(
                err,
                SmtpStartTlsError::Send(SmtpCommandSendError::ParseResponse(_))
            ),
            "{err:?}"
        );
    }
}
