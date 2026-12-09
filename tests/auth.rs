//! # AUTH and the SASL mechanisms
//!
//! The AUTH command (RFC 4954) and each SASL mechanism run on the
//! scripted host: what each writes, how each reads the server's replies.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod authenticate {
    use alloc::string::{String, ToString};

    use io_free::io::Io;
    use io_sasl::{
        mechanism::{Sasl, SaslMechanism},
        rfc4422::external::SaslExternalCreds,
        rfc4616::plain::SaslPlainCreds,
    };
    use io_smtp::{
        coroutine::Smtp, rfc4954::authenticate::*, rfc5321::ehlo_domain::SmtpEhloDomain,
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Smtp> = Io::new();

    /// The credentials pick the mechanism, the initial response inline.
    #[test]
    fn plain_credentials_run_auth_plain() {
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let sasl = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("secret").into(),
        });
        let opts = SmtpAuthenticateOptions::default();
        let steps = [
            Write(b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"235 2.7.0 Authentication successful\r\n"),
        ];

        script(smtp_authenticate(IO, HANDLE, sasl, &domain, &opts), &steps).unwrap();
    }

    /// A mechanism this crate does not frame is named, nothing written.
    #[test]
    fn an_unsupported_mechanism_fails_unwritten() {
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let sasl = Sasl::External(SaslExternalCreds { authzid: None });
        let opts = SmtpAuthenticateOptions::default();
        let err = script(smtp_authenticate(IO, HANDLE, sasl, &domain, &opts), &[]).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthenticateError::UnsupportedMechanism(SaslMechanism::External)
        ));
        assert_eq!(
            err.to_string(),
            "EXTERNAL SASL mechanism is not supported by this crate"
        );
    }
}

mod auth_data {
    use alloc::vec::Vec;

    use io_smtp::rfc4954::auth_data::*;
    use secrecy::ExposeSecret;

    #[test]
    fn challenge_decodes_leniently() {
        assert_eq!(parse_challenge("").unwrap(), b"");
        assert_eq!(parse_challenge("VXNlcm5hbWU6").unwrap(), b"Username:");
        assert_eq!(parse_challenge(" VXNlcm5hbWU ").unwrap(), b"Username");

        assert!(matches!(
            parse_challenge("dTo=dTpw"),
            Err(SmtpAuthChallengeError::Base64)
        ));
    }

    #[test]
    fn data_round_trips() {
        let bytes: Vec<u8> = SmtpAuthData::r#continue(*b"\0alice\0secret").into();
        assert_eq!(bytes, b"AGFsaWNlAHNlY3JldA==\r\n");

        let SmtpAuthData::Continue(data) = SmtpAuthData::parse(&bytes).unwrap() else {
            panic!("expected SmtpAuthData::Continue");
        };
        assert_eq!(data.expose_secret(), b"\0alice\0secret");

        let cancel: Vec<u8> = SmtpAuthData::Cancel.into();
        assert!(matches!(
            SmtpAuthData::parse(&cancel),
            Ok(SmtpAuthData::Cancel)
        ));
    }

    #[test]
    fn data_without_its_line_end_or_not_base64_is_refused() {
        assert!(!SmtpAuthData::is_complete(b"AGFs"));
        assert!(SmtpAuthData::is_complete(b"AGFs\r\n"));
        assert!(matches!(
            SmtpAuthData::parse(b"AGFs"),
            Err(SmtpAuthDataError::Incomplete)
        ));
        assert!(matches!(
            SmtpAuthData::parse(b"!!\r\n"),
            Err(SmtpAuthDataError::Base64)
        ));
    }
}

mod capability {
    use alloc::vec;

    use io_sasl::mechanism::SaslMechanism;
    use io_smtp::rfc4954::capability::*;

    #[test]
    fn available_mechanisms_are_ordered_and_framed_only() {
        let line = "AUTH LOGIN xoauth2 CRAM-MD5 PLAIN SCRAM-SHA-256 OAUTHBEARER GSSAPI";
        let cap = SmtpAuthCapability::parse(line).unwrap();

        let expected = vec![
            #[cfg(feature = "scram")]
            SaslMechanism::ScramSha256,
            SaslMechanism::Plain,
            SaslMechanism::OAuthBearer,
            SaslMechanism::XOAuth2,
            SaslMechanism::Login,
        ];

        assert_eq!(cap.available_mechanisms(), expected);
        assert_eq!(cap.mechanisms().count(), 7);
    }

    #[test]
    fn an_empty_auth_line_offers_nothing() {
        let cap = SmtpAuthCapability::parse("AUTH").unwrap();
        assert!(cap.available_mechanisms().is_empty());
    }

    #[test]
    fn another_capability_line_is_refused() {
        assert!(SmtpAuthCapability::parse("SIZE 1000").is_err());
        assert!(SmtpAuthCapability::parse("").is_err());
    }
}

mod auth_anonymous {
    use io_free::io::Io;
    use io_sasl::rfc4505::anonymous::SaslAnonymousError;
    use io_smtp::{
        coroutine::Smtp, rfc5321::ehlo_domain::SmtpEhloDomain, sasl::auth_anonymous::*,
        send::SmtpCommandSendError,
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    const TRACE: Option<&str> = Some("trace@example.com");
    const IR: &[u8] = b"AUTH ANONYMOUS dHJhY2VAZXhhbXBsZS5jb20=\r\n";

    fn run(
        trace: Option<&str>,
        opts: &SmtpAuthAnonymousOptions,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthAnonymousError> {
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        script(smtp_auth_anonymous(io, HANDLE, trace, &domain, opts), steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let steps = [Write(IR), Read(b"235 OK\r\n")];
        run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: true,
            ensure_capabilities: true,
        };

        let steps = [
            Write(IR),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(TRACE, &opts, &steps).unwrap();
    }

    #[test]
    fn ir_empty_trace_returns_ok() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: true,
            ensure_capabilities: false,
        };

        let steps = [Write(b"AUTH ANONYMOUS =\r\n"), Read(b"235 OK\r\n")];
        run(None, &opts, &steps).unwrap();
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: false,
            ensure_capabilities: false,
        };

        let steps = [
            Write(b"AUTH ANONYMOUS\r\n"),
            Read(b"334 \r\n"),
            Write(b"dHJhY2VAZXhhbXBsZS5jb20=\r\n"),
            Read(b"235 OK\r\n"),
        ];

        run(TRACE, &opts, &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(IR), Read(b"535 anonymous disallowed\r\n")];
        let err = run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap_err();

        let SmtpAuthAnonymousError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthAnonymousError::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "anonymous disallowed");
    }

    /// ANONYMOUS has nothing left to answer once its trace went inline.
    #[test]
    fn ir_extra_challenge_is_cancelled_with_the_mechanism_error() {
        let steps = [
            Write(IR),
            Read(b"334 \r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap_err();

        let SmtpAuthAnonymousError::Mechanism(SaslAnonymousError::UnexpectedChallenge) = err else {
            panic!("expected SmtpAuthAnonymousError::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(IR), Read(b"")];
        let err = run(TRACE, &SmtpAuthAnonymousOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthAnonymousError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// A success before the trace was asked accepts what the server never saw.
    #[test]
    fn non_ir_success_before_the_trace_returns_expected_continuation_error() {
        let opts = SmtpAuthAnonymousOptions {
            initial_request: false,
            ..Default::default()
        };
        let steps = [Write(b"AUTH ANONYMOUS\r\n"), Read(b"235 OK\r\n")];
        let err = run(TRACE, &opts, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthAnonymousError::ExpectedContinuationRequest),
            "{err:?}"
        );
    }
}

mod auth_login {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp, rfc4954::auth_data::SmtpAuthChallengeError,
        rfc5321::ehlo_domain::SmtpEhloDomain, sasl::auth_login::*, send::SmtpCommandSendError,
    };
    use secrecy::SecretString;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    const AUTH: &[u8] = b"AUTH LOGIN\r\n";
    const USERNAME_PROMPT: &[u8] = b"334 VXNlcm5hbWU6\r\n";
    const USERNAME: &[u8] = b"YWxpY2U=\r\n";
    const PASSWORD_PROMPT: &[u8] = b"334 UGFzc3dvcmQ6\r\n";
    const PASSWORD: &[u8] = b"c2VjcmV0\r\n";

    fn run(opts: &SmtpAuthLoginOptions, steps: &[Step<'_>]) -> Result<(), SmtpAuthLoginError> {
        let password = SecretString::from("secret".to_string());
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        script(
            smtp_auth_login(io, HANDLE, "alice", &password, &domain, opts),
            steps,
        )
    }

    #[test]
    fn success_does_not_send_ehlo_by_default() {
        let steps = [
            Write(AUTH),
            Read(USERNAME_PROMPT),
            Write(USERNAME),
            Read(PASSWORD_PROMPT),
            Write(PASSWORD),
            Read(b"235 OK\r\n"),
        ];

        run(&SmtpAuthLoginOptions::default(), &steps).unwrap();
    }

    #[test]
    fn success_with_ehlo_returns_ok() {
        let opts = SmtpAuthLoginOptions {
            initial_request: false,
            ensure_capabilities: true,
        };

        let steps = [
            Write(AUTH),
            Read(USERNAME_PROMPT),
            Write(USERNAME),
            Read(PASSWORD_PROMPT),
            Write(PASSWORD),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(&opts, &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(AUTH),
            Read(USERNAME_PROMPT),
            Write(USERNAME),
            Read(PASSWORD_PROMPT),
            Write(PASSWORD),
            Read(b"535 bad credentials\r\n"),
        ];

        let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

        let SmtpAuthLoginError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthLoginError::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "bad credentials");
    }

    #[test]
    fn missing_first_challenge_returns_rejected_error() {
        let steps = [Write(AUTH), Read(b"504 AUTH LOGIN not enabled\r\n")];
        let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

        let SmtpAuthLoginError::Rejected { code, .. } = err else {
            panic!("expected SmtpAuthLoginError::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
    }

    /// The password was never asked: the server took a username alone.
    #[test]
    fn success_before_password_returns_expected_continuation_error() {
        let steps = [
            Write(AUTH),
            Read(USERNAME_PROMPT),
            Write(USERNAME),
            Read(b"235 OK\r\n"),
        ];

        let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

        let SmtpAuthLoginError::ExpectedContinuationRequest = err else {
            panic!("expected SmtpAuthLoginError::ExpectedContinuationRequest, got {err:?}");
        };
    }

    /// The last reply is the connection dying under the cancellation.
    #[test]
    fn invalid_challenge_is_cancelled_with_the_challenge_error() {
        for reply in [b"501 5.7.0 cancelled\r\n".as_slice(), b""] {
            let steps = [
                Write(AUTH),
                Read(USERNAME_PROMPT),
                Write(USERNAME),
                Read(b"334 not!base64\r\n"),
                Write(b"*\r\n"),
                Read(reply),
            ];

            let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

            let SmtpAuthLoginError::Challenge(SmtpAuthChallengeError::Base64) = err else {
                panic!("expected SmtpAuthLoginError::Challenge, got {err:?}");
            };
        }
    }

    #[test]
    fn third_prompt_is_cancelled_with_a_rejection() {
        let steps = [
            Write(AUTH),
            Read(USERNAME_PROMPT),
            Write(USERNAME),
            Read(PASSWORD_PROMPT),
            Write(PASSWORD),
            Read(b"334 T1RQOg==\r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

        let SmtpAuthLoginError::Rejected { code, .. } = err else {
            panic!("expected SmtpAuthLoginError::Rejected, got {err:?}");
        };
        assert_eq!(code, 334);
    }

    /// A cancellation never answered puts the stream out of step.
    ///
    /// The exchange fails with the failure of the cancellation.
    #[test]
    fn third_prompt_cancelled_without_a_reply_returns_send_error() {
        let steps = [
            Write(AUTH),
            Read(USERNAME_PROMPT),
            Write(USERNAME),
            Read(PASSWORD_PROMPT),
            Write(PASSWORD),
            Read(b"334 T1RQOg==\r\n"),
            Write(b"*\r\n"),
            Read(b""),
        ];

        let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

        let SmtpAuthLoginError::Send(SmtpCommandSendError::Eof) = err else {
            panic!("expected SmtpAuthLoginError::Send(Eof), got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(AUTH), Read(b"")];
        let err = run(&SmtpAuthLoginOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthLoginError::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod auth_plain {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_sasl::rfc4616::plain::SaslPlainError;
    use io_smtp::{
        coroutine::Smtp, rfc4954::auth_data::SmtpAuthChallengeError,
        rfc5321::ehlo_domain::SmtpEhloDomain, sasl::auth_plain::*, send::SmtpCommandSendError,
    };
    use secrecy::SecretString;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    const IR: &[u8] = b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n";
    const NON_IR: &[u8] = b"AUTH PLAIN\r\n";
    const CREDS: &[u8] = b"AGFsaWNlAHNlY3JldA==\r\n";

    const NON_IR_OPTS: SmtpAuthPlainOptions = SmtpAuthPlainOptions {
        initial_request: false,
        ensure_capabilities: false,
    };

    fn domain() -> SmtpEhloDomain<'static> {
        SmtpEhloDomain::try_from("example.com").unwrap()
    }

    fn password() -> SecretString {
        SecretString::from("secret".to_string())
    }

    fn run(
        password: &SecretString,
        opts: &SmtpAuthPlainOptions,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthPlainError> {
        let io = Io::<Smtp>::new();
        let domain = domain();
        let auth = smtp_auth_plain(io, HANDLE, None, "alice", password, &domain, opts);
        script(auth, steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let steps = [Write(IR), Read(b"235 OK\r\n")];
        run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap();
    }

    /// SASLprep maps the soft hyphen U+00AD to nothing.
    #[test]
    fn ir_sends_the_prepared_password() {
        let password = SecretString::from("pa\u{ad}ss".to_string());
        let steps = [
            Write(b"AUTH PLAIN AGFsaWNlAHBhc3M=\r\n"),
            Read(b"235 OK\r\n"),
        ];
        run(&password, &SmtpAuthPlainOptions::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthPlainOptions {
            initial_request: true,
            ensure_capabilities: true,
        };

        let steps = [
            Write(IR),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250-server.example.com\r\n250 AUTH PLAIN\r\n"),
        ];

        run(&password(), &opts, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_credentials_returns_rejected_error() {
        let steps = [Write(IR), Read(b"535 wrong password\r\n")];
        let err = run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap_err();

        let SmtpAuthPlainError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthPlainError::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "wrong password");
    }

    /// PLAIN has nothing left to answer once its credentials went inline.
    ///
    /// The refusal is the mechanism's: this crate cannot know how many
    /// messages a mechanism exchanges. The last reply is the connection dying.
    #[test]
    fn ir_extra_challenge_is_cancelled_with_the_mechanism_error() {
        for reply in [b"501 5.7.0 cancelled\r\n".as_slice(), b"235 ok\r\n", b""] {
            let steps = [Write(IR), Read(b"334 \r\n"), Write(b"*\r\n"), Read(reply)];
            let err = run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap_err();

            let SmtpAuthPlainError::Mechanism(SaslPlainError::UnexpectedChallenge) = err else {
                panic!("expected SmtpAuthPlainError::Mechanism, got {err:?}");
            };
        }
    }

    #[test]
    fn non_ir_invalid_challenge_is_cancelled_with_the_challenge_error() {
        let steps = [
            Write(NON_IR),
            Read(b"334 \r\n"),
            Write(CREDS),
            Read(b"334 not!base64\r\n"),
            Write(b"*\r\n"),
            Read(b"501 cancelled\r\n"),
        ];

        let err = run(&password(), &NON_IR_OPTS, &steps).unwrap_err();

        let SmtpAuthPlainError::Challenge(SmtpAuthChallengeError::Base64) = err else {
            panic!("expected SmtpAuthPlainError::Challenge, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(NON_IR),
            Read(b"334 \r\n"),
            Write(CREDS),
            Read(b"235 OK\r\n"),
        ];

        run(&password(), &NON_IR_OPTS, &steps).unwrap();
    }

    /// Nothing was inlined: a success here accepts what was never asked.
    #[test]
    fn non_ir_success_before_credentials_returns_expected_continuation_error() {
        let steps = [Write(NON_IR), Read(b"235 OK\r\n")];
        let err = run(&password(), &NON_IR_OPTS, &steps).unwrap_err();

        let SmtpAuthPlainError::ExpectedContinuationRequest = err else {
            panic!("expected SmtpAuthPlainError::ExpectedContinuationRequest, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(IR), Read(b"")];
        let err = run(&password(), &SmtpAuthPlainOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthPlainError::Send(SmtpCommandSendError::Eof)
        ));
    }
}

mod auth_xoauth2 {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp, rfc4954::auth_data::SmtpAuthChallengeError,
        rfc5321::ehlo_domain::SmtpEhloDomain, sasl::auth_xoauth2::*, send::SmtpCommandSendError,
    };
    use secrecy::SecretString;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    /// `user=alice@example.com^Aauth=Bearer ya29.tokenvalue^A^A` in base64.
    const IR: &[u8] = b"AUTH XOAUTH2 \
        dXNlcj1hbGljZUBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnRva2VudmFsdWUBAQ==\r\n";

    fn run(opts: &SmtpAuthXoauth2Options, steps: &[Step<'_>]) -> Result<(), SmtpAuthXoauth2Error> {
        let token = SecretString::from("ya29.tokenvalue".to_string());
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        let auth = smtp_auth_xoauth2(io, HANDLE, "alice@example.com", &token, &domain, opts);
        script(auth, steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let steps = [Write(IR), Read(b"235 OK\r\n")];
        run(&SmtpAuthXoauth2Options::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthXoauth2Options {
            initial_request: true,
            ensure_capabilities: true,
        };

        let steps = [
            Write(IR),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(&opts, &steps).unwrap();
    }

    /// The mechanism acknowledges the JSON, returned once the exchange ends.
    #[test]
    fn error_detail_returns_rejected_with_error() {
        let steps = [
            Write(IR),
            Read(b"334 eyJzdGF0dXMiOiI0MDEifQ==\r\n"),
            Write(b"\r\n"),
            Read(b"535 authentication failed\r\n"),
        ];

        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        let SmtpAuthXoauth2Error::RejectedWithError { code, message, err } = err else {
            panic!("expected SmtpAuthXoauth2Error::RejectedWithError, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "authentication failed");
        assert_eq!(err, r#"{"status":"401"}"#);
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(IR), Read(b"504 mechanism disabled\r\n")];
        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        let SmtpAuthXoauth2Error::Rejected { code, message } = err else {
            panic!("expected SmtpAuthXoauth2Error::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
        assert_eq!(message, "mechanism disabled");
    }

    #[test]
    fn invalid_challenge_is_cancelled_with_the_challenge_error() {
        let steps = [
            Write(IR),
            Read(b"334 not!base64\r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        let SmtpAuthXoauth2Error::Challenge(SmtpAuthChallengeError::Base64) = err else {
            panic!("expected SmtpAuthXoauth2Error::Challenge, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(IR), Read(b"")];
        let err = run(&SmtpAuthXoauth2Options::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthXoauth2Error::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// A success before the token was asked accepts what the server never saw.
    #[test]
    fn non_ir_success_before_the_token_returns_expected_continuation_error() {
        let opts = SmtpAuthXoauth2Options {
            initial_request: false,
            ..Default::default()
        };
        let steps = [Write(b"AUTH XOAUTH2\r\n"), Read(b"235 OK\r\n")];
        let err = run(&opts, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthXoauth2Error::ExpectedContinuationRequest),
            "{err:?}"
        );
    }
}

mod auth_oauthbearer {
    use alloc::{string::ToString, vec::Vec};

    use base64_codec::codec::Base64Codec;
    use io_free::io::Io;
    use io_smtp::{
        coroutine::Smtp, rfc4954::auth_data::SmtpAuthChallengeError,
        rfc5321::ehlo_domain::SmtpEhloDomain, rfc7628::auth_oauthbearer::*,
        send::SmtpCommandSendError,
    };
    use secrecy::SecretString;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    /// GS2 header, host, port and token pairs, each and all ended by `%x01`.
    const GS2: &str = "n,a=alice@example.com,\
        \x01host=smtp.example.com\x01port=587\x01auth=Bearer ya29.tokenvalue\x01\x01";

    fn ir() -> Vec<u8> {
        let mut line = b"AUTH OAUTHBEARER ".to_vec();
        Base64Codec::default().encode_vec(GS2.as_bytes(), &mut line);
        line.extend_from_slice(b"\r\n");
        line
    }

    fn run(
        opts: &SmtpAuthOauthbearerOptions,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthOauthbearerError> {
        let token = SecretString::from("ya29.tokenvalue".to_string());
        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        let username = "alice@example.com";
        let host = "smtp.example.com";
        let auth = smtp_auth_oauthbearer(io, HANDLE, username, host, 587, &token, &domain, opts);
        script(auth, steps)
    }

    #[test]
    fn ir_success_does_not_send_ehlo_by_default() {
        let ir = ir();
        let steps = [Write(&ir), Read(b"235 OK\r\n")];
        run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap();
    }

    #[test]
    fn ir_success_with_ehlo_returns_ok() {
        let opts = SmtpAuthOauthbearerOptions {
            initial_request: true,
            ensure_capabilities: true,
        };

        let ir = ir();
        let steps = [
            Write(&ir),
            Read(b"235 OK\r\n"),
            Write(b"EHLO example.com\r\n"),
            Read(b"250 server.example.com\r\n"),
        ];

        run(&opts, &steps).unwrap();
    }

    #[test]
    fn ir_sends_the_gs2_header_with_host_and_port() {
        assert!(GS2.starts_with("n,a=alice@example.com,"));
        assert!(GS2.contains("host=smtp.example.com"));
        assert!(GS2.contains("port=587"));

        let ir = ir();
        let steps = [Write(&ir), Read(b"235 OK\r\n")];
        run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap();
    }

    /// The mechanism acknowledges the JSON, returned once the exchange ends.
    ///
    /// The acknowledgement is the single `%x01` of RFC 7628 §3.2.3, in base64.
    #[test]
    fn error_detail_returns_rejected_with_error() {
        let ir = ir();
        let steps = [
            Write(&ir),
            Read(b"334 eyJzdGF0dXMiOiI0MDEifQ==\r\n"),
            Write(b"AQ==\r\n"),
            Read(b"535 authentication failed\r\n"),
        ];

        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        let SmtpAuthOauthbearerError::RejectedWithError { code, message, err } = err else {
            panic!("expected SmtpAuthOauthbearerError::RejectedWithError, got {err:?}");
        };
        assert_eq!(code, 535);
        assert_eq!(message, "authentication failed");
        assert_eq!(err, r#"{"status":"401"}"#);
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let ir = ir();
        let steps = [Write(&ir), Read(b"504 mechanism disabled\r\n")];
        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        let SmtpAuthOauthbearerError::Rejected { code, message } = err else {
            panic!("expected SmtpAuthOauthbearerError::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
        assert_eq!(message, "mechanism disabled");
    }

    #[test]
    fn invalid_challenge_is_cancelled_with_the_challenge_error() {
        let ir = ir();
        let steps = [
            Write(&ir),
            Read(b"334 not!base64\r\n"),
            Write(b"*\r\n"),
            Read(b"501 5.7.0 cancelled\r\n"),
        ];

        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        let SmtpAuthOauthbearerError::Challenge(SmtpAuthChallengeError::Base64) = err else {
            panic!("expected SmtpAuthOauthbearerError::Challenge, got {err:?}");
        };
    }

    #[test]
    fn eof_returns_eof_error() {
        let ir = ir();
        let steps = [Write(&ir), Read(b"")];
        let err = run(&SmtpAuthOauthbearerOptions::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthOauthbearerError::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// A success before the token was asked accepts what the server never saw.
    #[test]
    fn non_ir_success_before_the_token_returns_expected_continuation_error() {
        let opts = SmtpAuthOauthbearerOptions {
            initial_request: false,
            ..Default::default()
        };
        let steps = [Write(b"AUTH OAUTHBEARER\r\n"), Read(b"235 OK\r\n")];
        let err = run(&opts, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthOauthbearerError::ExpectedContinuationRequest),
            "{err:?}"
        );
    }
}

#[cfg(feature = "scram")]
mod auth_scram_sha_256 {
    use alloc::{format, string::ToString, vec, vec::Vec};

    use base64_codec::codec::Base64Codec;
    use hmac::{Hmac, KeyInit, Mac};
    use io_free::io::Io;
    use io_sasl::{
        rfc5801::SaslGs2ChannelBinding,
        rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    };
    use io_smtp::{
        coroutine::Smtp, rfc5321::ehlo_domain::SmtpEhloDomain, rfc7677::auth_scram_sha_256::*,
        send::SmtpCommandSendError,
    };
    use secrecy::SecretString;
    use sha2::{Digest, Sha256};

    use crate::scripted::{HANDLE, Step, Step::*, script};

    type HmacSha256 = Hmac<Sha256>;

    const NONCE: &[u8] = b"fyko+d2lbbFgONRv9qkxdawL";
    const CLIENT_FIRST: &str = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL";
    const SALT_B64: &str = "QSXCR+Q6sek8bf92";
    const ITERATIONS: u32 = 4096;

    /// The messages of an exchange the server completes, on the wire.
    struct Exchange {
        auth: Vec<u8>,
        challenge: Vec<u8>,
        client_final: Vec<u8>,
        server_final: String,
    }

    impl Exchange {
        fn new() -> Self {
            let server_first = server_first(CLIENT_FIRST);
            let client_final = client_final(CLIENT_FIRST, &server_first);
            let server_final = server_final(CLIENT_FIRST, &server_first, &client_final);

            Self {
                auth: auth_line(),
                challenge: format!("334 {}\r\n", encode(&server_first)).into_bytes(),
                client_final: format!("{}\r\n", encode(&client_final)).into_bytes(),
                server_final,
            }
        }

        /// The steps up to the client-final-message.
        fn steps(&self) -> Vec<Step<'_>> {
            let mut steps = vec![Write(&self.auth)];
            steps.extend(read(&self.challenge));
            steps.push(Write(&self.client_final));
            steps
        }
    }

    fn run(
        opts: &SmtpAuthScramSha256Options,
        steps: &[Step<'_>],
    ) -> Result<(), SmtpAuthScramSha256Error> {
        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: NONCE.to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let io = Io::<Smtp>::new();
        script(
            smtp_auth_scram_sha256(io, HANDLE, creds, &domain, opts),
            steps,
        )
    }

    #[test]
    fn capabilities_are_not_refreshed_by_default() {
        assert!(!SmtpAuthScramSha256Options::default().ensure_capabilities);
    }

    /// RFC 5802 reads an empty nonce as none, so the coroutine draws one
    /// from the host's random bytes before any write: 18 of them in base64,
    /// which the client-first-message carries.
    #[test]
    fn an_empty_nonce_is_drawn_from_the_host() {
        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: Vec::new(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let domain = SmtpEhloDomain::try_from("example.com").unwrap();
        let opts = SmtpAuthScramSha256Options::default();
        let io = Io::<Smtp>::new();
        let auth = smtp_auth_scram_sha256(io, HANDLE, creds, &domain, &opts);

        let command = format!(
            "AUTH SCRAM-SHA-256 {}\r\n",
            encode("n,,n=user,r=AAECAwQFBgcICQoLDA0ODxAR")
        );
        let steps = [Write(command.as_bytes()), Read(b"535 5.7.8 denied\r\n")];

        let err = script(auth, &steps).unwrap_err();
        assert!(
            matches!(err, SmtpAuthScramSha256Error::Rejected { code: 535, .. }),
            "{err:?}"
        );
    }

    /// The server proves itself in a last challenge, answered empty.
    ///
    /// The success reply follows, its text base64 or not.
    #[test]
    fn success_with_server_final_in_a_challenge_returns_ok() {
        let replies: [&[u8]; 3] = [
            b"235 2.7.0 Authentication successful\r\n",
            b"235 2.7.0 Accepted\r\n",
            b"235 Ok\r\n",
        ];

        for reply in replies {
            let ex = Exchange::new();
            let challenge = format!("334 {}\r\n", encode(&ex.server_final));

            let mut steps = ex.steps();
            steps.extend(read(challenge.as_bytes()));
            steps.push(Write(b"\r\n"));
            steps.push(Read(reply));

            run(&SmtpAuthScramSha256Options::default(), &steps).unwrap();
        }
    }

    /// RFC 4954 §4: the proof may sit in the success reply, after its status.
    #[test]
    fn success_with_server_final_in_the_success_reply_returns_ok() {
        let ex = Exchange::new();
        let reply = format!("235 2.7.0 {}\r\n", encode(&ex.server_final));

        let mut steps = ex.steps();
        steps.extend(read(reply.as_bytes()));

        run(&SmtpAuthScramSha256Options::default(), &steps).unwrap();
    }

    /// A success instead of the server-final-message leaves it unchecked.
    ///
    /// The mechanism refuses that: it never reads as a success.
    #[test]
    fn success_without_server_final_returns_mechanism_error() {
        let ex = Exchange::new();
        let mut steps = ex.steps();
        steps.push(Read(b"235 2.7.0 Authentication successful\r\n"));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureNotVerified) = err
        else {
            panic!("expected SmtpAuthScramSha256Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn forged_server_signature_returns_mechanism_error() {
        let ex = Exchange::new();
        let forged = format!("v={}", encode("not the signature"));
        let reply = format!("235 2.7.0 {}\r\n", encode(&forged));

        let mut steps = ex.steps();
        steps.extend(read(reply.as_bytes()));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureMismatch) = err
        else {
            panic!("expected SmtpAuthScramSha256Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn rejected_without_continuation_returns_rejected() {
        let auth = auth_line();
        let steps = [Write(&auth), Read(b"504 mechanism disabled\r\n")];
        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Rejected { code, .. } = err else {
            panic!("expected SmtpAuthScramSha256Error::Rejected, got {err:?}");
        };
        assert_eq!(code, 504);
    }

    /// The last reply is the connection dying under the cancellation.
    #[test]
    fn invalid_server_first_is_cancelled_with_the_mechanism_error() {
        for reply in [b"501 5.7.0 cancelled\r\n".as_slice(), b""] {
            let auth = auth_line();
            let steps = [
                Write(&auth),
                Read(b"334 Zm9v\r\n"),
                Write(b"*\r\n"),
                Read(reply),
            ];

            let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();
            assert!(matches!(err, SmtpAuthScramSha256Error::Mechanism(_)));
        }
    }

    /// Deriving for a count of [`u32::MAX`] would take hours.
    #[test]
    fn iteration_count_above_the_ceiling_is_cancelled_without_deriving() {
        let opts = SmtpAuthScramSha256Options {
            scram: SaslScramOptions {
                min_iterations: None,
                max_iterations: Some(100_000),
            },
            ..Default::default()
        };

        let client_nonce = CLIENT_FIRST.rsplit_once("r=").expect("r=").1;
        let count = u32::MAX;
        let server_first = format!("r={client_nonce}ServerExtra,s={SALT_B64},i={count}");
        let challenge = format!("334 {}\r\n", encode(&server_first));
        let auth = auth_line();

        let mut steps = vec![Write(&auth)];
        steps.extend(read(challenge.as_bytes()));
        steps.push(Write(b"*\r\n"));
        steps.push(Read(b"501 5.7.0 cancelled\r\n"));

        let err = run(&opts, &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::IterationCountTooHigh {
            count: u32::MAX,
            max: 100_000,
        }) = err
        else {
            panic!("expected IterationCountTooHigh, got {err:?}");
        };
    }

    #[test]
    fn forged_server_final_in_a_challenge_is_cancelled() {
        let ex = Exchange::new();
        let forged = format!("v={}", encode("not the signature"));
        let challenge = format!("334 {}\r\n", encode(&forged));

        let mut steps = ex.steps();
        steps.extend(read(challenge.as_bytes()));
        steps.push(Write(b"*\r\n"));
        steps.push(Read(b"501 5.7.0 cancelled\r\n"));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureMismatch) = err
        else {
            panic!("expected SmtpAuthScramSha256Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn final_rejection_returns_rejected() {
        let ex = Exchange::new();
        let mut steps = ex.steps();
        steps.push(Read(b"535 authentication failed\r\n"));

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        let SmtpAuthScramSha256Error::Rejected { code, .. } = err else {
            panic!("expected SmtpAuthScramSha256Error::Rejected, got {err:?}");
        };
        assert_eq!(code, 535);
    }

    #[test]
    fn eof_returns_eof_error() {
        let auth = auth_line();
        let steps = [Write(&auth), Read(b"")];
        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            SmtpAuthScramSha256Error::Send(SmtpCommandSendError::Eof)
        ));
    }

    /// Splits a reply in reads the scripted host's buffer can hold.
    fn read(bytes: &[u8]) -> impl Iterator<Item = Step<'_>> {
        bytes.chunks(64).map(Read)
    }

    /// The AUTH command carrying the client-first-message.
    fn auth_line() -> Vec<u8> {
        format!("AUTH SCRAM-SHA-256 {}\r\n", encode(CLIENT_FIRST)).into_bytes()
    }

    fn server_first(client_first: &str) -> String {
        let client_nonce = client_first
            .rsplit_once("r=")
            .expect("client-first has r=")
            .1;

        format!("r={client_nonce}ServerExtra,s={SALT_B64},i={ITERATIONS}")
    }

    /// ClientProof = ClientKey XOR HMAC(H(ClientKey), AuthMessage).
    ///
    /// ClientKey = HMAC(SaltedPassword, "Client Key").
    fn client_final(client_first: &str, server_first: &str) -> String {
        let nonce = server_first
            .strip_prefix("r=")
            .and_then(|rest| rest.split(',').next())
            .expect("server-first has r=");
        let client_final_without_proof = format!("c=biws,r={nonce}");
        let auth_message = auth_message(client_first, server_first, &client_final_without_proof);

        let client_key = hmac(&salted_password(), b"Client Key");
        let stored_key = Sha256::digest(&client_key);
        let client_signature = hmac(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(&client_signature)
            .map(|(key, sig)| key ^ sig)
            .collect();

        format!("{client_final_without_proof},p={}", encode(proof))
    }

    /// ServerSignature = HMAC(ServerKey, AuthMessage).
    ///
    /// ServerKey = HMAC(SaltedPassword, "Server Key").
    fn server_final(client_first: &str, server_first: &str, client_final: &str) -> String {
        let client_final_without_proof = client_final
            .rsplit_once(",p=")
            .expect("client-final has p=")
            .0;
        let auth_message = auth_message(client_first, server_first, client_final_without_proof);

        let server_key = hmac(&salted_password(), b"Server Key");
        let server_signature = hmac(&server_key, auth_message.as_bytes());

        format!("v={}", encode(server_signature))
    }

    fn auth_message(
        client_first: &str,
        server_first: &str,
        client_final_without_proof: &str,
    ) -> String {
        let client_first_bare = client_first.strip_prefix("n,,").expect("gs2 header");
        format!("{client_first_bare},{server_first},{client_final_without_proof}")
    }

    /// SaltedPassword = PBKDF2(SHA-256, password, salt, iterations).
    fn salted_password() -> [u8; 32] {
        let salt = decode(SALT_B64);
        let mut salted_password = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"pencil", &salt, ITERATIONS, &mut salted_password);
        salted_password
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(key).expect("any key length");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    fn encode(bytes: impl AsRef<[u8]>) -> String {
        let mut encoded = Vec::new();
        Base64Codec::default().encode_vec(bytes.as_ref(), &mut encoded);
        String::from_utf8(encoded).expect("ascii base64")
    }

    fn decode(text: &str) -> Vec<u8> {
        let mut decoded = Vec::new();
        assert!(Base64Codec::default().decode_vec(text.as_bytes(), &mut decoded));
        decoded
    }

    /// A 235 to the client-first-message proves nothing.
    ///
    /// The mechanism refuses it as unverified, not as a plain rejection.
    #[test]
    fn success_to_the_client_first_returns_mechanism_error() {
        let ex = Exchange::new();
        let steps = [
            Write(&ex.auth),
            Read(b"235 2.7.0 Authentication successful\r\n"),
        ];

        let err = run(&SmtpAuthScramSha256Options::default(), &steps).unwrap_err();
        assert!(
            matches!(
                err,
                SmtpAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureNotVerified)
            ),
            "{err:?}"
        );
    }
}
