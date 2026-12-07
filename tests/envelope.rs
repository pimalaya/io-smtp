//! Tests for the command arguments the caller gives: whatever the
//! string, a command stays one line. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

use io_smtp::{
    rfc4954::auth::{SmtpAuthCommand, SmtpAuthMechanism},
    rfc5321::{
        address_literal::{SmtpAddressLiteral, SmtpGeneralAddressLiteral},
        domain::SmtpDomain,
        ehlo::SmtpEhloCommand,
        ehlo_domain::SmtpEhloDomain,
        helo::SmtpHeloCommand,
        local_part::SmtpLocalPart,
        mail::SmtpMailCommand,
        mailbox::SmtpMailbox,
        noop::SmtpNoopCommand,
        parameter::SmtpParameter,
        path::{SmtpForwardPath, SmtpReversePath},
        rcpt::SmtpRcptCommand,
        string::SmtpString,
        syntax_error::SmtpSyntaxError,
    },
};

fn mail(reverse_path: SmtpReversePath<'_>, parameters: Vec<SmtpParameter<'_>>) -> Vec<u8> {
    let command = SmtpMailCommand {
        reverse_path,
        parameters,
    };

    command.into()
}

fn rcpt(mailbox: SmtpMailbox<'_>, parameters: Vec<SmtpParameter<'_>>) -> Vec<u8> {
    let command = SmtpRcptCommand {
        forward_path: SmtpForwardPath(mailbox),
        parameters,
    };

    command.into()
}

#[test]
fn mail_from_local_part_crlf() {
    let local_part = "a@x>\r\nRCPT TO:<eve@evil.example>\r\nNOOP <a";
    let err = SmtpLocalPart::try_from(local_part).unwrap_err();
    assert_eq!(err, SmtpSyntaxError::LocalPart);

    let mailbox = "a@x>\r\nRCPT TO:<eve@evil.example>\r\nNOOP <a@example.com";
    assert!(SmtpMailbox::try_from(mailbox).is_err());
}

#[test]
fn rcpt_to_domain_crlf() {
    let err = SmtpDomain::try_from("x>\r\nRCPT TO:<eve@evil.example").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::Domain);
}

#[test]
fn mail_from_parameter_value_crlf() {
    let value = "1\r\nRCPT TO:<eve@evil.example>";
    let err = SmtpParameter::new("SIZE", Some(value)).unwrap_err();
    assert_eq!(err, SmtpSyntaxError::ParameterValue);
}

#[test]
fn mail_from_envid_space() {
    let envid = SmtpParameter::envid("a SMTPUTF8").unwrap();
    let wire = mail(SmtpReversePath::Null, vec![envid]);

    assert_eq!(wire, b"MAIL FROM:<> ENVID=a+20SMTPUTF8\r\n");
}

#[test]
fn rcpt_to_orcpt_plus() {
    let mailbox = SmtpMailbox::try_from("a@x").unwrap();
    let orcpt = SmtpParameter::orcpt_rfc822("a+b@x").unwrap();
    let wire = rcpt(mailbox, vec![orcpt]);

    assert_eq!(wire, b"RCPT TO:<a@x> ORCPT=rfc822;a+2Bb@x\r\n");
}

#[test]
fn ehlo_address_literal_crlf() {
    let err = SmtpGeneralAddressLiteral::new("tag", "x]\r\nMAIL FROM:<>").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::AddressLiteral);

    let err = SmtpEhloDomain::try_from("[tag:x]\r\nMAIL FROM:<>]").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::AddressLiteral);
}

#[test]
fn helo_domain_crlf() {
    let err = SmtpDomain::try_from("x\r\nMAIL FROM:<>").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::Domain);
}

#[test]
fn rcpt_to_local_part_space() {
    let err = SmtpMailbox::try_from("john doe@x").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::LocalPart);

    let mailbox = SmtpMailbox {
        local_part: SmtpLocalPart::quote("john doe").unwrap(),
        domain: SmtpEhloDomain::try_from("x").unwrap(),
    };

    assert_eq!(rcpt(mailbox, Vec::new()), b"RCPT TO:<\"john doe\"@x>\r\n");
}

#[test]
fn noop_string_crlf() {
    let err = SmtpString::try_from("x\r\nMAIL FROM:<>").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::String);

    let string = SmtpString::try_from("\"still here\"").unwrap();
    let wire: Vec<u8> = SmtpNoopCommand {
        string: Some(string),
    }
    .into();

    assert_eq!(wire, b"NOOP \"still here\"\r\n");
}

#[test]
fn auth_mechanism_crlf() {
    let err = SmtpAuthMechanism::try_from("PLAIN\r\nMAIL FROM:<>").unwrap_err();
    assert_eq!(err, SmtpSyntaxError::AuthMechanism);
}

/// Every ASCII character, put inside every argument: the constructor
/// refuses it or the command it serialises to is one line.
#[test]
fn accepted_arguments_serialise_to_one_line() {
    let one_line = |wire: Vec<u8>| {
        let (line, crlf) = wire.split_at(wire.len() - 2);
        crlf == b"\r\n" && !line.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
    };

    let x = || SmtpEhloDomain::try_from("x").unwrap();

    for c in (0..=0x7fu8).map(char::from) {
        let s = format!("a{c}b");
        let quoted = format!("\"a{c}b\"");
        let literal = format!("[tag:a{c}b]");

        let local_parts = [
            SmtpLocalPart::try_from(s.as_str()),
            SmtpLocalPart::try_from(quoted.as_str()),
            SmtpLocalPart::quote(&s),
        ];

        for local_part in local_parts.into_iter().flatten() {
            let domain = x();
            let wire = rcpt(SmtpMailbox { local_part, domain }, Vec::new());
            assert!(one_line(wire), "local part with {c:?}");
        }

        for address in [format!("{s}@x"), format!("x@{s}"), format!("x@{literal}")] {
            if let Ok(mailbox) = SmtpMailbox::try_from(address.as_str()) {
                let wire = mail(SmtpReversePath::SmtpMailbox(mailbox), Vec::new());
                assert!(one_line(wire), "mailbox with {c:?}");
            }
        }

        if let Ok(domain) = SmtpDomain::try_from(s.as_str()) {
            let wire: Vec<u8> = SmtpHeloCommand { domain }.into();
            assert!(one_line(wire), "domain with {c:?}");
        }

        if let Ok(literal) = SmtpAddressLiteral::try_from(literal.as_str()) {
            let domain = SmtpEhloDomain::SmtpAddressLiteral(literal);
            let wire: Vec<u8> = SmtpEhloCommand { domain }.into();
            assert!(one_line(wire), "address literal with {c:?}");
        }

        let parameters = [
            SmtpParameter::new(&s, None),
            SmtpParameter::new("K", Some(&s)),
            SmtpParameter::envid(&s),
            SmtpParameter::orcpt_rfc822(&s),
        ];

        for parameter in parameters.into_iter().flatten() {
            let wire = mail(SmtpReversePath::Null, vec![parameter]);
            assert!(one_line(wire.clone()), "parameter with {c:?}");

            let spaces = wire.iter().filter(|b| **b == b' ').count();
            assert_eq!(spaces, 2, "parameter with {c:?}");
        }

        let strings = [
            SmtpString::try_from(s.as_str()),
            SmtpString::try_from(quoted.as_str()),
        ];

        for string in strings.into_iter().flatten() {
            let string = Some(string);
            let wire: Vec<u8> = SmtpNoopCommand { string }.into();
            assert!(one_line(wire), "string with {c:?}");
        }

        let name = format!("A{c}B");

        if let Ok(mechanism) = SmtpAuthMechanism::try_from(name.as_str()) {
            let initial_response = None;
            let command = SmtpAuthCommand {
                mechanism,
                initial_response,
            };

            let wire: Vec<u8> = command.into();
            assert!(one_line(wire.clone()), "mechanism with {c:?}");

            let spaces = wire.iter().filter(|b| **b == b' ').count();
            assert_eq!(spaces, 1, "mechanism with {c:?}");
        }
    }
}

mod address_literal {
    use core::net::{Ipv4Addr, Ipv6Addr};

    use alloc::string::ToString;

    use io_smtp::rfc5321::{
        address_literal::{SmtpAddressLiteral, SmtpGeneralAddressLiteral},
        syntax_error::SmtpSyntaxError,
    };

    #[test]
    fn ipv4_is_parsed() {
        let literal = SmtpAddressLiteral::try_from("[192.0.2.1]").unwrap();
        assert_eq!(
            literal,
            SmtpAddressLiteral::Ipv4(Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    #[test]
    fn ipv6_is_parsed() {
        for s in ["[IPv6:2001:db8::1]", "[ipv6:2001:db8::1]"] {
            let literal = SmtpAddressLiteral::try_from(s).unwrap();
            let addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
            assert_eq!(literal, SmtpAddressLiteral::Ipv6(addr));
            assert_eq!(literal.to_string(), "[IPv6:2001:db8::1]");
        }
    }

    #[test]
    fn general_is_parsed() {
        let literal = SmtpAddressLiteral::try_from("[x-tag:a:b@c]").unwrap();
        let SmtpAddressLiteral::General(general) = &literal else {
            panic!("expected a general address literal, got {literal:?}");
        };

        assert_eq!(general.tag(), "x-tag");
        assert_eq!(general.content(), "a:b@c");
        assert_eq!(literal.to_string(), "[x-tag:a:b@c]");
    }

    #[test]
    fn other_strings_are_refused() {
        let cases = [
            "",
            "[]",
            "192.0.2.1",
            "[192.0.2.1",
            "[192.0.2]",
            "[192.0.2.256]",
            "[192.0.2.1]\r\n",
            "[IPv6:]",
            "[IPv6:192.0.2.1]",
            "[IPv6:::1]\r\nNOOP]",
            "[tag:]",
            "[:x]",
            "[tag-:x]",
            "[t_g:x]",
            "[tag:a b]",
            "[tag:a]b]",
            "[tag:a[b]",
            "[tag:a\\b]",
            "[tag:a\r\nb]",
            "[tag:a\0b]",
            "[tag:é]",
        ];

        for s in cases {
            let err = SmtpAddressLiteral::try_from(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::AddressLiteral, "{s:?}");
        }
    }

    #[test]
    fn general_content_cannot_close_the_bracket() {
        let err = SmtpGeneralAddressLiteral::new("tag", "x]\r\nMAIL FROM:<>").unwrap_err();
        assert_eq!(err, SmtpSyntaxError::AddressLiteral);
    }
}

mod domain {
    use io_smtp::rfc5321::{domain::SmtpDomain, syntax_error::SmtpSyntaxError};

    #[test]
    fn domain_is_accepted() {
        for s in [
            "x",
            "example.com",
            "smtp-relay.example.com",
            "1.2",
            "bücher.example",
        ] {
            assert_eq!(SmtpDomain::try_from(s).unwrap().as_ref(), s);
        }
    }

    #[test]
    fn other_strings_are_refused() {
        let cases = [
            "",
            ".",
            "example.com.",
            ".example.com",
            "a..b",
            "-a.example",
            "a-.example",
            "a_b.example",
            "a b",
            "a>b",
            "[192.0.2.1]",
            "a\r\nb",
            "a\nb",
            "a\0b",
        ];

        for s in cases {
            let err = SmtpDomain::try_from(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::Domain, "{s:?}");
        }
    }
}

mod local_part {
    use alloc::string::ToString;

    use io_smtp::rfc5321::{local_part::SmtpLocalPart, syntax_error::SmtpSyntaxError};

    #[test]
    fn dot_string_is_accepted() {
        for s in ["a", "john.doe", "a+b", "!#$%&'*+-/=?^_`{|}~", "jörg"] {
            assert_eq!(SmtpLocalPart::try_from(s).unwrap().as_ref(), s);
        }
    }

    #[test]
    fn quoted_string_is_accepted() {
        for s in [r#""""#, r#""john doe""#, r#""a@b>""#, r#""a\"b\\c""#] {
            assert_eq!(SmtpLocalPart::try_from(s).unwrap().as_ref(), s);
        }
    }

    #[test]
    fn neither_production_is_refused() {
        let cases = [
            "",
            ".a",
            "a.",
            "a..b",
            "john doe",
            "a@b",
            "a<b",
            "a>b",
            "a\rb",
            "a\nb",
            "a\0b",
            r#"""#,
            r#""a"#,
            r#""a"b"#,
            r#""a\""#,
            "\"a\rb\"",
            "\"a\nb\"",
            "\"a\\\nb\"",
            "\"a\\é\"",
            "\"a\tb\"",
            "\"a\x7fb\"",
        ];

        for s in cases {
            let err = SmtpLocalPart::try_from(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::LocalPart, "{s:?}");
        }
    }

    #[test]
    fn quote_keeps_a_dot_string() {
        let local_part = SmtpLocalPart::quote("john.doe").unwrap();
        assert_eq!(local_part.as_ref(), "john.doe");
    }

    #[test]
    fn quote_wraps_and_escapes() {
        let cases = [
            ("", r#""""#),
            ("john doe", r#""john doe""#),
            ("a@b>", r#""a@b>""#),
            (r#"a"b\c"#, r#""a\"b\\c""#),
            (r#""a""#, r#""\"a\"""#),
            ("jörg müller", r#""jörg müller""#),
        ];

        for (content, wire) in cases {
            let local_part = SmtpLocalPart::quote(content).unwrap();
            assert_eq!(local_part.to_string(), wire);
            assert_eq!(SmtpLocalPart::try_from(wire).unwrap(), local_part);
        }
    }

    #[test]
    fn quote_refuses_control_characters() {
        for content in ["a\rb", "a\nb", "a\0b", "a\tb", "a\x7fb"] {
            let err = SmtpLocalPart::quote(content).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::LocalPart, "{content:?}");
        }
    }
}

mod mailbox {
    use alloc::string::ToString;

    use io_smtp::rfc5321::{
        ehlo_domain::SmtpEhloDomain, mailbox::SmtpMailbox, syntax_error::SmtpSyntaxError,
    };

    #[test]
    fn address_is_parsed() {
        let cases = [
            ("alice@example.org", "alice", "example.org"),
            ("john.doe+tag@example.org", "john.doe+tag", "example.org"),
            (r#""john doe"@example.org"#, r#""john doe""#, "example.org"),
            (r#""a@b"@example.org"#, r#""a@b""#, "example.org"),
            ("jörg@bücher.example", "jörg", "bücher.example"),
            ("a@[192.0.2.1]", "a", "[192.0.2.1]"),
            ("a@[tag:b@c]", "a", "[tag:b@c]"),
        ];

        for (address, local_part, domain) in cases {
            let mailbox = SmtpMailbox::try_from(address).unwrap();
            assert_eq!(mailbox.local_part.as_ref(), local_part);
            assert_eq!(mailbox.domain.to_string(), domain);
            assert_eq!(mailbox.to_string(), address);
        }
    }

    #[test]
    fn address_literal_is_told_from_a_domain() {
        let mailbox = SmtpMailbox::try_from("a@[IPv6:::1]").unwrap();
        assert!(matches!(
            mailbox.domain,
            SmtpEhloDomain::SmtpAddressLiteral(_)
        ));
    }

    #[test]
    fn other_strings_are_refused() {
        let cases = [
            ("", SmtpSyntaxError::LocalPart),
            ("@example.org", SmtpSyntaxError::LocalPart),
            ("john doe@example.org", SmtpSyntaxError::LocalPart),
            ("a@b@example.org", SmtpSyntaxError::Domain),
            ("a\r\n@example.org", SmtpSyntaxError::LocalPart),
            ("alice", SmtpSyntaxError::Mailbox),
            (r#""a@b""#, SmtpSyntaxError::Mailbox),
            ("a@", SmtpSyntaxError::Domain),
            ("a@example.org>", SmtpSyntaxError::Domain),
            ("<a@example.org>", SmtpSyntaxError::LocalPart),
            ("a@example.org\r\n", SmtpSyntaxError::Domain),
            ("a@x>\r\nRCPT TO:<eve@evil.example", SmtpSyntaxError::Domain),
            ("a@[192.0.2.1", SmtpSyntaxError::AddressLiteral),
        ];

        for (address, expected) in cases {
            let err = SmtpMailbox::try_from(address).unwrap_err();
            assert_eq!(err, expected, "{address:?}");
        }
    }
}

mod parameter {
    use alloc::string::ToString;

    use io_smtp::rfc5321::{parameter::SmtpParameter, syntax_error::SmtpSyntaxError};

    #[test]
    fn parameter_is_accepted() {
        let cases = [
            ("SMTPUTF8", None, "SMTPUTF8"),
            ("SIZE", Some("1024"), "SIZE=1024"),
            ("BODY", Some("8BITMIME"), "BODY=8BITMIME"),
            ("AUTH", Some("<>"), "AUTH=<>"),
            ("X-A1", Some("é"), "X-A1=é"),
        ];

        for (keyword, value, wire) in cases {
            let parameter = SmtpParameter::new(keyword, value).unwrap();
            assert_eq!(parameter.keyword(), keyword);
            assert_eq!(parameter.value(), value);
            assert_eq!(parameter.to_string(), wire);
        }
    }

    #[test]
    fn keyword_outside_the_production_is_refused() {
        for keyword in ["", "-A", "A=B", "A B", "A_B", "A\r\nB", "É"] {
            let err = SmtpParameter::new(keyword, None).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::ParameterKeyword, "{keyword:?}");
        }
    }

    #[test]
    fn value_outside_the_production_is_refused() {
        for value in ["", "a b", "a=b", "a\tb", "a\rb", "a\nb", "a\0b", "a\x7fb"] {
            let err = SmtpParameter::new("SIZE", Some(value)).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::ParameterValue, "{value:?}");
        }
    }
}

mod string {
    use io_smtp::rfc5321::{string::SmtpString, syntax_error::SmtpSyntaxError};

    #[test]
    fn atom_and_quoted_string_are_accepted() {
        for s in [
            "keep-alive",
            "a+b",
            r#""""#,
            r#""still here.""#,
            r#""a\"b""#,
        ] {
            assert_eq!(SmtpString::try_from(s).unwrap().as_ref(), s);
        }
    }

    #[test]
    fn other_strings_are_refused() {
        for s in [
            "",
            "a.b",
            "a b",
            "a\r\nb",
            "a\nb",
            "a\0b",
            r#""a"#,
            "\"a\r\nb\"",
        ] {
            let err = SmtpString::try_from(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::String, "{s:?}");
        }
    }
}

mod dsn_parameter {
    use alloc::string::ToString;

    use io_smtp::{
        rfc3461::parameter::xtext_decode,
        rfc5321::{parameter::SmtpParameter, syntax_error::SmtpSyntaxError},
    };

    #[test]
    fn envid_is_xtext_encoded() {
        let cases = [
            ("abc123", "ENVID=abc123"),
            ("a b", "ENVID=a+20b"),
            ("a+b=c", "ENVID=a+2Bb+3Dc"),
        ];

        for (id, wire) in cases {
            assert_eq!(SmtpParameter::envid(id).unwrap().to_string(), wire);
        }
    }

    #[test]
    fn orcpt_is_xtext_encoded() {
        let parameter = SmtpParameter::orcpt_rfc822("a+b@example.org").unwrap();
        assert_eq!(parameter.to_string(), "ORCPT=rfc822;a+2Bb@example.org");
    }

    #[test]
    fn xtext_is_decoded() {
        assert_eq!(xtext_decode("a+2Bb+3Dc+20d").as_deref(), Some("a+b=c d"));
        assert_eq!(xtext_decode("QQ314159").as_deref(), Some("QQ314159"));

        for s in ["a+2", "a+2b", "a=b", "a b", "+C3+28"] {
            assert_eq!(xtext_decode(s), None, "{s:?}");
        }
    }

    #[test]
    fn unprintable_value_is_refused() {
        for s in ["", "a\rb", "a\nb", "a\0b", "a\tb", "a\x7fb", "é"] {
            let err = SmtpParameter::envid(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::ParameterValue, "{s:?}");

            let err = SmtpParameter::orcpt_rfc822(s).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::ParameterValue, "{s:?}");
        }
    }
}

mod auth_mechanism {
    #[cfg(feature = "scram")]
    use io_smtp::rfc7677::auth_scram_sha_256::SCRAM_SHA_256;
    use io_smtp::{
        rfc4954::auth::SmtpAuthMechanism,
        rfc5321::syntax_error::SmtpSyntaxError,
        rfc7628::auth_oauthbearer::OAUTHBEARER,
        sasl::{
            auth_anonymous::ANONYMOUS, auth_login::LOGIN, auth_plain::PLAIN, auth_xoauth2::XOAUTH2,
        },
    };

    #[test]
    fn framed_mechanisms_are_accepted() {
        for name in [ANONYMOUS, LOGIN, PLAIN, OAUTHBEARER, XOAUTH2, "X_1-A"] {
            assert_eq!(SmtpAuthMechanism::try_from(name).unwrap().as_ref(), name);
        }

        #[cfg(feature = "scram")]
        assert!(SmtpAuthMechanism::try_from(SCRAM_SHA_256).is_ok());
    }

    #[test]
    fn other_strings_are_refused() {
        let cases = [
            "",
            "plain",
            "PLAIN ",
            "PLAIN =",
            "PLAIN\r\n",
            "PLAIN\r\nMAIL FROM:<>",
            "A\0B",
            "ABCDEFGHIJKLMNOPQRSTU",
        ];

        for name in cases {
            let err = SmtpAuthMechanism::try_from(name).unwrap_err();
            assert_eq!(err, SmtpSyntaxError::AuthMechanism, "{name:?}");
        }
    }
}
