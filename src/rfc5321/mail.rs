//! # SMTP MAIL FROM (RFC 5321 §4.1.1.2)
//!
//! Opens a mail transaction.
//!
//! ## Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_smtp::{
//!     coroutine::{Smtp, SmtpOutput, SmtpYield},
//!     rfc5321::{path::SmtpReversePath, mail::smtp_mail},
//! };
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! // A connected stream, TLS done, EHLO done
//! let mut stream = TcpStream::connect("localhost:25").unwrap();
//!
//! let reverse_path = SmtpReversePath::Null;
//! let coroutine = pin!(smtp_mail(Io::<Smtp>::new(), Handle(0), &reverse_path, &[]));
//! let buffer = ReadBuffer::new(4096, 128 * 1024);
//! let mut pump = Pump::<Smtp, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request: ask, mut answer } => {
//!             match ask {
//!                 SmtpYield::Net(NetYield::Write(params)) => {
//!                     stream.write_all(&params.bytes).unwrap();
//!                     answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
//!                 }
//!                 SmtpYield::Net(NetYield::Read(params)) => {
//!                     let spare = answer.spare(params.handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(params.handle, n);
//!                 }
//!                 _ => unreachable!("MAIL FROM only reads and writes"),
//!             }
//!         }
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::SmtpIo,
    rfc5321::{parameter::SmtpParameter, path::SmtpReversePath, reply_code::SmtpReplyCode},
    send::{SmtpCommandError, smtp_command_reply, smtp_command_send},
};

/// The MAIL FROM command (RFC 5321 §4.1.1.2).
pub struct SmtpMailCommand<'a> {
    /// The sender's reverse path (may be the null path `<>`).
    pub reverse_path: SmtpReversePath<'a>,
    /// Optional ESMTP parameters (e.g. `SIZE=`, `BODY=`).
    pub parameters: Vec<SmtpParameter<'a>>,
}

impl<'a> From<SmtpMailCommand<'a>> for Vec<u8> {
    fn from(cmd: SmtpMailCommand<'a>) -> Vec<u8> {
        let mut buf = String::from("MAIL FROM:");
        buf.push_str(&cmd.reverse_path.to_string());
        for p in cmd.parameters {
            buf.push(' ');
            buf.push_str(&p.to_string());
        }
        buf.push_str("\r\n");
        buf.into_bytes()
    }
}

/// Sends `MAIL FROM:<reverse-path>` and its ESMTP parameters, if any.
pub async fn smtp_mail<V: SmtpIo>(
    io: Io<V>,
    handle: Handle,
    reverse_path: &SmtpReversePath<'_>,
    parameters: &[SmtpParameter<'_>],
) -> Result<(), SmtpCommandError> {
    let command: Vec<u8> = SmtpMailCommand {
        reverse_path: reverse_path.clone(),
        parameters: parameters.to_vec(),
    }
    .into();

    let reply = smtp_command_send(io, handle, command).await;
    smtp_command_reply("MAIL FROM", reply, &[SmtpReplyCode::OK])?;

    debug!("mail from accepted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec, vec::Vec};

    use crate::{
        rfc4954::auth::{SmtpAuthCommand, SmtpAuthMechanism},
        rfc5321::{
            address_literal::SmtpAddressLiteral,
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
    fn mail_from_envid_space() {
        let envid = SmtpParameter::envid("a SMTPUTF8").unwrap();
        let wire = mail(SmtpReversePath::Null, vec![envid]);

        assert_eq!(wire, b"MAIL FROM:<> ENVID=a+20SMTPUTF8\r\n");
    }

    /// Every ASCII character in every argument: refused, or a one-line command.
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
}
