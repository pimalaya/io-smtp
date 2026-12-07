//! # SMTP syntax error (RFC 5321 §4.1.2)
//!
//! What the validating constructors of the command arguments and reply
//! parts return when a value is not the production it should be.

use core::{error::Error, fmt};

/// Failure causes when validating a command argument or a reply part.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmtpSyntaxError {
    /// The string is neither a Dot-string nor a Quoted-string.
    LocalPart,
    /// The string is not a dotted sequence of sub-domains.
    Domain,
    /// The string is not a bracketed IPv4, IPv6 or general address.
    AddressLiteral,
    /// No at sign follows the local part.
    Mailbox,
    /// The string is not an esmtp-keyword.
    ParameterKeyword,
    /// The string is not an esmtp-value.
    ParameterValue,
    /// The string is neither an Atom nor a Quoted-string.
    String,
    /// The string is not a sasl-mech (RFC 4422 §3.1).
    AuthMechanism,
    /// The string is not an Atom.
    Atom,
    /// The string is not a textstring.
    Text,
    /// The number is not a Reply-code: three digits, the first 2 to 5.
    ReplyCode,
}

impl fmt::Display for SmtpSyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LocalPart => "Invalid SMTP local part",
            Self::Domain => "Invalid SMTP domain",
            Self::AddressLiteral => "Invalid SMTP address literal",
            Self::Mailbox => "Invalid SMTP mailbox: missing at sign",
            Self::ParameterKeyword => "Invalid ESMTP parameter keyword",
            Self::ParameterValue => "Invalid ESMTP parameter value",
            Self::String => "Invalid SMTP string",
            Self::AuthMechanism => "Invalid SASL mechanism name",
            Self::Atom => "Invalid SMTP atom",
            Self::Text => "Invalid SMTP reply text",
            Self::ReplyCode => "Invalid SMTP reply code",
        })
    }
}

impl Error for SmtpSyntaxError {}
