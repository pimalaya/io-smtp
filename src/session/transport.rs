//! # SMTP session transport
//!
//! [`SmtpSessionTransport`], where and how a session connects, read out of an
//! SMTP URL by the scheme table, with the defaults of each scheme.

#[cfg(feature = "url")]
use alloc::{format, string::ToString};
use alloc::{string::String, vec, vec::Vec};

#[cfg(feature = "url")]
use url::{Host, Url};

#[cfg(feature = "url")]
use crate::session::error::SmtpSessionOpenError;

/// Where and how the connection is opened.
///
/// The scheme table ([`SmtpSessionTransport::from_url`]) is protocol
/// knowledge, so it lives here rather than in the transport layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmtpSessionTransport {
    /// Plain TCP, the `smtp://` scheme, upgraded by STARTTLS when asked.
    Tcp {
        /// The server host name.
        host: String,
        /// The server port, conventionally 25.
        port: u16,
    },
    /// Implicit TLS, the `smtps://` scheme.
    Tls {
        /// The server host name.
        host: String,
        /// The server port, conventionally 465.
        port: u16,
    },
    /// A unix socket, the `unix://` scheme, often a pre-authenticated proxy.
    Unix(String),
}

#[cfg(feature = "url")]
impl SmtpSessionTransport {
    /// Reads the transport out of an SMTP URL.
    ///
    /// `smtp://` is TCP on port 25, `smtps://` implicit TLS on 465, `unix://`
    /// a socket path; a port in the URL wins.
    pub fn from_url(url: &Url) -> Result<Self, SmtpSessionOpenError> {
        let scheme = url.scheme();

        if scheme.eq_ignore_ascii_case("unix") {
            return Ok(Self::Unix(String::from(url.path())));
        }

        // NOTE: host_str would keep the brackets of an IPv6 address
        let host = match url.host() {
            Some(Host::Domain(domain)) => String::from(domain),
            Some(Host::Ipv4(addr)) => addr.to_string(),
            Some(Host::Ipv6(addr)) => addr.to_string(),
            None => {
                let url = url_location(url);
                return Err(SmtpSessionOpenError::UrlMissingHost(url));
            }
        };

        let port = url.port().unwrap_or_else(|| default_port(scheme));

        if scheme.eq_ignore_ascii_case("smtp") {
            Ok(Self::Tcp { host, port })
        } else if scheme.eq_ignore_ascii_case("smtps") {
            Ok(Self::Tls { host, port })
        } else {
            let scheme = String::from(scheme);
            let url = url_location(url);
            Err(SmtpSessionOpenError::UrlUnsupportedScheme(url, scheme))
        }
    }
}

/// The scheme, host and port of `url`, all an error shows of it.
///
/// Its userinfo, path and query may hold credentials. Without a host, the
/// scheme shows only when SMTP's: `alice:secret@host` parses with the username
/// as its scheme.
#[cfg(feature = "url")]
fn url_location(url: &Url) -> String {
    let scheme = url.scheme();

    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
        (Some(host), None) => format!("{scheme}://{host}"),
        (None, _) if matches!(scheme, "smtp" | "smtps" | "unix") => format!("{scheme}:"),
        (None, _) => String::from("without a `scheme://`"),
    }
}

/// Default ALPN identifier for SMTP submission over TLS ([RFC 7595]).
///
/// [RFC 7595]: https://www.rfc-editor.org/rfc/rfc7595
pub fn default_alpn() -> Vec<String> {
    vec![String::from("smtp")]
}

/// Default SMTP port for `scheme`: 465 for `smtps`, 25 otherwise.
pub fn default_port(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("smtps") {
        465
    } else {
        25
    }
}
