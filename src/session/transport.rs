//! # SMTP session transport
//!
//! [`SmtpSessionTransport`], where and how a session connects, with the
//! scheme table that reads it out of an SMTP URL and the defaults of each
//! scheme.

#[cfg(feature = "url")]
use alloc::{format, string::ToString};
use alloc::{string::String, vec, vec::Vec};

#[cfg(feature = "url")]
use url::{Host, Url};

#[cfg(feature = "url")]
use crate::session::error::SmtpSessionOpenError;

/// Where and how the connection is opened.
///
/// The scheme table that maps an SMTP URL onto one of these variants is
/// protocol knowledge, so it lives here rather than in the transport
/// layer; see [`SmtpSessionTransport::from_url`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmtpSessionTransport {
    /// Plain TCP, the `smtp://` scheme. Pair it with the `starttls` of
    /// [`SmtpSessionOpenOptions`] to reach a TLS session.
    ///
    /// [`SmtpSessionOpenOptions`]: crate::session::SmtpSessionOpenOptions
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
    /// A local unix domain socket, the `unix://` scheme, typically a
    /// pre-authenticated socket proxy such as sirup.
    Unix(String),
}

#[cfg(feature = "url")]
impl SmtpSessionTransport {
    /// Reads the transport out of an SMTP URL.
    ///
    /// `smtp://` is plain TCP on port 25, `smtps://` is implicit TLS on
    /// port 465 and `unix://` is a local socket path; an explicit port
    /// in the URL wins over the default.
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

/// The scheme, host and port of `url`, all an error shows of it: its
/// userinfo, path and query may hold credentials.
///
/// A URL with no host shows its scheme only when it is an SMTP scheme: a
/// value written without one, `alice:secret@host`, parses with the
/// username as its scheme.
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
