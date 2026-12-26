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

#[cfg(test)]
mod tests {
    #[cfg(feature = "url")]
    use alloc::{format, string::ToString};

    #[cfg(feature = "url")]
    use url::Url;

    #[cfg(feature = "url")]
    use crate::session::error::SmtpSessionOpenError;
    use crate::session::transport::*;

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

    /// A URL error shows scheme, host and port, never userinfo, path or query.
    ///
    /// Nor a username parsed as a scheme.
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

    /// The ALPN token of RFC 7595 and each scheme's default port, in any case.
    #[test]
    fn defaults_follow_the_scheme() {
        assert_eq!(default_alpn(), ["smtp"]);
        assert_eq!(default_port("smtps"), 465);
        assert_eq!(default_port("SMTPS"), 465);
        assert_eq!(default_port("smtp"), 25);
        assert_eq!(default_port("unix"), 25);
    }

    /// A URL without a host, or a non-SMTP scheme with IPv4 hosts, opens none.
    ///
    /// The error keeps the scheme, never the path.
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
