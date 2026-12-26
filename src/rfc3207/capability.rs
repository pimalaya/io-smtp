//! # STARTTLS capability
//!
//! The EHLO keyword of STARTTLS (RFC 3207 §2).

/// The EHLO keyword allowing the upgrade of the connection to TLS.
pub const STARTTLS: &str = "STARTTLS";
