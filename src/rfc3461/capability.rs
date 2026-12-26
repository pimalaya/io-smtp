//! # DSN capability
//!
//! The EHLO keyword of delivery status notifications (RFC 3461 §4).

/// The EHLO keyword allowing the DSN parameters on MAIL FROM and RCPT TO.
pub const DSN: &str = "DSN";
