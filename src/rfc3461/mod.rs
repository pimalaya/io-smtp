//! # RFC 3461: delivery status notifications
//!
//! The DSN parameters of MAIL FROM and RCPT TO, valid once the server
//! announces the `DSN` capability.

pub mod capability;
pub mod parameter;
