//! # RFC 3207: STARTTLS
//!
//! The STARTTLS command, upgrading a cleartext connection to TLS, and its
//! capability.

pub mod capability;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod starttls;
