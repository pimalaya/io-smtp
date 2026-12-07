//! # RFC 4954: authentication
//!
//! The AUTH command, its continuation data and the AUTH capability, shared by
//! every SASL mechanism.

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod auth;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod auth_data;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod authenticate;
pub mod capability;
#[cfg(feature = "client")]
pub(crate) mod exchange;
