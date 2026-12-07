//! # SASL mechanisms
//!
//! The mechanisms with no SMTP glue beyond the AUTH framing of RFC 4954:
//! PLAIN, LOGIN, ANONYMOUS and XOAUTH2. OAUTHBEARER and SCRAM-SHA-256 carry
//! more, so they live under their own RFC module.

pub mod auth_anonymous;
pub mod auth_login;
pub mod auth_plain;
pub mod auth_xoauth2;
