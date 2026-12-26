//! # RFC 7677: SCRAM-SHA-256
//!
//! The SCRAM-SHA-256 mechanism, a salted challenge-response that also checks
//! the server signature. Behind the `scram` feature.

pub mod auth_scram_sha_256;
