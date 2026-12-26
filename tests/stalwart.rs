//! # Stalwart
//!
//! Live runs against a local Stalwart on port 25, unauthenticated, ignored by
//! default: start it with tests/stalwart.sh, then pass `--ignored`.

#![cfg(all(feature = "client", feature = "url"))]

mod common;

use crate::common::{Auth, run_client, run_smtp};

/// The raw flow.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:25 and --ignored"]
fn stalwart() {
    run_smtp("localhost", Auth::None, "test@pimalaya.org");
}

/// The commands flow.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:25 and --ignored"]
fn stalwart_client() {
    run_client("smtp://localhost:25", None, "test@pimalaya.org", false);
}
