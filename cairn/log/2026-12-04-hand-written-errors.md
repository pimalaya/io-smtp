---
cairn: log
change: hand-written-errors
landed: 2026-12-04
---

# Errors written by hand, naming each cause once

Guidelines crate-008, crate-009 and naming-012, and finding 39 of the night audit of 2026-12-03. Every error type derived thiserror, and every variant wrapping another error also printed it with `{0}`, so a printed chain repeated each cause: a refused connection read `SMTP session failed: network request failed`, `network request failed`, `connect 127.0.0.1:...`, `Connection refused`, and a read failing under any command named the network failure three times. The finding named the four `Net` variants of the flat-io port; the class also held every `Send` variant of the command coroutines and the `Challenge`, `Mechanism` and `Send` variants of the six SASL coroutines. `SmtpMessageSendError::RcptTo` printed its step's error and returned no source.

Every error type now has hand-written `Display` and `Error` impls. A variant wrapping an error prints its own level only (`SMTP NOOP failed`) and returns the wrapped error from `source()`; a former `transparent` variant forwards both its message and its source to the inner error. `RcptTo` prints `Recipient <path>` and returns its step's error as its source. Variants printing an opaque cause keep it (`ParseResponse`, `Rejected`, `RejectedWithError`, the URL and parameter strings). `SmtpAuthCapabilityError` and the std hosts' unknown stream error now start with a capital, as the core's messages do since the same day. `From` impls stay wherever the crate's `?` or the `SmtpAuthFailure` and client bounds need them; `From<NetError> for SmtpGreetingGetError` went, nothing converting through it. thiserror left Cargo.toml, Cargo.lock and fuzz/Cargo.lock.

tests/error_chain.rs, from the audit's work copy, runs every client command against a stream that resets, a challenge that is not base64, more challenges than the mechanism answers, and `SmtpClientStd::connect` to a closed local port, failing when a link contains its source's message; two more tests pin the exact chains of a read failing under `NOOP` and of a failed `RCPT TO` under `send`. All six failed on the previous code.

Capabilities moved: errors (ADDED "An error names its cause once", a new capability).

Verified: `cargo test --all-features`, `cargo clippy --all-targets` with all features, without default features, with `client` alone and with `server` alone, `cargo doc --no-deps --all-features`, and the fuzz crate's `cargo check --bins`.
