---
cairn: tasks
change: hand-written-errors
---

# Tasks

- [x] Reproduce: tests/error_chain.rs from the audit's work copy (every client command over a reset stream, an invalid challenge, a refused mechanism, a refused connection) fails on the previous code, all four tests
- [x] Exact chains of a read failing under `NOOP` and of a failed `RCPT TO` under `send`, failing on the previous code
- [x] Hand-written `Display`, `Error` and needed `From` impls for every error type; wrapped errors as sources only; `transparent` variants forwarding message and source
- [x] Capitalise the remaining lowercase error messages
- [x] Remove thiserror from Cargo.toml, Cargo.lock and fuzz/Cargo.lock
- [x] Crate convention in src/lib.rs, CHANGELOG, spec, log
