---
cairn: tasks
change: random-bytes
---

- [x] Owner: the nonce comes from a randomness request answered by the host (2026-12-06)
- [x] Cargo.lock on io-free 840cad1
- [x] Tests first, seen failing on the previous code (tests/pim.rs): the nonce the host drew on the wire and a host without a source; another mechanism asking nothing is a guard, passing there
- [x] The unit test of src/pim.rs asserts the rule of the RFC, over `ReadBufferNone`; it passes on the previous code too, whose alphanumerics meet the rule
- [x] `SmtpPimVocab` asks `RandomIo`, unconditionally
- [x] `smtp_pim_sasl` asks the nonce of the host, a `RandomError` failing the submission
- [x] `SmtpPimSasl::ScramSha256` under `scram` only, no `rand` in src/pim.rs
- [x] The vocabulary and the host of tests/pim.rs hold and answer `RandomBytes`
- [x] `SmtpClientAsync` docs: a dropped `run`, `RunGuard`
- [x] Spec folded (pim, auth, client), log written, CHANGELOG
- [x] Gate: fmt, clippy on all targets, tests with all features and with the default ones, rustdoc with broken links denied, the checks without default features, `client,scram,pim` without `std`, cairn/verify.sh
