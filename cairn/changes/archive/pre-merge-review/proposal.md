---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review fixes

## Why

The final coherence review of the io-* family before `coroutine-v2` is squash-merged into master and released (reports api, docs, seams and merge of 2026-12-06), and the owner rulings of that day, name io-smtp for: a client error derived with thiserror against guideline crate-008, a password or token sent over plain TCP where io-managesieve refuses it, an RSET recovery whose failure left the stream out of step without saying so, a trait method `send` naming no target, the active flat-io-feasibility study superseded by io-free with its experiment examples still in the crate, the io-proxy pin missing for re-locking, and stale docs (CONTRIBUTING.md, specs naming removed structs, a history sentence in rustdoc).

## What

- `SmtpClientError` written by hand, thiserror dropped from Cargo.toml (owner ruling: every crate writes its errors by hand).
- `SmtpSessionOpenError::CleartextAuth` and `SmtpSessionOpenOptions::allow_cleartext_auth`, as io-managesieve: PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 refused over plain TCP not upgraded unless opted in.
- `SmtpMessageSendError::ResetFailed`: an RSET recovery not written or not answered whole wraps the refusal and counts as a lost connection; the AUTH LOGIN cancellation after a third prompt likewise fails with its own send error when it is not answered.
- The `send` method of the client traits renamed `message_send`.
- flat-io-feasibility closed with its verdict (go, io-free) and archived; examples/send-backends, examples/std_jmap_levels.rs and examples/rustc-send-bug removed.
- io-proxy pinned on `coroutine-v2` and allowed in deny.toml; every family entry re-locked to its `coroutine-v2` head, fuzz/Cargo.lock included.
- CONTRIBUTING.md, the specs naming `SmtpMessageSend`, `SmtpData`, `SmtpGreetingGet`, `SmtpEhlo` and `SmtpRaw`, the `is_connection_lost` doc (no error for bytes past a greeting) and the SCRAM test doc stating history corrected.

## Not in scope

The MSRV: `rust-version` stays 1.89, the question being the owner's (the merge review found the `std` client failing to compile on 1.89 to 1.91). The io-oauth 0.7 dev-dependency from crates.io (merge review item 7) stays: its live tests use the pre-port API, and a move to the branch io-oauth means porting them.

## Withdrawn

- The cleartext refusal (`SmtpSessionOpenError::CleartextAuth`, `SmtpSessionOpenOptions::allow_cleartext_auth`) was withdrawn by the owner the same day, 2026-12-06: a user who writes `smtp://` without STARTTLS chose cleartext, and the library does what the configuration says, as on master. See cairn/log/2026-12-06-cleartext-refusal-withdrawn.md.
