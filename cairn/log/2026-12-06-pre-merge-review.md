---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review fixes

The coherence review of 2026-12-06 before `coroutine-v2` reaches master, and the owner rulings of that day, applied to io-smtp. `SmtpClientError` is written by hand again, each command's error forwarded transparent, and thiserror left Cargo.toml: the family-alignment entry of the same day had it derive by a ruling the owner reversed. `smtp_session_start` refuses PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 over plain TCP not upgraded with `SmtpSessionOpenError::CleartextAuth` unless `SmtpSessionOpenOptions::allow_cleartext_auth`, as io-managesieve does. An RSET recovering from a refused recipient or DATA that is not written or not answered whole now fails the send with `SmtpMessageSendError::ResetFailed`, which `is_connection_lost` tells lost, and an AUTH LOGIN cancellation after a third prompt failing the same way returns its `Send` error: before, both came back as the refusal, read as a stream still in step. The `send` method of the client traits is `message_send`.

The flat-io-feasibility study closed on its go (cairn/log/2026-12-06-flat-io-feasibility.md) and its examples/send-backends, examples/std_jmap_levels.rs and examples/rustc-send-bug left the crate. io-proxy is pinned on `coroutine-v2` and allowed in deny.toml, so stream's io-proxy imports resolve on a re-lock; every family entry is locked to its `coroutine-v2` head (io-free 45a7cce, pimalaya-stream 0f0ab49, io-pim 0068b18, io-proxy 14c92a2), fuzz/Cargo.lock too. The fuzz reply target, still on the four request variants since family-alignment, answers the network group and builds again. CONTRIBUTING.md, three specs naming removed structs, the `is_connection_lost` doc (it named an error for bytes past a greeting that does not exist) and a test doc stating history were corrected.

Capabilities moved: auth ("Cleartext credentials" added, "An exchange the client gives up is cancelled" modified), submission ("A failed transaction is reset" modified, the coroutines named), errors ("An error names its cause once" and "A lost connection is told apart" modified), replies and command-arguments (coroutine names), client (the `message_send` scenario).

Verified: the six tests added (see the change's tasks) each failing before their fix, every earlier test kept; `cargo fmt --check`; `cargo test --all-features --locked` (410 passed, 13 ignored: the live suites and three doc examples); `cargo test --locked` with defaults and with `server`, `client` and `client,server` alone; `cargo clippy --locked --all-targets -- -D warnings` with all features and with no default features alone and with `client`, `server`, `std`, `pim`, `scram`, `url`, `client,scram`, `server,url`, `client,server`; `cargo doc` with warnings and broken links denied; `cargo build --locked --no-default-features --features client`; `cargo deny --locked check` (advisories, bans, licenses and sources ok); fuzz crate `cargo check --locked`, clippy and fmt.
