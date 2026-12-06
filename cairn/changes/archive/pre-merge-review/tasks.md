---
cairn: tasks
change: pre-merge-review
---

# Tasks

- [x] `SmtpClientError` written by hand (`Display`, `Error`, one `From` per command error); thiserror gone from Cargo.toml and from the lib.rs header
- [x] Cleartext refusal: `CleartextAuth`, `allow_cleartext_auth`, `discloses_credential`, `SmtpSessionTransport::is_protected`; tests/pim.rs, tests/server.rs, the session module example and examples/tokio_session.rs (`ALLOW_CLEARTEXT_AUTH`) opt in where they mean cleartext PLAIN
- [x] Tests `session::tests::plain_over_cleartext_is_refused_and_allowed_on_demand` and `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` failed before the check (the scripted host saw the AUTH line written); `a_protected_transport_carries_plain_without_asking` passes on both sides, guarding the opposite
- [x] `SmtpMessageSendError::ResetFailed`; `message::tests::a_lost_rset_wraps_the_first_error` and `client::tests::a_send_whose_rset_got_no_reply_loses_the_connection` failed before the fix; `keeps_the_first_error_when_rset_fails` now covers the refused RSET only, its EOF case being the new test's
- [x] AUTH LOGIN third prompt: `rfc4954::exchange::auth_cancel_refused`; `sasl::auth_login::tests::third_prompt_cancelled_without_a_reply_returns_send_error` failed before the fix
- [x] `is_connection_lost` doc: no greeting error exists for bytes past it, the RSET failure named, the sentence on recoveries "not seen here" dropped
- [x] `send` renamed `message_send` in both traits, tests/hosts.rs, tests/error_chain.rs, tests/outlook.rs and the specs
- [x] flat-io-feasibility: verdict written, closure listing where each open task went, landed, archived, logged; the three experiment examples and the `std_jmap_levels` Cargo.toml entry removed; the archived std-client-on-net-host task naming send-backends annotated
- [x] io-proxy pin and deny.toml source; `cargo update -p io-free -p pimalaya-stream -p io-pim -p io-proxy` (io-free 45a7cce, stream 0f0ab49, io-pim 0068b18, io-proxy 14c92a2), fuzz `cargo update -p io-free`; `cargo tree -d` lists one version of each family crate
- [x] CONTRIBUTING.md feature matrix and provider tests; specs submission.md, replies.md, command-arguments.md name the coroutines; auth_scram_sha_256.rs test doc
- [x] No trace carries a request body: only replies are traced (send.rs, greeting.rs, ehlo.rs, data.rs, raw.rs), nothing written is logged
- [x] CHANGELOG `[Unreleased]` folded: the thiserror churn gone, one entry per change, past-tense openers
- [x] Checks (see the log entry)
- [x] Cleartext refusal withdrawn by the owner the same day (2026-12-06): a user who writes `smtp://` without STARTTLS chose cleartext, so the session does what the configuration says, as on master; the variant, the option, the check, their three tests and every opt-in are gone (cairn/log/2026-12-06-cleartext-refusal-withdrawn.md)
