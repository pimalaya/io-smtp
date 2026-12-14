---
cairn: tasks
change: two-level-tests
---

# Tasks

- [ ] Owner rulings on Q-A, Q-B, Q-C, Q-D, Q-E, Q-F and Q-G of the proposal; fold them into the rows (Q6 ruled 2026-12-14, family ruling 10: H rows stay in tests/ on one shared driver)
- [x] Record the test counts per binary (`cargo test --all-features` and the defaults) before any move
- [x] U rows: parsers.rs, envelope.rs, server.rs `command` and `reply`, the pure auth.rs, rfc5321.rs `data` and session.rs rows moved into the `mod tests` of the item's file; parsers.rs and envelope.rs deleted; the `Send` assertions as compile-time checks (src/client.rs, src/session.rs, src/server/session.rs)
- [x] P rows: unit tests of `SmtpClientError::is_connection_lost` (src/client/error.rs, the `StartTls` error included), `SmtpSession::run` (src/client.rs, ready futures), `smtp_pim_auth_refused` (src/pim/sasl.rs); the close and the forgotten password by hand on `smtp_pim_session_open` (src/pim/session.rs); `a_421_reply_loses_the_connection_whatever_the_command` drives every coroutine by hand (tests/error_chain.rs)
- [ ] P rows bound to Q-F, left as they are on the fake of tests/pim.rs: `two_submissions_share_one_session_and_one_password_run`, `a_session_the_server_dropped_is_reopened`, `a_session_the_server_is_closing_is_not_kept`
- [x] F rows by hand, placed per Q6 (ruled): error chains of each coroutine (tests/error_chain.rs, tests/replies.rs, the chain read off `SmtpClientError::from`), `smtp_authenticate` with `ensure_capabilities` (tests/auth.rs), `smtp_auth_scram_sha256` with a failing random answer (tests/auth.rs, `script_without_random`); the crate-private `smtp_pim_sasl` nonce, PLAIN and no-random rows (src/pim/sasl.rs) and `smtp_pim_submit` asking no connect (src/pim/submit.rs); `starttls_plaintext_blocks_the_upgrade_after_it` deleted (covers below)
- [ ] F row bound to Q-D, left as it is: tests/client.rs `a_session_runs_on_an_async_catalogue`
- [ ] Q-A: tests/client.rs `a_session_failing_to_start_closes_its_stream`, left as it is on its fake until ruled
- [x] Integration on the OS: a refused loopback connect through `SmtpRun::smtp_session_open`, its error chain and `ConnectionRefused` (tests/loopback.rs, gap 3)
- [ ] Per Q-G, a plaintext AUTH listener in tests/stalwart.sh; then integration on Stalwart: AUTH PLAIN, AUTH LOGIN and a refused password (gap 1), a refused recipient with RSET and `skip_refused_recipients` (gap 2), the io-pim backend: session reuse, secret forgotten on refusal, a threaded run through io-pim's pool (gap 4); optionally a long dot-stuffed message read back over JMAP (gap 6)
- [ ] Per Q-D, the `SmtpRunAsync` flow on Stalwart once an async net module exists (gap 5)
- [x] H rows stay in tests/ (Q6 ruled); Q-B (server.rs `client`, 2 rows) and Q-C (nesting.rs, 4 rows) left as they are
- [x] D rows deleted, each cover checked in the working tree (below)
- [x] Fakes deleted: tests/scripted/net.rs, random.rs, replies.rs, `no_transport`, the catalogues of error_chain.rs and replies.rs, the D, U, F and P parts of tests/pim.rs with its unused server behaviours; the scripted net and random modules of the two owner-bound client tests moved inline into tests/client.rs; no dev-dependency left unused
- [x] Rewrite cairn/spec/testing.md to tests-002
- [x] Update CONTRIBUTING.md
- [x] Gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` (all features, defaults, `client`, `pim`, `client,url`, `server,scram`), `cargo test --all-features` and the defaults, `cargo deny check`, cairn/verify.sh
- [x] Log entry cairn/log/2026-12-14-two-level-tests.md, delta folded into spec/testing.md and spec/client.md; the change stays active until the owner rows are ruled
- [x] Inline-qualified macro paths replaced by a `use` (GUIDELINES crate-004): `run_traits!`, `app!`, `app_async!`, `net_group` in src/, tests/, examples/ and README

## D covers

| Row | Cover |
| --- | --- |
| client.rs `a_session_runs_on_a_blocking_catalogue` | io-smtp tests/stalwart.rs `stalwart_client`, tests/outlook.rs `oauth_message_send` |
| client.rs `commands_run_on_the_handle_of_their_session` | every `SmtpRun` integration run |
| client.rs `a_failed_read_comes_back_in_the_command_error` | io-smtp tests/replies.rs `send::a_failed_read_returns_the_host_error` |
| client.rs `a_refused_connect_fails_with_the_stream_error` | io-smtp tests/session.rs `session::a_refused_connect_fails_the_session`, tests/loopback.rs `a_refused_connection_names_each_cause_once` |
| client.rs `a_scram_session_without_a_nonce_draws_it_from_the_random_module` | io-smtp tests/auth.rs `auth_scram_sha_256::an_empty_nonce_is_drawn_from_the_host` |
| client.rs `smtp_authenticate_draws_an_empty_scram_nonce` | same |
| client.rs `starttls_plaintext_blocks_the_upgrade_after_it` (F, deleted) | io-smtp tests/session.rs `starttls::bytes_past_the_reply_refuse_the_upgrade`, src/client/error.rs `the_connection_is_lost_mid_reply_only`; io-net tests/nesting.rs `an_upgrade_over_unread_bytes_is_refused` |
| pim.rs `a_password_command_two_backends_name_runs_once` | io-pim tests/secret.rs `a_memo_runs_a_command_once_for_every_backend_naming_it` |
| pim.rs `three_instances_on_three_threads_send_every_message_once` | io-pim src/pool.rs `a_cold_pool_hands_out_one_instance` and siblings |
| pim.rs `a_first_authentication_failing_stops_the_batch` | none needed: the stop rule lived in the test's own `send_pooled` |
| rfc5321.rs `greeting_220`, `greeting_incomplete_rejected`, `ehlo_single_line`, `ehlo_with_capabilities`, `noop_ok`, `quit_ok`, `rset_ok` | the `greeting`, `ehlo`, `noop`, `quit`, `rset` modules of the same file |
| rfc5321.rs `message::removes_the_bcc_field_after_a_bare_cr`, `message::keeps_the_empty_line_between_a_bare_cr_and_a_bare_lf` | src/message.rs `tests::matches_a_line_by_line_removal` |
