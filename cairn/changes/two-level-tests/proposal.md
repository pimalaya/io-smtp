---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Two levels of tests

## Why

GUIDELINES tests-002 and the owner's rulings of 2026-12-14 (io-free cairn/changes/family-two-level-tests, rulings 1 to 9 and its correction) leave a crate two levels of tests. Unit tests live in src/, touch no network and drive a coroutine by hand. Integration tests live in tests/ and run production code through the public interface against real implementations: the test accounts (Google pimalaya.org, Microsoft, Fastmail; never Posteo), a real server in a local container (Stalwart here), the OS (a loopback socket to a real peer, a tempdir). A hand-written peer or a module standing in for a host inside an `app!` catalogue is a fake and goes. A test installing a process-global instrument stays in tests/, alone in its binary, driven by hand. A failure policy is a pure decision with a unit test. Integration gaps are filled (ruling 8).

The correction applies here: tests/scripted/mod.rs (`Script`, `Scripted`, `script`, `run`) resumes a `Pump` and answers each yield in process with a canned reply. It is a hand driver, not a fake. Only tests/scripted/net.rs, random.rs and replies.rs, which serve `Net` and `RandomBytes` inside `app!` catalogues, and the threaded loopback server of tests/pim.rs, are fakes.

This revises the inventory of the same day, written before rulings 2, 5, 6, 8 and 9: the old C rows on the hand driver become H, the old C rows on catalogues become F, the old L rows become I, Q1 (Stalwart is a container, so integration), Q3 (ruling 9) and Q5 (resolved below) are closed. This change is the inventory only: no code change with it.

## Summary

391 tests in 19 binaries under tests/ (10 ignored, the integration ones), 10 pure unit tests in src/ (src/send.rs 1, src/message.rs 6, src/rfc5321/response.rs 1, src/rfc7677/auth_scram_sha_256.rs 1, src/pim/sasl.rs 1), plus doc tests (untouched). The src/ tests stay; they are only counted.

| Category | Count | Target |
| --- | --- | --- |
| D, duplicate | 18 | deleted, cover named |
| U, unit | 135 | pure unit test in the tested item's file in src/ |
| H, hand driver in tests/ | 192 | place per the family question Q6, not decided here |
| F, fake module | 18 | rewritten by hand (14), integration (2), deleted (2) |
| C, coroutine by hand | 0 | the tests through a fake that become hand-driven are counted F |
| O, orchestration | 0 | a library |
| P, policy | 14 | unit test of a pure decision in src/ |
| G, global instrument | 4 | stay in tests/, alone in their binaries, already driven by hand |
| I, integration | 10 | kept |
| K, keep otherwise | 0 | |

43 tests run through a fake today: the 18 F rows, and 25 rows filed under the category of their target (client.rs D 6, U 1, P 5; error_chain.rs P 1; pim.rs D 3, U 1, P 8). They carry "via fake" in their tables.

Per test binary:

| Binary | D | U | H | F | P | G | I | Total |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| allocations | | | | | | 2 | | 2 |
| auth | | 7 | 55 | | | | | 62 |
| client | 6 | 1 | | 4 | 5 | | | 16 |
| envelope | | 38 | | | | | | 38 |
| error_chain | | | | 8 | 1 | | | 9 |
| fastmail | | | | | | | 1 | 1 |
| gmail | | | | | | | 4 | 4 |
| nesting | | 1 | 4 | | | | | 5 |
| outlook | | | | | | | 3 | 3 |
| parsers | | 58 | | | | | | 58 |
| pim | 3 | 1 | | 3 | 8 | | | 15 |
| replies | | | 5 | 3 | | | | 8 |
| rfc5321 | 9 | 6 | 62 | | | | | 77 |
| server | | 18 | 37 | | | | | 55 |
| session | | 5 | 27 | | | | | 32 |
| soundness | | | 2 | | | | | 2 |
| stalwart | | | | | | | 2 | 2 |
| trace | | | | | | 2 | | 2 |
| Total | 18 | 135 | 192 | 18 | 14 | 4 | 10 | 391 |

After: tests/ keeps the 10 I and the 4 G tests (allocations.rs, trace.rs, fastmail.rs, gmail.rs, outlook.rs, stalwart.rs, common.rs), the 192 H tests per Q6, and the integration tests the gaps add. src/ gains the U and P tests and the 14 F rows rewritten by hand. Every removed test is a D row naming its cover, or an F row saying what replaces it.

## Helpers in tests/

Read once, classified by what the code does.

| Helper | Where | Lines | Kind | Used by |
| --- | --- | --- | --- | --- |
| `Script`, `Step`, `Scripted`, `script`, `run`, `counting`, `describe` | tests/scripted/mod.rs:1-265 | 265 | hand driver: pumps `Smtp`, answers each `Net` yield from the next step, `Random` with 0, 1, 2 | auth.rs (55 H), rfc5321.rs (48 H, 9 D), session.rs (27 H), replies.rs `send` (5 H); `Script::answer` also backs the fake `NetScripted` |
| `no_transport` | tests/scripted/mod.rs:261-265 | 5 | support of the fake `NetReplies` only | replies.rs module |
| `NetScripted` | tests/scripted/net.rs:1-50 | 50 | fake: `Serve<Net>` inside `app!` catalogues | client.rs, error_chain.rs |
| `RandomScripted` | tests/scripted/random.rs:1-59 | 59 | fake: `Serve<RandomBytes>` inside `app!` catalogues | client.rs, error_chain.rs, replies.rs |
| `NetReplies` | tests/scripted/replies.rs:1-89 | 89 | fake: `Serve<Net>` answering reads with canned replies, then a reset | client.rs, error_chain.rs, replies.rs |
| `data_failing`, inline pump | tests/rfc5321.rs:758-801, 816-853 | 44 + 38 | hand driver of its own | rfc5321.rs `data` (2 H) |
| `run`, `transmitted`, `sent`, `path` | tests/rfc5321.rs:1259-1324 | 66 | hand driver recording every write | rfc5321.rs `message` (12 H, 2 D) |
| `Harness`, `Verdict`, `Failing`, `Event`, `Seen` | tests/server.rs:1-292 | 292 | hand driver of `SmtpServerSession::serve` | server.rs (35 H) |
| `Wire` | tests/server.rs:929-983 | 55 | hand driver of a client coroutine against `Harness` in memory | server.rs `client` (2 H, ambiguous) |
| `serve`, `open`, `session`, the `Forward` layers, `Rng` | tests/nesting.rs:1-268 | 268 | hand driver through io-free `Forward` layers written in the test (relays, a XOR cipher) | nesting.rs (4 H, ambiguous) |
| pumps of their own | tests/soundness.rs:1-160 | 160 | hand driver under Miri, every read split | soundness.rs (2 H) |
| counting `#[global_allocator]`, `host` pump | tests/allocations.rs:1-174 | 174 | global instrument, hand driver | allocations.rs (2 G) |
| capturing `log::set_logger`, pump | tests/trace.rs:1-91 | 91 | global instrument, hand driver | trace.rs (2 G) |
| `blocking`, `futures`, `replying` catalogues, `scripting`, `block_on` | tests/client.rs:64-177 | 114 | fake catalogues over net.rs, random.rs, replies.rs | client.rs (16) |
| `replying`, `scripting` catalogues, `run_every_command`, `commands` | tests/error_chain.rs:36-221, 329-342 | 200 | fake catalogues | error_chain.rs (9) |
| `replying` catalogue | tests/replies.rs:18-66 | 49 | fake catalogue | replies.rs (3) |
| `catalogue`, `loopback`, `exec`, `random`, `Script` | tests/pim.rs:59-298 | 240 | fake: an `app!` over a `loopback` net module, a scripted program module and a scripted random module | pim.rs (15) |
| `serve` | tests/pim.rs:300-406 | 107 | fake: a threaded SMTP server on 127.0.0.1:0, replying by first word | pim.rs (15) |
| `challenge`, `commands`, backends, `send` | tests/pim.rs:408-509 | 102 | support of the fake run | pim.rs (15) |
| `send_pooled` | tests/pim.rs:834-901 | 68 | the test's own pool and batch loop | pim.rs (2 D) |
| `live` catalogue, `run_smtp`, `run_smtps`, `run_client` | tests/common.rs:1-300 | 300 | integration flows on io-net-std, io-env-std, io-random-std, io-time-std | fastmail.rs, gmail.rs, outlook.rs, stalwart.rs |

## Test-only code in production files

None. No scripted module, fake, fixture builder, test-only constructor, variant or constant lives under src/. The five `#[cfg(test)]` blocks are each the `mod tests` closing its file: src/send.rs:260, src/message.rs:362, src/rfc5321/response.rs:242, src/rfc7677/auth_scram_sha_256.rs:323, src/pim/sasl.rs:229 (`#[cfg(all(test, feature = "scram"))]`). The public items the tests use (`SmtpDataPieces`, `xtext_decode`, `parse_challenge`, `smtp_reply_code`, `SMTP_MAX_REPLY_LEN`) serve production too.

cairn/spec/testing.md (25 lines) mandates the scripted host, the scripted catalogues and the loopback server of the io-pim tests: it is rewritten to tests-002.

## Test-only fake code in tests/

| File | Lines | What |
| --- | --- | --- |
| tests/scripted/net.rs | 1-50 (50) | `NetScripted`, a scripted net module for catalogues |
| tests/scripted/random.rs | 1-59 (59) | `RandomScripted`, a scripted random module for catalogues |
| tests/scripted/replies.rs | 1-89 (89) | `NetReplies`, canned replies then a reset |
| tests/scripted/mod.rs | 261-265 (5) | `no_transport`, used by `NetReplies` only |
| tests/client.rs | 64-177 (114) | catalogues over the fakes and their helpers |
| tests/error_chain.rs | 36-221, 329-342 (200) | catalogues over the fakes and their helpers |
| tests/replies.rs | 18-66 (49) | a catalogue over `NetReplies` |
| tests/pim.rs | 59-509, 834-901 (519) | the test catalogue, its `loopback`, `exec` and `random` modules, the threaded fake server, `send_pooled` |

About 1,085 lines. The hand drivers (tests/scripted/mod.rs less `no_transport`, and the pumps of rfc5321.rs, server.rs, nesting.rs, soundness.rs) are not fakes; their place follows Q6.

## Inventory

Individual rows for D, F, P, G, I and the ambiguous H rows; U and H per module.

### U, per module (135)

| Binary, module | Count | Target in src/ |
| --- | --- | --- |
| auth.rs `auth_data` | 3 | src/rfc4954/auth_data.rs (`parse_challenge` and the data type) |
| auth.rs `capability` | 3 | `SmtpAuthCapability` (src/rfc4954/capability.rs) |
| auth.rs `auth_scram_sha_256::capabilities_are_not_refreshed_by_default` | 1 | `SmtpAuthScramSha256Options::default` (src/rfc7677/auth_scram_sha_256.rs) |
| client.rs `each_command_runs_on_a_task_of_its_own` (via fake) | 1 | a compile-time `Send` assertion on the `SmtpRunAsync` futures (src/client.rs tests), nothing run |
| envelope.rs top level | 11 | the constructor and the command's `Into<Vec<u8>>` (src/rfc5321/mail.rs, rcpt.rs, ehlo.rs, helo.rs, noop.rs) |
| envelope.rs `address_literal` | 5 | `SmtpAddressLiteral` (src/rfc5321/address_literal.rs) |
| envelope.rs `auth_mechanism` | 2 | `SmtpAuthMechanism` (src/rfc4954/auth.rs) |
| envelope.rs `domain` | 2 | `SmtpDomain` (src/rfc5321/domain.rs) |
| envelope.rs `dsn_parameter` | 4 | `SmtpParameter::envid`, `orcpt_rfc822`, `xtext_decode` (src/rfc3461/parameter.rs) |
| envelope.rs `local_part` | 6 | `SmtpLocalPart` (src/rfc5321/local_part.rs) |
| envelope.rs `mailbox` | 3 | `SmtpMailbox` (src/rfc5321/mailbox.rs) |
| envelope.rs `parameter` | 3 | `SmtpParameter::new` (src/rfc5321/parameter.rs) |
| envelope.rs `string` | 2 | `SmtpString` (src/rfc5321/string.rs) |
| nesting.rs `a_session_through_layers_stays_send` | 1 | a compile-time `Send` assertion in src/session.rs tests |
| parsers.rs | 18 | `SmtpResponse` (src/rfc5321/response.rs) |
| parsers.rs | 12 | `SmtpEhloResponse` (src/rfc5321/ehlo.rs) |
| parsers.rs | 10 | `SmtpGreeting` (src/rfc5321/greeting.rs) |
| parsers.rs | 6 | `SmtpReplyCode` (src/rfc5321/reply_code.rs) |
| parsers.rs | 5 | `SmtpDomain` (src/rfc5321/domain.rs) |
| parsers.rs | 7 | one each: `SmtpEhloDomain`, `SmtpText`, `SmtpSizeCapability` (src/rfc1870/size.rs), enhanced status code (src/rfc3463), DSN parameters (src/rfc3461/parameter.rs), greeting and EHLO, greeting and response |
| pim.rs `the_backend_states_submission_only` (via fake) | 1 | `SmtpPimBackend::capabilities` (src/pim.rs) |
| rfc5321.rs `data` | 6 | `SmtpDataPieces` (src/rfc5321/data.rs) |
| server.rs `command` | 12 | the command parser (src/server/command.rs) |
| server.rs `reply` | 5 | `SmtpServerReply` (src/server/reply.rs) |
| server.rs `the_session_future_is_send` | 1 | a compile-time `Send` assertion in src/server/session.rs tests |
| session.rs `session` | 5 | `SmtpSessionTransport::from_url`, `default_alpn`, `default_port`, `SmtpSessionOpenError` Display (src/session/transport.rs) |

### H, per module (192)

Each drives the named coroutine by hand; its place (src/ with a copied driver, or tests/ as is) is Q6.

| Binary, module | Count | Helper | Coroutine |
| --- | --- | --- | --- |
| auth.rs `authenticate` | 2 | scripted/mod.rs `script` | `smtp_authenticate` (src/rfc4954/authenticate.rs) |
| auth.rs `auth_anonymous` | 8 | `script` | `smtp_auth_anonymous` (src/sasl/auth_anonymous.rs) |
| auth.rs `auth_login` | 9 | `script` | `smtp_auth_login` (src/sasl/auth_login.rs) |
| auth.rs `auth_plain` | 9 | `script` | `smtp_auth_plain` (src/sasl/auth_plain.rs) |
| auth.rs `auth_xoauth2` | 7 | `script` | `smtp_auth_xoauth2` (src/sasl/auth_xoauth2.rs) |
| auth.rs `auth_oauthbearer` | 8 | `script` | `smtp_auth_oauthbearer` (src/rfc7628/auth_oauthbearer.rs) |
| auth.rs `auth_scram_sha_256` | 12 | `script` | `smtp_auth_scram_sha256` (src/rfc7677/auth_scram_sha_256.rs), scram gated |
| rfc5321.rs `greeting` | 10 | `script` | `smtp_greeting_get` (src/rfc5321/greeting.rs) |
| rfc5321.rs `ehlo` | 10 | `script` | `smtp_ehlo` (src/rfc5321/ehlo.rs) |
| rfc5321.rs `helo`, `mail`, `rcpt` | 3, 3, 4 | `script` | `smtp_helo`, `smtp_mail`, `smtp_rcpt` (src/rfc5321/) |
| rfc5321.rs `data` | 5 + 2 | `script`; `data_failing` and the inline pump | `smtp_data` (src/rfc5321/data.rs) |
| rfc5321.rs `noop`, `quit`, `rset`, `raw` | 3, 3, 3, 4 | `script` | `smtp_noop`, `smtp_quit`, `smtp_rset`, `smtp_raw` (src/rfc5321/) |
| rfc5321.rs `message` | 12 | `run`, `transmitted`, `sent` (rfc5321.rs:1259-1324) | `smtp_message_send` (src/message.rs) |
| replies.rs `send` | 5 | `script` | `smtp_command_send` (src/send.rs) |
| session.rs `session` | 12 | `script`, `run` | `smtp_session_open` (src/session.rs) |
| session.rs `starttls` | 15 | `script`, `run` | `smtp_start_tls` (src/rfc3207/starttls.rs) |
| server.rs top level | 25 | `Harness` (server.rs:1-292) | `SmtpServerSession::serve` (src/server/session.rs), server gated |
| server.rs `client` | 10 | `Harness` | `SmtpServerSession::serve` |
| server.rs `client` | 2 | `Wire` and `Harness` | ambiguous, see below |
| nesting.rs | 4 | own pumps and layers (nesting.rs:1-268) | ambiguous, see below |
| soundness.rs | 2 | own pumps (soundness.rs:1-160) | `smtp_session_open`, `smtp_message_send` under Miri |

The success scenario of each module pins the bytes written; the live runs cover the same commands without checking bytes, so they stay H, not D.

### H, ambiguous rows

| Test | Helper | Why ambiguous | Proposed |
| --- | --- | --- | --- |
| server.rs `client::the_crate_client_sends_a_message_with_auth_plain` | `Wire` (55 lines) over `Harness` | Two production coroutines pumped against each other in memory: no fake, no real peer | H; Q-B asks whether it stays, splits into two hand-written sides, or becomes integration |
| server.rs `client::a_message_past_one_write_request_arrives_whole` | same | same; the chunking it checks is also covered by rfc5321.rs `data::a_long_body_is_written_in_full_chunks` on the client side | H, Q-B |
| nesting.rs `session_through_a_relay_with_whole_replies` | nesting.rs:1-268 | Hand pump through io-free `Forward` layers written in the test (relays, XOR cipher); not a catalogue, not a socket | H, Q-C (or D as io-free's layering) |
| nesting.rs `session_through_stacked_layers_whatever_the_chunking` | same | same | H, Q-C |
| nesting.rs `starttls_injection_through_a_relay_is_refused` | same | SMTP-specific STARTTLS injection guard | H whatever Q-C says |
| nesting.rs `no_split_reads_plaintext_as_tls` | same | SMTP-specific, seeded splits | H whatever Q-C says |

### F, fake module (18)

| Test | Fake | Target |
| --- | --- | --- |
| client.rs `a_session_runs_on_an_async_catalogue` | `futures` catalogue over `NetScripted` | integration: the `SmtpRunAsync` flow against Stalwart beside stalwart.rs `stalwart_client`; needs an async net module (io-net-std serves no `ServeAsync`), Q-D; delete the fake test |
| client.rs `starttls_plaintext_blocks_the_upgrade_after_it` | `blocking` over `NetScripted` | delete: the in-run refusal is session.rs `starttls::bytes_past_the_reply_refuse_the_upgrade` (H); `is_connection_lost` on the `StartTls` error joins the P tests of src/client/error.rs; the refusal across runs is io-net's read buffer guard, tested there |
| client.rs `a_random_module_failing_writes_no_auth` | `blocking` over `NetScripted`, `RandomScripted` failing | by hand: `smtp_auth_scram_sha256` with the `Random` yield answered with `RandomError::Unavailable`, no AUTH write asked (src/rfc7677/auth_scram_sha_256.rs); the driver needs a failing random answer, which scripted/mod.rs lacks |
| client.rs `a_session_failing_to_start_closes_its_stream` | `blocking` over `NetScripted` | by hand: `smtp_session_open` start fails, close asked, once the close moves from the `run_traits!` body of `SmtpRun::smtp_session_open` into the coroutine (Q-A) |
| error_chain.rs `a_failed_read_names_each_cause_once` | `replying` over `NetReplies` | by hand: each coroutine with a reset read, its error wrapped into `SmtpClientError` as the `run_traits!` body wraps it, no cause repeated |
| error_chain.rs `a_failed_read_under_a_command_reads_link_by_link` | `replying` | by hand: `smtp_noop`, reset read, the four links |
| error_chain.rs `a_failed_recipient_gives_its_step_as_source` | `replying` | by hand: `smtp_message_send`, reset after MAIL FROM; a refused RCPT on Stalwart is a gap below |
| error_chain.rs `an_invalid_challenge_names_each_cause_once` | `replying` | by hand: each authentication coroutine on a non-base64 challenge |
| error_chain.rs `a_refused_mechanism_names_each_cause_once` | `replying` | by hand: each authentication coroutine past its last answer |
| error_chain.rs `a_refused_connection_names_each_cause_once` | `replying` (connect fails with `no_transport`) | integration on the OS: `SmtpRun::smtp_session_open` on the live catalogue to a loopback port nothing listens on, the kernel refusing; chain asserted |
| error_chain.rs `client::authenticate_runs_the_mechanism_of_the_credentials` | `scripting` over `NetScripted` | by hand: `smtp_authenticate` with `ensure_capabilities`, the EHLO refresh written (src/rfc4954/authenticate.rs, beside `plain_credentials_run_auth_plain`) |
| error_chain.rs `client::a_failed_command_names_itself_and_says_each_level_once` | `scripting` | by hand: HELO, MAIL, RCPT, NOOP, RSET, QUIT and `smtp_message_send` on 550, 421 and a timed-out read, chains asserted; the loss part is the P row on `is_connection_lost` |
| replies.rs `a_reply_ends_the_same_whatever_the_reads` | `replying` over `NetReplies` | by hand: `smtp_command_send`, the reply cut into reads by the driver (src/send.rs) |
| replies.rs `a_malformed_reply_reads_link_by_link` | `replying` | by hand: `smtp_command_send` (src/send.rs) |
| replies.rs `greeting_and_ehlo_failures_give_the_exchange_as_source` | `replying` | by hand: `smtp_greeting_get`, `smtp_ehlo` (src/rfc5321/) |
| pim.rs `a_plain_submission_asks_no_random_bytes` | pim.rs catalogue and fake server | by hand: `smtp_pim_sasl` with PLAIN credentials, no `Random` yield (src/pim/sasl.rs) |
| pim.rs `a_scram_nonce_is_the_random_bytes_of_the_host` | same | by hand: `smtp_pim_sasl`, the 18 bytes answered in base64 (src/pim/sasl.rs, beside `a_scram_nonce_is_printable_without_a_comma`) |
| pim.rs `a_scram_submission_fails_on_a_host_without_random_bytes` | same | by hand: `smtp_pim_sasl` with a failing random answer, no secret asked; then `smtp_pim_submit`, no connect asked (src/pim/submit.rs) |

### P, policy (14)

| Test | Today | Decision |
| --- | --- | --- |
| client.rs `a_command_after_a_lost_connection_is_refused_unwritten` | via fake | `SmtpSession::run` (src/client.rs) driven with ready futures |
| client.rs `a_command_after_a_421_reply_is_refused_unwritten` | via fake | `SmtpClientError::is_connection_lost(&self) -> bool` (src/client/error.rs) on a 421 from `smtp_noop` by hand, then `SmtpSession::run` |
| client.rs `a_command_after_a_dropped_run_is_refused_and_loses_the_session` | via fake | `is_connection_lost` on the `NetOutOfStep` error; the out-of-step refusal itself is io-net's |
| client.rs `the_connection_is_lost_mid_reply_only` | via fake | `is_connection_lost` on the errors each coroutine returns by hand |
| client.rs `a_421_reply_loses_the_connection_whatever_the_command` | via fake | `is_connection_lost`, one 421 and one 550 per command |
| error_chain.rs `client::a_send_whose_rset_got_no_reply_loses_the_connection` | via fake | `is_connection_lost` on `MessageSend`, the error from `smtp_message_send` by hand |
| pim.rs `two_submissions_share_one_session_and_one_password_run` | via fake | new `smtp_pim_session_reuse(rset: &Result<(), SmtpCommandError>) -> bool` (src/pim/session.rs) and `smtp_pim_session_keep(sent: &Result<(), SmtpMessageSendError>) -> bool` (src/pim/submit.rs); the run count is io-pim's memo (io-pim tests/secret.rs `a_memo_runs_a_command_once_for_every_backend_naming_it`) |
| pim.rs `a_session_the_server_dropped_is_reopened` | via fake | `smtp_pim_session_reuse`, false on a failed RSET |
| pim.rs `a_session_the_server_is_closing_is_not_kept` | via fake | `smtp_pim_session_keep`, false on any send error |
| pim.rs `a_session_failing_to_start_closes_its_handle_and_forgets_the_password` | via fake | `smtp_pim_auth_refused(&SmtpSessionOpenError) -> bool` (src/pim/sasl.rs, already pure) on `Rejected`; the close by hand on `smtp_pim_session_open` |
| pim.rs `an_authentication_cut_by_the_end_of_the_stream_keeps_the_password` | via fake | `smtp_pim_auth_refused` false on `Send(Eof)` |
| pim.rs `an_authentication_cut_by_a_timeout_keeps_the_password` | via fake | `smtp_pim_auth_refused` false on `Send(Net(timeout))`, the error built as io-net-std builds it |
| pim.rs `a_scram_server_refusing_the_credentials_forgets_the_password` | via fake | `smtp_pim_auth_refused` true on `Mechanism(ServerError(..))` for `invalid-proof` and `unknown-user` |
| pim.rs `another_scram_server_error_keeps_the_password` | via fake | `smtp_pim_auth_refused` false on `other-error`, `no-resources` |

`smtp_pim_session_reuse` and `smtp_pim_session_keep` are one line each today; Q-F asks whether to extract them or drive `smtp_pim_submit` twice by hand.

### D, duplicate (18)

| Test | Today | Cover |
| --- | --- | --- |
| client.rs `a_session_runs_on_a_blocking_catalogue` | via fake | stalwart.rs `stalwart_client`, outlook.rs `oauth_message_send` (I) |
| client.rs `commands_run_on_the_handle_of_their_session` | via fake | every `SmtpRun` integration run (a wrong handle fails them); weak with one stream |
| client.rs `a_failed_read_comes_back_in_the_command_error` | via fake | replies.rs `send::a_failed_read_returns_the_host_error` (H) and the `From` impl |
| client.rs `a_refused_connect_fails_with_the_stream_error` | via fake | session.rs `session::a_refused_connect_fails_the_session` (H), and the OS gap below |
| client.rs `a_scram_session_without_a_nonce_draws_it_from_the_random_module` | via fake | auth.rs `auth_scram_sha_256::an_empty_nonce_is_drawn_from_the_host` (H) |
| client.rs `smtp_authenticate_draws_an_empty_scram_nonce` | via fake | same |
| pim.rs `a_password_command_two_backends_name_runs_once` | via fake | io-pim tests/secret.rs `a_memo_runs_a_command_once_for_every_backend_naming_it` |
| pim.rs `three_instances_on_three_threads_send_every_message_once` | via fake, `send_pooled` | io-pim tests/pool.rs (`a_cold_pool_hands_out_one_instance` and siblings); a threaded run on Stalwart is gap 4 |
| pim.rs `a_first_authentication_failing_stops_the_batch` | via fake, `send_pooled` | the stop rule lives in the test's own `send_pooled`; nothing of io-smtp left |
| rfc5321.rs `greeting_220` | `script` | rfc5321.rs `greeting::single_line_success_returns_ok` |
| rfc5321.rs `greeting_incomplete_rejected` | `script` | `greeting::incomplete_greeting_re_yields_read`, `greeting::eof_returns_eof_error` |
| rfc5321.rs `ehlo_single_line` | `script` | `ehlo::single_line_success_returns_empty_capabilities` |
| rfc5321.rs `ehlo_with_capabilities` | `script` | `ehlo::multi_line_success_returns_capabilities` |
| rfc5321.rs `noop_ok` | `script` | `noop::success_returns_ok` |
| rfc5321.rs `quit_ok` | `script` | `quit::success_returns_ok` |
| rfc5321.rs `rset_ok` | `script` | `rset::success_returns_ok` |
| rfc5321.rs `message::removes_the_bcc_field_after_a_bare_cr` | rfc5321.rs `run` | src/message.rs `tests::matches_a_line_by_line_removal`: its alphabet holds `To:`, `Bcc:`, a bare `\r` and a bare `\n`, every message up to 6 pieces, so `To:\rBcc:\r\n\r\n` is in it (old Q5, closed) |
| rfc5321.rs `message::keeps_the_empty_line_between_a_bare_cr_and_a_bare_lf` | rfc5321.rs `run` | same, `To:\rBcc:\n\n` |

### G, global instrument (4)

| Test | Instrument | Today |
| --- | --- | --- |
| allocations.rs `a_command_is_held_in_one_buffer` | counting `#[global_allocator]` | driven by hand (own `host` pump), alone in its binary with its sibling: compliant, no change |
| allocations.rs `data_holds_a_bounded_copy_whatever_the_lines` | same | same |
| trace.rs `a_reply_read_in_pieces_is_traced_once` | capturing `log::set_logger` | driven by hand (own pump), alone in its binary with its sibling: compliant, no change |
| trace.rs `a_starttls_reply_read_in_pieces_is_traced_once` | same | same |

### I, integration (10)

All ignored by default, run by .github/workflows/tests.yml on every push with `--ignored` and their secrets.

| Test | Real thing |
| --- | --- |
| fastmail.rs `fastmail` | Fastmail account, SMTPS 465, AUTH PLAIN, raw flow; one real message |
| gmail.rs `gmail` | Google account, SMTPS, AUTH PLAIN app password, raw flow; one real message |
| gmail.rs `oauth_xoauth2` | Google service account token for google@pimalaya.org, `SmtpRun` flow; one real message |
| gmail.rs `oauth_oauthbearer` | same with OAUTHBEARER; one real message |
| gmail.rs `oauth_xoauth2_rejected` | Google, a bad token refused; nothing sent |
| outlook.rs `oauth_xoauth2` | Microsoft app-only token, STARTTLS 587, `SmtpRun` flow; one real message |
| outlook.rs `oauth_message_send` | Microsoft, `SmtpRun::smtp_message_send`, Bcc stripped; one real message |
| outlook.rs `oauth_xoauth2_rejected` | Microsoft, a bad token refused; nothing sent |
| stalwart.rs `stalwart` | Stalwart container (tests/stalwart.sh, CI job `stalwart-tests`), port 25 unauthenticated, raw flow |
| stalwart.rs `stalwart_client` | same, `SmtpRun` flow |

Each push sends 6 real messages to the accounts (fastmail 1, gmail 3, outlook 2), swept by hand; Stalwart's stay local. The gaps below go on Stalwart where they can, so they send no account mail.

## Integration gaps (ruling 8)

1. Authenticated submission on Stalwart: tests/stalwart.sh creates the test user (`P!malaya-test-2026`) but the tests never authenticate. A listener with plaintext AUTH enabled (as io-imap's tests/stalwart.sh flips one) gives AUTH PLAIN and AUTH LOGIN against a real server (no integration test runs AUTH LOGIN today; `common::Auth::Login` is unused), and a wrong password refused with 535 and its error chain.
2. A refused recipient on Stalwart: RCPT TO an unknown local mailbox in MTA mode, through `SmtpRun::smtp_message_send`: the `Recipient <...>` chain, the RSET after it, the session kept; and with `skip_refused_recipients` the message to the other recipient delivered.
3. The refused connection on the OS: `smtp_session_open` to a loopback port nothing listens on (replaces error_chain.rs `a_refused_connection_names_each_cause_once`, backs client.rs `a_refused_connect_fails_with_the_stream_error`).
4. The io-pim backend (feature `pim`) on Stalwart, through gap 1's listener: two submissions sharing one session (RSET reuse), a wrong password forgetting the secret and a right one kept, several submissions over threads through io-pim's pool. No test runs `SmtpPimBackend` against a real server today; the 15 pim.rs tests all go through the fake server.
5. `SmtpRunAsync` on Stalwart: blocked on an async net module (Q-D).
6. A message past one DATA write chunk, dot-stuffed lines and bare line endings, sent to Stalwart and read back over its JMAP surface (port 8080) byte for byte. Optional: H rows pin the bytes written, nothing checks what a real server stored.

Left without integration after the change: SCRAM-SHA-256 (no provider of the accounts offers it for SMTP; whether Stalwart does is unverified), a socket read timeout becoming a `NetError` (only a hand-written silent peer could provoke it, a fake; the P row builds the error as io-net-std builds it), a 421 mid-session from a real server, the server feature (Q-E).

## Questions for the owner

- **Q6 (family)**: the 192 H tests drive coroutines by hand from tests/, 135 of them through tests/scripted/mod.rs (260 lines once `no_transport` goes), the rest through pumps of their own file. Move to src/ (the driver copied per test module, or kept once per crate) or stay in tests/. Not decided here.
- **Q-A, the close after a failed start**: it lives in the `run_traits!` body of `SmtpRun::smtp_session_open`, out of reach of a hand driver. Move it into the free coroutine `smtp_session_open` (callers of the free coroutine then get the close too, a behaviour change of the public coroutine), or leave it uncovered (no integration test can observe the close)?
- **Q-B, client against server in memory**: server.rs `client::the_crate_client_sends_a_message_with_auth_plain` and `client::a_message_past_one_write_request_arrives_whole` pump the crate's client against its server, both production, no fake. Keep as H, or split each side against hand-written bytes?
- **Q-C, layers**: nesting.rs and soundness.rs run sessions through io-free `Forward` layers the test writes. They are hand drivers, not fakes. Keep all six as H, or treat the layering as io-free's (D) and keep the two SMTP-specific STARTTLS tests and the Miri runs only?
- **Q-D, `SmtpRunAsync`**: no async net module exists in the family (io-net-std serves `Serve` only, io-random-std both), so the async catalogue can run against no real server. Add `ServeAsync` to io-net-std (or another async host), or leave the async bodies to the compile-time `Send` assertions?
- **Q-E, the server feature**: `SmtpServerSession` has no production host, so an integration test would need an accept loop written in the test, a hand-written host. Accept the server covered by H and U only?
- **Q-F, io-pim decisions**: extract `smtp_pim_session_reuse` and `smtp_pim_session_keep`, or drive `smtp_pim_submit` twice by hand? Gap 4 covers the behaviour on Stalwart either way.
- **Q-G, Stalwart listener**: approve enabling a plaintext AUTH listener in tests/stalwart.sh (CI only, local container) for gaps 1, 2 and 4?
