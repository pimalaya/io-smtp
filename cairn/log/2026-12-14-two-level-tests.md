---
cairn: log
change: two-level-tests
landed: 2026-12-14
---

# Two levels of tests

io-smtp tests on the two levels of GUIDELINES tests-002 (owner rulings of 2026-12-14, io-free cairn/changes/family-two-level-tests). Tests only: no production behaviour moved. The change stays active for the rows bound to the owner's open questions (Q-A, Q-B, Q-C, Q-D, Q-E, Q-F, Q-G).

Unit tests in src/: the parsers (tests/parsers.rs, deleted) and the command arguments (tests/envelope.rs, deleted) moved into the files of the items they test, with the pure rows of tests/auth.rs, tests/rfc5321.rs (`data`), tests/session.rs (the transport read from a URL) and tests/server.rs (`command`, `reply`). The failure policies are tested as pure decisions: `SmtpClientError::is_connection_lost` (src/client/error.rs), `SmtpSession::run` driven with ready futures (src/client.rs), `smtp_pim_auth_refused` (src/pim/sasl.rs). The crate-private io-pim coroutines are driven by hand in their files: `smtp_pim_sasl` (PLAIN asks no random bytes, the SCRAM nonce is the host's bytes, a host without random bytes asks no password), `smtp_pim_session_open` (a refused password closes the stream and is forgotten, a cut one is kept), `smtp_pim_submit` (no connect without a nonce). The `Send` properties are compile-time assertions. src/ went from 10 to 160 unit tests (127 with the defaults).

tests/scripted/mod.rs is the crate's one hand driver; it gained `replying` (every write read, each read answered with the next reply, then a reset) and `script_without_random`, and lost the scripted net, replies and random modules. tests/error_chain.rs and tests/replies.rs drive each coroutine by hand and read the chain off `SmtpClientError::from`, as `SmtpRun` builds it; tests/error_chain.rs also holds the 421 rule over every coroutine, a send and a session start.

tests/loopback.rs (new, run by default) opens a session to a loopback port nothing listens on: the kernel refuses it, the error chain names each cause once and carries `ConnectionRefused`.

Left on fakes for the owner: tests/client.rs keeps `a_session_runs_on_an_async_catalogue` (Q-D) and `a_session_failing_to_start_closes_its_stream` (Q-A) on catalogues over a scripted net module and a random module of its own; tests/pim.rs keeps the three session-reuse tests (Q-F) on its loopback catalogue and threaded server, trimmed to what they use.

Deleted as duplicates, their covers checked: 6 rows of tests/client.rs, 3 of tests/pim.rs (io-pim's memo and pool tests), 9 of tests/rfc5321.rs, and the F row `starttls_plaintext_blocks_the_upgrade_after_it` (session.rs, src/client/error.rs and io-net's `an_upgrade_over_unread_bytes_is_refused`).

`run_traits!`, `app!`, `app_async!` and `net_group` are imported with `use` in src/, tests/, examples/ and the README (GUIDELINES crate-004).

Capabilities moved: testing (rewritten), client (the scenario "Each command on a task of its own" reads as the compile-time property).
