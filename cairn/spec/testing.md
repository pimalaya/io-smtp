---
cairn: spec
capability: testing
status: current
---

# Testing

How the crate tests itself, on the two levels of GUIDELINES tests-002.

## Requirement: Unit tests in src/

The items of a file SHALL be unit tested in the `#[cfg(test)] mod tests` closing it, public items included: the parsers and the wire types, the commands' serialisation, the server's command parser and replies, the transport read from a URL. A failure policy SHALL be a pure decision with its own unit test: `SmtpClientError::is_connection_lost`, `SmtpSession::run` driven with ready futures, `smtp_pim_auth_refused`. A crate-private coroutine (the io-pim backend's `smtp_pim_sasl`, `smtp_pim_session_open`, `smtp_pim_submit`) SHALL be driven by hand in its file's tests, each yield answered in process. A `Send` property of a future SHALL be a compile-time assertion there, nothing run. Unit tests SHALL touch no network.

## Requirement: One hand driver for the public coroutines

A test driving a public coroutine by hand SHALL live in tests/ and run on the crate's one hand driver, tests/scripted/mod.rs: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade`, `Close` and `Fail` answered by a `Script`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, `script_without_random` with every request of random bytes failing, `Scripted` running coroutines one after the other over one read buffer, and `replying`, which reads every write and answers each read with the next canned reply, then fails it as a reset connection. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. A failure of a command SHALL be read as `SmtpRun` gives it, the coroutine's error wrapped into `SmtpClientError` by its `From`. The hand driver SHALL answer every yield in process: no socket, no peer, no module standing in for a host inside an `app!` catalogue.

## Requirement: Global instruments alone in their binary

A test installing a process-global instrument SHALL live in tests/, alone in its binary, and drive its coroutine by hand: tests/allocations.rs (a counting `#[global_allocator]`) and tests/trace.rs (a capturing `log::set_logger`).

## Requirement: Integration on real implementations

Integration tests SHALL run production code through the public API against real implementations, on an `app!` catalogue over io-net-std's blocking net module and io-random-std's random module: the operating system (tests/loopback.rs, a session opened to a loopback port nothing listens on, the kernel refusing it, run by default), a local Stalwart container started by tests/stalwart.sh (tests/stalwart.rs), and the Fastmail, Google and Microsoft test accounts (tests/fastmail.rs, tests/gmail.rs, tests/outlook.rs). The container and account tests SHALL be ignored by default and run by CI with `--ignored` and their secrets.

## Requirement: Fakes waiting on the owner

Until the owner rules the questions of the change two-level-tests, two binaries SHALL keep a fake, and only for the tests bound to those questions: tests/client.rs runs `a_session_runs_on_an_async_catalogue` (Q-D, no async net host) and `a_session_failing_to_start_closes_its_stream` (Q-A, the close lives in the `run_traits!` body) on catalogues over a scripted net module and a random module of its own; tests/pim.rs runs `two_submissions_share_one_session_and_one_password_run`, `a_session_the_server_dropped_is_reopened` and `a_session_the_server_is_closing_is_not_kept` (Q-F) on a catalogue over loopback streams against a threaded server of its own. No other test SHALL go through a fake.
