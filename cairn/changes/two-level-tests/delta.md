---
cairn: delta
change: two-level-tests
---

# Delta

## ADDED Requirements

### testing: Unit tests in src/

The items of a file are unit tested in its closing `mod tests`, public items included; failure policies (`is_connection_lost`, `SmtpSession::run`, `smtp_pim_auth_refused`) are pure decisions with unit tests; the crate-private io-pim coroutines are driven by hand there; `Send` properties are compile-time assertions.

### testing: One hand driver for the public coroutines

tests/scripted/mod.rs is the crate's one hand driver (`script`, `run`, `script_without_random`, `Scripted`, `replying`), answering every yield in process with no module standing in for a host.

### testing: Global instruments alone in their binary

tests/allocations.rs and tests/trace.rs, each alone in its binary, driven by hand.

### testing: Integration on real implementations

The operating system (tests/loopback.rs, run by default), the Stalwart container and the three test accounts (ignored, CI).

### testing: Fakes waiting on the owner

tests/client.rs (Q-A, Q-D) and tests/pim.rs (Q-F) keep their fakes for five tests bound to open owner questions, and for those only.

## MODIFIED Requirements

### client: Commands on any catalogue, scenario "Each command on a task of its own"

The scenario reads as the compile-time property it is: every `SmtpRunAsync` future is `Send`, the trait spelling it `impl Future + Send`, and a command lent a session builds a `Send` future. The exchange on an async catalogue stays tested by tests/client.rs `a_session_runs_on_an_async_catalogue` until Q-D is ruled.

## REMOVED Requirements

### testing: The scripted host

Replaced by "One hand driver for the public coroutines".

### testing: Commands run on test catalogues

The scripted net, replies and random modules are gone from tests/scripted/; the commands' behaviours are tested by hand, as pure decisions, or on the operating system.

### testing: Tests through the public API live in tests/

Replaced by "Unit tests in src/": src/ tests the items of its files, public ones included.
