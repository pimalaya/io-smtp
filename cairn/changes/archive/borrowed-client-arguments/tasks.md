---
cairn: tasks
change: borrowed-client-arguments
---

# Tasks

- [x] Reproduce: sending with paths borrowed from local strings fails to compile, blocking and async (tests/hosts.rs, E0597 and E0505)
- [x] Relax `'static` to `'_` on every argument of `smtp_client_commands!`
- [x] `cargo test --all-features`, `cargo clippy --all-targets --all-features`, `--no-default-features --features client` build
- [x] CHANGELOG, spec, log
