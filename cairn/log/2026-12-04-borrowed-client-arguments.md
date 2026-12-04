---
cairn: log
change: borrowed-client-arguments
landed: 2026-12-04
---

# The client commands borrow their arguments

Found porting himalaya onto flat-io (night audit, finding 40): the `SmtpClient` and `SmtpClientAsync` methods required `'static` paths, a bound left from the engine where each coroutine was a struct owning its arguments. With `SmtpMessageSend::new` gone, a caller sending with paths parsed from its own envelope had to copy them with `into_static` or call `message::smtp_message_send` with `client::IO` and `client::HANDLE`.

**Every argument** of the command surface that carried `'static` now takes `'_`: `ehlo`, `helo`, the `auth_*` methods, `mail`, `rcpt`, `raw`, `send`. Arguments are still taken by value, so existing calls compile unchanged. Return types and `SmtpMessageSendOptions` stay `'static`.

Verified: two tests in tests/hosts.rs (blocking and tokio hosts sending with borrowed paths) fail to compile against the old signatures (E0597, E0505) and pass now; `cargo test --all-features` and clippy green.

Spec updated: `client` (ADDED: "The commands borrow their arguments").
