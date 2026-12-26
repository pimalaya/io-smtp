---
cairn: change
id: borrowed-client-arguments
status: landed
created: 2026-12-04
---

# The client commands borrow their arguments

## Why

Found porting himalaya onto the flat-io engine (night audit of 2026-12-03 and 2026-12-04, finding 40). The methods of `SmtpClient` and `SmtpClientAsync` take their paths, domains, parameters and raw command as `'static` values (`SmtpReversePath<'static>`, `Vec<SmtpForwardPath<'static>>`, `SmtpEhloDomain<'static>`, `Cow<'static, str>`). On master the bound came from the engine: each coroutine was a struct owning its state, so it had to own its arguments. On flat-io a command is an async fn that borrows its arguments for the call, and the client runs it to completion before returning: the bound no longer protects anything.

The cost is on the caller. On master, a caller holding borrowed paths used `SmtpMessageSend::new`, which made them `'static` itself; that struct is gone on flat-io. himalaya's natural port, `client.send(mail_from, rcpt_to, &message, options)` with paths parsed from its envelope, fails with four E0597. Its workarounds are an `into_static` copy of every path, or calling `message::smtp_message_send` with `client::IO` and `client::HANDLE`, the client's internals.

## What

- Every argument of the command surface that carried `'static` takes any lifetime (`'_`): `ehlo`, `helo`, the six `auth_*` methods, `mail`, `rcpt`, `raw` and `send`. The values are still taken by value, so every existing call compiles unchanged; only the lifetime is relaxed.
- Return types stay `'static`: the replies are owned.
- `SmtpMessageSendOptions` keeps its `'static` parameters: it is a settings struct an application builds once, and the finding is about the envelope.
- Two tests in tests/hosts.rs, a blocking and a tokio host, send with paths parsed from strings an `Envelope` owns and drop it after the client. Both fail to compile against the `'static` signatures (E0597, E0505).
