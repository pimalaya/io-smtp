---
cairn: change
id: starttls-refused-inside
status: landed
created: 2026-12-04
---

# STARTTLS refuses injected bytes itself, and the std client swaps its stream one way

## Why

On flat-io, `smtp_start_tls` returned how many bytes the server sent past its 220 reply and left them unread in the host's buffer, and `SmtpClient::starttls` handed that count to the caller. `SmtpClientStd` keeps its read buffer across commands, yet its stream was a public field next to the private buffer. A caller that ignored a non-zero count and swapped the stream with `client.stream = Box::new(tls)` instead of `set_stream` had the plaintext read as the TLS server's reply: NOOP answered by an injected `500 injected` (night audit of 2026-12-03, finding 26). On master the leftovers were a `Vec` dropped with the coroutine, so ignoring them was harmless.

The secure behaviour depended on the caller checking a number and choosing the right one of two ways to swap the stream.

## What

- `smtp_start_tls` returns `Result<(), SmtpStartTlsError>` and fails with the new `SmtpStartTlsError::Injection` when any byte follows the 220 reply, leaving those bytes unread. `SmtpClient::starttls` and `SmtpClientAsync::starttls` return `()` with it; `smtp_session_open` lifts the error to its existing `SmtpSessionOpenError::StartTlsInjection`.
- `SmtpClientStd::stream` becomes private. `SmtpClientStd::stream_mut` lends `&mut dyn SmtpStream` to tune the stream (the `as_any_mut` downcast for a read timeout), and `set_stream`, which drops the buffer, is the only way to replace it.

Left out: a downcast through `stream_mut` still yields `&mut T`, so a caller can overwrite the stream with another value of the same concrete type; the docs name `set_stream` as the way to replace it.
