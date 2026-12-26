---
cairn: log
change: starttls-refused-inside
landed: 2026-12-04
---

# STARTTLS refuses injected bytes itself, and the std client swaps its stream one way

The night audit of 2026-12-03 (finding 26) found that flat-io's `SmtpClientStd` kept STARTTLS leftovers in its read buffer across a swap of its public stream. Reproduced on 2223ac4 with a canned stream answering `220 ready\r\n500 injected\r\n`: `starttls` returned `Ok(14)`, and after `client.stream = Box::new(tls)` NOOP failed with `Rejected { code: 500, message: "injected" }`, the plaintext read as the TLS server's reply. On master the leftovers were a `Vec` dropped with the coroutine, so a caller ignoring them was safe; on flat-io the buffer outlives the coroutine.

Two changes close it, each enough for `SmtpClientStd` alone:

- `smtp_start_tls` refuses the bytes itself: it returns `Result<(), SmtpStartTlsError>` and fails with the new `SmtpStartTlsError::Injection` when any byte follows the 220 reply, leaving them unread. It reads its reply through `response_read` (cairn log 2026-12-04-bytes-past-a-reply-stay-unread), then a non-220 code is reported as `Rejected`, then a peek finding any unread byte fails with `Injection`, and only then does it succeed. `SmtpClient::starttls` and `SmtpClientAsync::starttls` return `()`, so a caller of either trait, `SmtpClientStd` or its own host, cannot upgrade past an injection by ignoring a number. `smtp_session_open` maps the error to its existing `SmtpSessionOpenError::StartTlsInjection`, kept so a session caller matches the same variant as before.
- `SmtpClientStd::stream` is private. `set_stream`, which drops the buffer, is the only way to replace the stream, and the new `stream_mut` lends `&mut dyn SmtpStream` for tuning (the `as_any_mut` downcast sirup uses for read timeouts). A `&mut dyn SmtpStream` cannot be reassigned to another boxed stream; a downcast to `&mut T` can still be overwritten by another `T`, which the docs name as unsupported.

**Breaking** (against 0.10.0 and the flat-io branch): `smtp_start_tls`, `SmtpClient::starttls` and `SmtpClientAsync::starttls` return `()` instead of a count (master returned the leftover bytes); `SmtpStartTlsError` has a new variant; `SmtpClientStd::stream` is no longer public, `client.stream.as_any_mut()` becomes `client.stream_mut().as_any_mut()` and `client.stream = Box::new(s)` becomes `client.set_stream(s)`.

Capabilities moved: client (new: "STARTTLS refuses bytes past its reply", "The std client swaps its stream and buffer together").

Existing tests changed: the STARTTLS unit tests asserting a count now assert `Injection` (or plain success), and still check the bytes left unread; seven renamed after what they check.

Verified: tests/hosts.rs `starttls_plaintext_is_never_read_from_the_next_stream` (STARTTLS over the injection fails with `Injection`, then `set_stream` and NOOP gets the new stream's `250`) failed on 2223ac4 in its compiling form (`starttls` returned `Ok(14)`), and a scratch copy with the merged tree's STARTTLS succeeding over bytes past the 220 failed it again; a unit test checks a rejection followed by bytes is reported as `Rejected`. `cargo test --all-features`, `cargo clippy --all-targets` with every feature, `client` only and no default feature, and `cargo doc --all-features` pass.
