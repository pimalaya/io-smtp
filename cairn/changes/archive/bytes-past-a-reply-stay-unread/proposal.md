---
cairn: change
id: bytes-past-a-reply-stay-unread
status: landed
created: 2026-12-04
---

# A reply reader takes its reply, nothing more

## Why

Night audit of 2026-12-03 (findings 21 and 29 of the flat-io audit). `response_read`, behind the greeting, `EHLO` and every command, waited until `SmtpResponse::is_complete` held on every unread byte, then consumed them all and parsed them as one reply. The outcome so depended on how the server's bytes were cut into reads: the greeting followed by an unasked `250 early` in one read failed with `ParseResponse("expected end of input, found '2' at byte 8")` and left the next command on EOF, while the same bytes in two reads gave a greeting and a NOOP reply. The previous engine (master, src/send.rs) did the same. Only a misbehaving or hostile server reaches it, the client never pipelining, but it contradicted the core's model, where the bytes a coroutine leaves unread survive it for the next one. The `SMTP_MAX_REPLY_LEN` bound had the same flaw: a short reply followed by more than 64 KiB of early bytes failed with `TooLarge`. STARTTLS alone framed by the end of the first reply, through a private `reply_end`.

Refusing the early bytes instead, with a dedicated error and a peek before each write, was weighed and left out: the bytes of an unasked reply may arrive after the next command was written, so a refusal still depends on timing, and it adds a public error variant for no power over a server that can lie in its replies anyway.

## What

- `response_read` finds the end of the first complete reply with `reply_end`, moved from STARTTLS into src/send.rs, consumes and parses those bytes alone, and leaves the rest unread in the host's buffer for the next reader. Its `is_complete` parameter goes.
- `SMTP_MAX_REPLY_LEN` bounds that reply: only its first 64 KiB are searched for the end, and `TooLarge` is returned when none is found there.
- `smtp_start_tls` reads its reply through `response_read`, then peeks at the bytes left unread to count them, so every reader frames replies the same way.
