---
cairn: change
id: unconfirmed-data
status: landed
created: 2026-12-04
---

# A failure past the DATA terminator is told apart

## Why

Night audit of 2026-12-03 (finding 37 of the flat-io audit). `SmtpDataError` returned `Send` for every failure of the exchange, before the `.` line went out or after it. A host retrying a send must tell the two apart: after the terminator the server may have taken the message, and sending it again delivers it twice. On master the whole body went out in one write, so the hosts read the outcome from the bytes they wrote: the Android outbox treats a failure as uncertain when a write ended with `CRLF.CRLF`, neverest when write number `rcpts + 2` ended with `.\r\n`. On the flat core the body goes out in chunks of `WRITE_CHUNK`: from 64 KiB the `.` line ends a later write, or is cut across two (a message of 65,534 bytes ending with CRLF ends with a write of the single LF), so both rules miss and a connection lost after the dot sends the message again.

Keeping the terminator whole in the last write, as the finder offered, was left out: it keeps hosts reading bytes for a fact the coroutine knows, and any other write split breaks them again.

## What

- `SmtpDataError::Unconfirmed(#[source] SmtpCommandSendError)`: every body write succeeded and reading the reply to it failed, the inner error kept as the source.
- `smtp_data` writes the last pieces, then reads the reply through `response_read`, mapping its failure to `Unconfirmed`; a failed write stays `Send`.
- `SmtpMessageSendError` says the message may have reached the server after `Unconfirmed`; no `RSET` follows it, as before.
