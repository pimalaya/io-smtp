---
cairn: change
id: closing-reply-loses-the-connection
status: landed
created: 2026-12-06
---

# A command refused with 421 loses the connection

## Why

A server closing the session answers 421 (RFC 5321 sections 3.8 and 4.2.2: service not available, closing transmission channel). The message send already knows it, sending no `RSET` after one (src/message.rs). `SmtpClientError::is_connection_lost` did not: it answered false for a refusal carrying 421, as for any refusal read whole, so `SmtpClientStd` took the next command, wrote it to a stream the server had closed and failed with an end of stream that hid the cause. Found by the audit of coroutine-v2 of 2026-12-06.

## What

- `is_connection_lost` is true for a refusal carrying 421, whatever the command: the greeting, EHLO, HELO, STARTTLS, every AUTH mechanism, MAIL FROM, RCPT TO, DATA (the command and the body), NOOP, RSET, QUIT, and the same steps inside a message send and a session open. Every other answer is as before.
- `SmtpClientStd` therefore refuses the next command unwritten with `ConnectionLost`, as after an end of stream.
- `SmtpPimBackend` needed nothing: it closes the handle of a session after any failed send or start, and reopens a kept session whose `RSET` is refused. A test now says so for a 421.

## Consumers

- An implementor of `SmtpClient::run` or `SmtpClientAsync::run` following the lost-connection rule gets the 421 through `is_connection_lost` with no change of its own.
- A caller that kept using a client after a command refused with 421 now gets `ConnectionLost` at once, and reconnects.

## Found, not fixed here

- `smtp_raw` returns a 421 as its answer, any reply code being one: no error tells it, so the std client takes the next command.
- The `RSET` a message send recovers with, when refused with 421, leaves the first refusal as is: `SmtpMessageSendError::ResetFailed` holds a `SmtpCommandSendError`, which carries no reply. Telling it needs a change of that type.
