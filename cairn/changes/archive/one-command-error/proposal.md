---
cairn: change
id: one-command-error
status: landed
created: 2026-12-07
---

# One command error

## Why

The owner ruled on 2026-12-06: one error type per protocol for the command errors made only of the shared variants, the others wrapping it.

Six of the twenty coroutine errors of this crate held `Rejected { code, message }` and `Send(SmtpCommandSendError)` and nothing else, each with its own `Display`, `Error` and `From`, and `SmtpClientError` held for each a variant, two arms, a `From` and a line or two of `is_connection_lost`. The six blocks said the same thing but for the name of the command.

io-managesieve went first on 2026-12-07 and is the template. This crate takes the narrow scope the design pass of 2026-12-07 recommends: the six pure enums, nothing else.

## What

- `send::SmtpCommandError { command: &'static str, failure: SmtpCommandFailure }` and `send::SmtpCommandFailure`, holding `Rejected { code, message }` or `Send(SmtpCommandSendError)`. The struct prints the messages of before to the letter (`SMTP NOOP failed: rejected 550 no`, `SMTP NOOP failed`) and returns the exchange error as its source, so no chain moves.
- `send::smtp_command_reply(command, reply, accepted)`, crate-private: it names the command and turns a reply whose code is not one of `accepted` into the rejection. It takes the reply, not the bytes, so the write path is untouched. It is the only place building the common error.
- The six enums of HELO, MAIL FROM, RCPT TO, NOOP, RSET and QUIT go: their coroutines return the common error.
- `SmtpMessageSendError::MailFrom` and `RcptTo { error }` hold it. Two variants holding the same error, the composite gets no `From` for it: each site maps by name.
- `SmtpMessageSendError::RcptTo` boxes its forward path. The common error is 16 bytes larger than the enum it replaces (the name of the command), which brought the variant, and the client error with it, to the 128 bytes clippy's `result_large_err` refuses. The family boxes in that case (io-gmail's `GmailSendError::Api`, 2026-12-06). The path is boxed, not the error, so a caller still matches the failure in place.
- STARTTLS, DATA, EHLO, the greeting, the six AUTH errors and the raw passthrough keep their shape: none of them runs on that step.
- `SmtpClientError` holds one `Command(SmtpCommandError)` in place of the six variants, with one `From`: 18 variants become 13, 14 `From` impls 9. `is_connection_lost` answers as before, through one `command_lost` helper where it had ten arms and two helpers, and no match under it ends in a wildcard any more.

## Out of scope

- Wrapping the common error in the other enums (STARTTLS, the AUTH errors): with two shared variants a wrapper trades two for one, as the design pass measured.
- Renaming `SmtpCommandSendError` to `SmtpSendError`, as io-imap has `ImapSendError`.
- The names (`SmtpCommandError`, `SmtpCommandFailure`, `command`, `failure`, `Command`) are the design's, which the owner has not confirmed yet.
