---
cairn: spec
capability: errors
status: current
---

# Errors

How the errors of this crate read once printed, link by link through `source()`.

## Requirement: An error names its cause once

An error of this crate wrapping another error SHALL print its own level only and SHALL return the wrapped error from `source()`, or SHALL be transparent, printing the inner error's message and returning the inner error's source. No error SHALL print the message of an error it returns as a source. Every error SHALL be written by hand, its own `Display` and `Error` impls, with no derive crate. A variant holding a cause opaque to the caller (a parser's message, a reply's text, the payload of an error challenge) MAY print it. Every error message SHALL start with a capital and SHALL NOT end with a dot.

### Scenario: A read fails under a command
- GIVEN a client whose stream fails a read with `peer reset`
- WHEN it sends `NOOP`
- THEN the error chain reads `SMTP NOOP failed`, `SMTP command failed`, `Network request failed`, `peer reset`

### Scenario: A recipient's step fails under send
- GIVEN a client whose server accepts `MAIL FROM`, then whose stream fails a read with `peer reset`
- WHEN it sends a message to `b@localhost`
- THEN the error chain reads `Recipient <b@localhost>`, `SMTP RCPT TO failed`, `SMTP command failed`, `Network request failed`, `peer reset`

## Requirement: One error for the commands with no failure of their own

A command with no failure of its own (HELO, MAIL FROM, RCPT TO, NOOP, RSET, QUIT) SHALL fail with `send::SmtpCommandError`: a struct holding `command`, the name of the command as its message prints it, and `failure`, a `SmtpCommandFailure`, either `Rejected { code, message }` for a reply refusing it, or `Send`, wrapping the base exchange. It SHALL read `SMTP <COMMAND> failed`, a rejection printing `: rejected <code> <message>` after it, and SHALL return the exchange error as its source. Those commands SHALL run on one crate-private step, `send::smtp_command_reply`, which names the command and turns a reply whose code the command does not accept into the rejection: no other code SHALL build the common error.

A command with a failure of its own SHALL keep its own error enum, with its own `Rejected` and `Send` variants where it has them (the greeting, EHLO, STARTTLS, DATA, the six AUTH exchanges; the raw passthrough has `Send` alone): none of them runs on that step.

`SmtpClientError` SHALL hold the common error in one variant, `Command(SmtpCommandError)`, with a `From`, so `run` takes those coroutines. `SmtpMessageSendError` SHALL hold it in `MailFrom` and in the `error` of `RcptTo`, and SHALL have no `From` for it: two variants holding the same error, each site maps by name.

### Scenario: A command refused through the client
- GIVEN each of HELO, MAIL FROM, RCPT TO, NOOP, RSET and QUIT, and the MAIL FROM of a message send, answered `550 no` through a client
- WHEN its error chain is walked through `source()`
- THEN it reads `SMTP <COMMAND> failed: rejected 550 no` alone, naming the command sent, and the connection is kept

### Scenario: A read timing out under each command
- GIVEN the same commands, their read failing with the host's `TimedOut`
- WHEN the error chain is walked through `source()`
- THEN it reads `SMTP <COMMAND> failed`, `SMTP command failed`, `Network request timed out`, and the connection is lost

## Requirement: A lost connection is told apart

`SmtpClientError::is_connection_lost` SHALL be true for a failure that may leave a reply, or part of one, on the stream: a network failure or a deadline passed, the end of the stream, a reply past `SMTP_MAX_REPLY_LEN` or that does not parse, `SmtpDataError::Unconfirmed`, bytes past a STARTTLS reply (`Injection`, `StartTlsInjection`), an AUTH exchange failing on a challenge or in its mechanism, a failed RSET after a refused transaction (`SmtpMessageSendError::ResetFailed`), `Transport` and `ConnectionLost`. It SHALL be true too for a command refused with 421, whatever the command or the step of a message send or of a session open: the server is closing the connection (RFC 5321 section 3.8). It SHALL be false for any other refusal read whole, for a success reply where an AUTH challenge was expected, and for a refusal before any write (`AlpnConflict`, `ProfileUnsupported`, `StartTlsOverTls`, `StartTlsOverUnix`, `UnsupportedMechanism`, the URL errors). No error reports bytes past a greeting, which stay unread for the next reply. A 421 failing no command is not told: the reply `smtp_raw` returns as its answer, and the reply to the `RSET` a message send recovers with.

Every variant of `SmtpClientError`, and of each coroutine error it holds, SHALL be classed by name, with no wildcard over them.

### Scenario: A NOOP timing out, then one refused
- GIVEN a `NOOP` whose read timed out, and a `NOOP` refused with `550 no`
- WHEN `is_connection_lost` reads their errors
- THEN it is true for the first and false for the second

### Scenario: A command refused with 421
- GIVEN each client command, a message send and a session start, refused at each of their steps with `421`, `450` then `550`
- WHEN `is_connection_lost` reads their errors
- THEN it is true for the 421 and false for the two others
