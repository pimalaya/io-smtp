---
cairn: delta
change: one-command-error
---

## ADDED Requirements

### Requirement: One error for the commands with no failure of their own

A command with no failure of its own (HELO, MAIL FROM, RCPT TO, NOOP, RSET, QUIT) SHALL fail with `send::SmtpCommandError`: a struct holding `command`, the name of the command as its message prints it, and `failure`, a `SmtpCommandFailure`, either `Rejected { code, message }` for a reply refusing it, or `Send`, wrapping the base exchange. It SHALL read `SMTP <COMMAND> failed`, a rejection printing `: rejected <code> <message>` after it, and SHALL return the exchange error as its source. Those commands SHALL run on one crate-private step, `send::smtp_command_reply`, which names the command and turns a reply whose code the command does not accept into the rejection: no other code SHALL build the common error.

A command with a failure of its own SHALL keep its own error enum, with its own `Rejected` and `Send` variants where it has them (the greeting, EHLO, STARTTLS, DATA, the six AUTH exchanges; the raw passthrough has `Send` alone): none of them runs on that step.

`SmtpClientError` SHALL hold the common error in one variant, `Command(SmtpCommandError)`, with a `From`, so `run` takes those coroutines. `SmtpMessageSendError` SHALL hold it in `MailFrom` and in the `error` of `RcptTo`, and SHALL have no `From` for it: two variants holding the same error, each site maps by name.

#### Scenario: A command refused through the client
- GIVEN each of HELO, MAIL FROM, RCPT TO, NOOP, RSET and QUIT, and the MAIL FROM of a message send, answered `550 no` through a client
- WHEN its error chain is walked through `source()`
- THEN it reads `SMTP <COMMAND> failed: rejected 550 no` alone, naming the command sent, and the connection is kept

#### Scenario: A read timing out under each command
- GIVEN the same commands, their read failing with the host's `TimedOut`
- WHEN the error chain is walked through `source()`
- THEN it reads `SMTP <COMMAND> failed`, `SMTP command failed`, `Network request timed out`, and the connection is lost

## MODIFIED Requirements

### Requirement: A lost connection is told apart

`SmtpClientError::is_connection_lost` SHALL be true for a failure that may leave a reply, or part of one, on the stream: a network failure or a deadline passed, the end of the stream, a reply past `SMTP_MAX_REPLY_LEN` or that does not parse, `SmtpDataError::Unconfirmed`, bytes past a STARTTLS reply (`Injection`, `StartTlsInjection`), an AUTH exchange failing on a challenge or in its mechanism, a failed RSET after a refused transaction (`SmtpMessageSendError::ResetFailed`), `Transport` and `ConnectionLost`. It SHALL be true too for a command refused with 421, whatever the command or the step of a message send or of a session open: the server is closing the connection (RFC 5321 section 3.8). It SHALL be false for any other refusal read whole, for a success reply where an AUTH challenge was expected, and for a refusal before any write (`AlpnConflict`, `ProfileUnsupported`, `StartTlsOverTls`, `StartTlsOverUnix`, `UnsupportedMechanism`, the URL errors). No error reports bytes past a greeting, which stay unread for the next reply. A 421 failing no command is not told: the reply `smtp_raw` returns as its answer, and the reply to the `RSET` a message send recovers with.

Every variant of `SmtpClientError`, and of each coroutine error it holds, SHALL be classed by name, with no wildcard over them.

(Scenarios unchanged.)

### Requirement: A refused recipient is named

By default `smtp_message_send` SHALL send to every recipient or to none: at the first `RCPT TO` the server refuses it SHALL stop and fail with `SmtpMessageSendError::RcptTo`, carrying the forward path of that recipient, boxed so the error stays under 128 bytes, and the `SmtpCommandError` of its `RCPT TO`, which holds the reply.

With `SmtpMessageSendOptions::skip_refused_recipients` it SHALL go on with the next recipient, send the message to those the server accepted, and complete with the list of the refused ones, each a `SmtpMessageSendRefusal` (forward path, code, text). When the server refused them all it SHALL send no `DATA` and fail with `SmtpMessageSendError::NoRecipient`, carrying that list. Without the option the list a successful send completes with is empty.

#### Scenario: The second of three recipients is unknown
- GIVEN recipients `c@x`, `d@x`, `e@x`, default options and a server answering `550 5.1.1 User unknown` to `d@x`
- WHEN the message is sent
- THEN the send fails with `RcptTo { forward_path: <d@x>, error }`, `error` naming `RCPT TO` and holding `Rejected { code: 550, .. }`, and `e@x` is never declared

(The other scenario unchanged.)

## REMOVED Requirements
