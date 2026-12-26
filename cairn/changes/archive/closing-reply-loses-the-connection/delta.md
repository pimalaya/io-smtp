---
cairn: delta
change: closing-reply-loses-the-connection
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: A lost connection is told apart

`SmtpClientError::is_connection_lost` SHALL be true for a failure that may leave a reply, or part of one, on the stream: a network failure or a deadline passed, the end of the stream, a reply past `SMTP_MAX_REPLY_LEN` or that does not parse, `SmtpDataError::Unconfirmed`, bytes past a STARTTLS reply (`Injection`, `StartTlsInjection`), an AUTH exchange failing on a challenge or in its mechanism, a failed RSET after a refused transaction (`SmtpMessageSendError::ResetFailed`), `Transport` and `ConnectionLost`. It SHALL be true too for a command refused with 421, whatever the command or the step of a message send or of a session open: the server is closing the connection (RFC 5321 section 3.8). It SHALL be false for any other refusal read whole, for a success reply where an AUTH challenge was expected, and for a refusal before any write (`AlpnConflict`, `ProfileUnsupported`, `StartTlsOverTls`, `StartTlsOverUnix`, `UnsupportedMechanism`, the URL errors). No error reports bytes past a greeting, which stay unread for the next reply. A 421 failing no command is not told: the reply `smtp_raw` returns as its answer, and the reply to the `RSET` a message send recovers with.

#### Scenario: A command refused with 421
- GIVEN each client command, a message send and a session start, refused at each of their steps with `421`, `450` then `550`
- WHEN `is_connection_lost` reads their errors
- THEN it is true for the 421 and false for the two others

### Requirement: A stream out of step refuses every command

(Text unchanged, one scenario added.)

#### Scenario: A command after a 421
- GIVEN an `SmtpClientStd` whose `NOOP` the server refused with `421`, the connection left open
- WHEN it sends another `NOOP`
- THEN it fails with `ConnectionLost` and the server receives nothing more

### Requirement: An io-pim backend

(Text unchanged, one scenario added.)

#### Scenario: A session the server is closing
- GIVEN a backend whose server answers the first `MAIL FROM` with 421
- WHEN it submits twice
- THEN the first fails with the refusal and its handle is closed, and a new session (EHLO, AUTH) carries the second message

## REMOVED Requirements
