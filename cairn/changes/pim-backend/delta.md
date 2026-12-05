---
cairn: delta
change: pim-backend
---

## ADDED Requirements

### Requirement: A session started on a connection

`smtp_session_connect` SHALL connect as the transport says and return the handle; `smtp_session_start` SHALL run the greeting, EHLO, STARTTLS and authentication on it. `smtp_session_open` SHALL run both.

#### Scenario: A session failing to start
- GIVEN a connection whose authentication the server refuses
- WHEN `smtp_session_start` fails
- THEN the caller still holds the handle, and may close it

### Requirement: An io-pim backend

With the `pim` feature, `SmtpPimBackend` SHALL state `mail.submit` only, keep one session between submissions, check it with `RSET` before reuse, close the handle of a session that failed to start or failed a send, and forget its secret when the server refused its authentication.

#### Scenario: Two submissions on one session
- GIVEN a backend whose password is a command
- WHEN it submits two messages
- THEN the server sees one EHLO, one AUTH, one RSET and two MAIL FROM, and the command ran once
