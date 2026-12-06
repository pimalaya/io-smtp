---
cairn: spec
capability: pim
status: current
---

# io-pim backend

SMTP as a backend of io-pim's capability catalogue, behind the `pim` feature: `SmtpPimBackend` serves `mail.submit` over the application's vocabulary, which holds the network requests and what its secret source asks.

## Requirement: An io-pim backend

With the `pim` feature, `SmtpPimBackend` SHALL state `mail.submit` only, keep one session between submissions, check it with `RSET` before reuse, close the handle of a session that failed to start or failed a send, and forget its secret when the server refused its authentication.

It SHALL refuse an envelope address SMTP cannot carry (`SmtpPimAddressError`) before any I/O, SHALL resolve its credentials through its io-pim secret source only when it opens a session, and SHALL never authenticate over a unix socket. Its `close` SHALL send `QUIT` on the session it keeps, then close the handle. SCRAM-SHA-256 SHALL sit behind the `std` feature too, its client nonce drawn from the thread's random source at each session.

### Scenario: Two submissions on one session
- GIVEN a backend whose password is a command
- WHEN it submits two messages
- THEN the server sees one EHLO, one AUTH, one RSET and two MAIL FROM, and the command ran once

### Scenario: A session the server dropped
- GIVEN a backend whose kept session the server closed after the first message
- WHEN it submits a second message
- THEN its `RSET` fails, the handle is closed, and a new session (EHLO, AUTH) carries the message
