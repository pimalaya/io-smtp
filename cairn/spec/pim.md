---
cairn: spec
capability: pim
status: current
---

# io-pim backend

SMTP as a backend of io-pim's capability catalogue, behind the `pim` feature: `SmtpPimBackend` serves `mail.submit` over the application's vocabulary, which holds the network requests and what its secret source asks.

## Requirement: An io-pim backend

With the `pim` feature, `SmtpPimBackend` SHALL state `mail.submit` only, keep one session between submissions, check it with `RSET` before reuse, close the handle of a session that failed to start or failed a send, and forget its secret only when the server refused its authentication: the AUTH exchange ended on a refusal reply (`Rejected`, or `RejectedWithError` of OAUTHBEARER and XOAUTH2), or on a SCRAM server-final-message reporting `invalid-proof` or `unknown-user` (RFC 5802 section 7). Any other failure of a session (a network failure or a deadline passed, the end of the stream, a reply that does not parse, a challenge or the mechanism failing, another SCRAM server error, a step before or after the exchange) SHALL leave the secret where its source keeps it.

It SHALL refuse an envelope address SMTP cannot carry (`SmtpPimAddressError`) before any I/O, SHALL resolve its credentials through its io-pim secret source only when it opens a session, and SHALL never authenticate over a unix socket. It SHALL lend the send the bytes the params borrow, copying none itself: the send alone copies the message, and only to remove a `Bcc` or `Resent-Bcc` field. Its `close` SHALL send `QUIT` on the session it keeps, then close the handle. SCRAM-SHA-256 SHALL sit behind the `std` feature too, its client nonce drawn from the thread's random source at each session.

### Scenario: Two submissions on one session
- GIVEN a backend whose password is a command
- WHEN it submits two messages
- THEN the server sees one EHLO, one AUTH, one RSET and two MAIL FROM, and the command ran once

### Scenario: A session the server dropped
- GIVEN a backend whose kept session the server closed after the first message
- WHEN it submits a second message
- THEN its `RSET` fails, the handle is closed, and a new session (EHLO, AUTH) carries the message

### Scenario: A session the server is closing
- GIVEN a backend whose server answers the first `MAIL FROM` with 421
- WHEN it submits twice
- THEN the first fails with the refusal and its handle is closed, and a new session (EHLO, AUTH) carries the second message

### Scenario: A password the server refused
- GIVEN a backend whose password is a command kept in a memo, and a server answering AUTH with 535
- WHEN it submits twice
- THEN both fail, the handle of each session is closed, and the command ran twice

### Scenario: An authentication cut short
- GIVEN the same backend, and a server closing the connection at AUTH, or never answering it
- WHEN it submits twice
- THEN both fail with the `Send` error of the exchange (`Eof`, or `Net(TimedOut)` at the host's read timeout), and the command ran once

### Scenario: A SCRAM server error
- GIVEN a backend authenticating with SCRAM-SHA-256, its password a command kept in a memo, and a server ending the exchange on a server-final-message reporting an error
- WHEN it submits twice
- THEN both fail in the mechanism with that error, and the command ran twice for `invalid-proof` and `unknown-user`, once for `other-error` and `no-resources`
