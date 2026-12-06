---
cairn: delta
change: auth-failure-keeps-the-secret
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: An io-pim backend

With the `pim` feature, `SmtpPimBackend` SHALL state `mail.submit` only, keep one session between submissions, check it with `RSET` before reuse, close the handle of a session that failed to start or failed a send, and forget its secret only when the server refused its authentication: the AUTH exchange ended on a refusal reply (`Rejected`, or `RejectedWithError` of OAUTHBEARER and XOAUTH2), or on a SCRAM server-final-message reporting `invalid-proof` or `unknown-user` (RFC 5802 section 7). Any other failure of a session (a network failure or a deadline passed, the end of the stream, a reply that does not parse, a challenge or the mechanism failing, another SCRAM server error, a step before or after the exchange) SHALL leave the secret where its source keeps it.

(The second paragraph and the scenarios already there are unchanged.)

#### Scenario: A password the server refused
- GIVEN a backend whose password is a command kept in a memo, and a server answering AUTH with 535
- WHEN it submits twice
- THEN both fail, the handle of each session is closed, and the command ran twice

#### Scenario: An authentication cut short
- GIVEN the same backend, and a server closing the connection at AUTH, or never answering it
- WHEN it submits twice
- THEN both fail with the `Send` error of the exchange (`Eof`, or `Net(TimedOut)` at the host's read timeout), and the command ran once

#### Scenario: A SCRAM server error
- GIVEN a backend authenticating with SCRAM-SHA-256, its password a command kept in a memo, and a server ending the exchange on a server-final-message reporting an error
- WHEN it submits twice
- THEN both fail in the mechanism with that error, and the command ran twice for `invalid-proof` and `unknown-user`, once for `other-error` and `no-resources`

## REMOVED Requirements
