---
cairn: delta
change: pre-merge-review
---

## ADDED Requirements

### Requirement: Cleartext credentials (auth)

A mechanism disclosing a reusable credential, meaning PLAIN, LOGIN, OAUTHBEARER and XOAUTH2, SHALL be refused by `smtp_session_start` (and so `smtp_session_open` and `SmtpClientStd::connect`) with `SmtpSessionOpenError::CleartextAuth`, naming the mechanism, before `AUTH` is written over a plain TCP transport not upgraded with STARTTLS, unless `SmtpSessionOpenOptions::allow_cleartext_auth` is set. Implicit TLS, a connection after a STARTTLS upgrade and a local socket count as protected. SCRAM-SHA-256, ANONYMOUS and EXTERNAL are unaffected. The rule and its wording are io-managesieve's. `smtp_authenticate`, run by the caller itself, does not check: the transport is the session's knowledge.

#### Scenario: PLAIN over plain TCP
- GIVEN an `smtp://` transport without STARTTLS and PLAIN credentials
- WHEN the session opens with the default options
- THEN it fails with `CleartextAuth(Plain)` after EHLO and writes no `AUTH`; with `allow_cleartext_auth` it authenticates

## MODIFIED Requirements

### Requirement: A failed transaction is reset (submission)

When the server refuses a recipient, every recipient, or the `DATA` command, `smtp_message_send` SHALL send `RSET` before it fails (RFC 5321 4.1.1.5), so the connection takes another `MAIL FROM`. Whether the server accepts or refuses the `RSET`, the send SHALL fail with the refusal that caused it. When the `RSET` was not written or its reply not read whole, the send SHALL fail with `SmtpMessageSendError::ResetFailed`, holding that refusal as `failure` and the RSET's failure as `cause` and source: the stream is out of step.

### Requirement: An exchange the client gives up is cancelled (auth)

The first paragraph gains: LOGIN prompted a third time is a refusal read whole, so when its `*` is not written or its reply not read whole the exchange SHALL fail with that failure (`SmtpAuthLoginError::Send`), telling the stream out of step, instead of the refusal.

### Requirement: A lost connection is told apart (errors)

`is_connection_lost` SHALL also be true for `SmtpMessageSendError::ResetFailed`, and false for `CleartextAuth`, a refusal before any write. The sentence saying a failed recovery comes back as the refusal and is not told lost is removed: a failed RSET is `ResetFailed`, a failed LOGIN cancellation its `Send` error. No error reports bytes past a greeting, which stay unread for the next reply.

### Requirement: The commands borrow their arguments (client)

The scenario calls `message_send`, the name of the one-call send method of both client traits (formerly `send`); auth.md's live requirement names `SmtpClient::message_send` likewise.

### Requirement: An error names its cause once (errors)

Every error SHALL be written by hand, its own `Display` and `Error` impls, with no derive crate.

## REMOVED Requirements
