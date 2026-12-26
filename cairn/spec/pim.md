---
cairn: spec
capability: pim
status: current
---

# io-pim binding

SMTP as a backend of io-pim's capability catalogue, behind the `pim` feature: `SmtpPimConfig` serves `submit` on the `SmtpSession` its caller lends, opened with the password or token given in clear.

## Requirement: The binding is the configuration

With the `pim` feature, `SmtpPimConfig` (its transport, the EHLO domain, its `SmtpSessionOpenOptions` and an optional io-pim `PimSasl`) SHALL implement io-pim's `PimBackend` with `type Session = SmtpSession` and `KEEP` false, so that its caller closes the session after each call, `PimSessionOpen`, `PimCapabilities` and `PimSubmit` in its `Send` variant, each future `Send`. `submit` SHALL take `&self`, the `SmtpSession` its caller lends (`&mut`) and `PimSubmitParams`, and give `PimSubmitOutput`. The binding SHALL hold no session and ask its host no secret. `PimCapabilities::CAPABILITIES` SHALL declare `submit` in full and `submit.copy` in part; every other capability trait SHALL keep io-pim's default, answering `Unsupported`.

### Scenario: A session closed after each call
- GIVEN an io-pim endpoint over an `SmtpPimConfig`
- WHEN it submits two messages
- THEN each submission opens a session and closes it after the call, `KEEP` being false

## Requirement: The session opens with the secret in clear

`PimSessionOpen::session_open(io, secret)` SHALL connect to the configured transport, then start the session (greeting, EHLO, STARTTLS as configured, AUTH) with the credentials `PimSasl::creds` builds from `secret`, given in clear, its host and its port, and give the session the capability lines of the last EHLO; over a unix socket, or without `sasl`, it SHALL authenticate with none. A start failing SHALL close the stream it connected, and SHALL fail coded `secret` when the server refused the credentials: the AUTH exchange of LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 or SCRAM-SHA-256 ended on a refusal reply (`Rejected`, or `RejectedWithError` of OAUTHBEARER and XOAUTH2). Any other failure of the connect or the start SHALL be coded `session`.

### Scenario: The secret given in clear
- GIVEN a configuration authenticating with PLAIN as `me`, and a server advertising `AUTH PLAIN`
- WHEN `session_open` runs with the secret `pass`
- THEN the lines written are the connect, `EHLO client.x` and `AUTH PLAIN AG1lAHBhc3M=`

### Scenario: Credentials refused
- GIVEN the same configuration
- WHEN the server answers the AUTH with 535
- THEN `session_open` fails coded `secret` and the stream is closed

### Scenario: A start failing otherwise
- GIVEN the same configuration
- WHEN the server greets with 554, or the stream ends before the greeting
- THEN `session_open` fails coded `session` and the stream is closed

## Requirement: The session is told lost and closed

`SmtpSession` SHALL implement io-pim's `PimSession`: `is_lost` true once a command lost the connection, `handles` its one stream. `session_keep` SHALL keep io-pim's default, doing nothing. `session_close` SHALL send `QUIT` unless the session is lost, wait for its reply 5 seconds at most, or as long as the host waits on any read when it takes no deadline (io-net's `NetTimeoutRefused`), whatever the reply says, then close its stream in any case, failing with the `QUIT` failure first, else the close's, coded `session`. A submission on a lost session SHALL fail without writing a line nor asking a connection.

### Scenario: A session closed
- GIVEN an open session
- WHEN `session_close` runs
- THEN the lines written are `QUIT` then the close of the stream, and a lost session is only closed

### Scenario: A session closed on a host without deadlines
- GIVEN a host refusing a read for the deadline it asks
- WHEN `session_close` runs
- THEN the reply to `QUIT` is read without one, then the stream is closed, and a read failing with the stream is not made again

### Scenario: A lost session
- GIVEN a session a command lost
- WHEN `submit` runs on it
- THEN it fails with no line written and no connection asked

## Requirement: A submission

`submit` SHALL read the envelope off the header, the first `From:` address and every `To:`, `Cc:` and `Bcc:` one in header order, and SHALL refuse coded `message-invalid`, before any I/O, a message lacking either, an address holding a control character (checked first), or one SMTP cannot carry. It SHALL send the message on the session lent, lending the send the bytes `PimSubmitParams::message` borrows and copying none itself: the send alone copies the message, and only to remove a `Bcc` or `Resent-Bcc` field. The session SHALL be left open. A recipient the server refused SHALL fail coded `recipient-refused`, its reply text with each control or bidi character replaced by U+FFFD; any other failure of the send SHALL be coded `backend`. Both SHALL keep the `SmtpClientError` as the origin of the `PimError`, so that a host tells a refusal for good, a refusal for now and a message sent whose reply was lost (`SmtpDataError::Unconfirmed`). `PimSubmitOutput` SHALL carry no id.

### Scenario: A blind copy
- GIVEN a message from `a@x` to `b@x` with `Bcc: c@x`
- WHEN `submit` sends it
- THEN the lines written are `MAIL FROM:<a@x>`, `RCPT TO:<b@x>`, `RCPT TO:<c@x>`, then `DATA` and the message without its `Bcc:` field, and the output has no id

### Scenario: An envelope SMTP cannot carry
- GIVEN a message with no `From:`, one with no recipient, or one to `a@`
- WHEN `submit` runs
- THEN it fails coded `message-invalid` and nothing is written

### Scenario: A recipient refused
- GIVEN a server answering `RCPT TO` with 550 and a reply text holding U+202E and a tab
- WHEN `submit` runs
- THEN it fails coded `recipient-refused` with both characters replaced, `RSET` is sent and the session is not lost

### Scenario: A reply lost
- GIVEN a server closing the connection once the body of the message was written
- WHEN `submit` runs
- THEN it fails coded `backend`, its origin `SmtpDataError::Unconfirmed`

## Requirement: SCRAM with the pim feature

The `pim` feature SHALL enable `scram`, so that the binding builds without the default features. A configuration authenticating with `PimSasl::ScramSha256` SHALL hand the session an empty client nonce, which `smtp_auth_scram_sha256` draws from its host's random bytes at each `session_open`; a host failing to give them SHALL fail the open coded `session`, its stream closed.

### Scenario: A build with pim alone
- GIVEN a build with `--no-default-features --features pim`
- WHEN the crate compiles
- THEN it compiles, the SCRAM-SHA-256 refusal matched by `session_open` being in scope
