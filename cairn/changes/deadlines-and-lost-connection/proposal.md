---
cairn: change
id: deadlines-and-lost-connection
status: active
created: 2026-12-06
---

# The std client waits a minute at most, and refuses a stream out of step

## Why

The port onto io-free (std-client-on-net-host) left `SmtpClientStd` with no deadline at all: its coroutines read with no timeout, its pump passed that on unchanged, and `connect` built a `NetHost` with no connect or write timeout. v0.10.0 waited 60 s at most through pimalaya-stream 0.4's `Retry`, so a server that accepts and never greets, or goes silent after a command, now blocks a client for ever. The Himalaya review of 2026-12-06 proved it end to end: `message send` (with and without a Sent copy) and `account check` against a silent loopback SMTP server were still running after 70 s. io-managesieve's std client has had a read timeout of 60 s since its own port, applied to the connect and the writes too.

A deadline brings the second defect with it. SMTP has no tags: a reply is the one following its command. A read timing out mid-reply leaves the rest of that reply on the stream, where it would answer the next command (a late `250` taken as the answer to `MAIL FROM`, or a `DATA` reply landing on the next transaction). io-managesieve answers that with `is_connection_lost` and a client refusing every command once one lost the stream; io-smtp had neither, nor any word for an implementor of `run`.

## What

- `SmtpClientStdConnectOptions::read_timeout: Option<Duration>`, defaulting to the new `SMTP_READ_TIMEOUT` of 60 s, set by `connect` as the host's read, connect and write timeouts (pimalaya-stream's `NetHost::set_read_timeout`, `set_connect_timeout`, `set_write_timeout`). A read asking its own timeout keeps it. `None` waits for ever, as before. The options lose their derived `Default` for a written one.
- `SmtpClientError::ConnectionLost` and `SmtpClientError::is_connection_lost`: a failure that may leave a reply, or part of one, on the stream (a network failure or a deadline passed, the end of the stream, a reply too long or that does not parse, `SmtpDataError::Unconfirmed`, bytes past a greeting or a STARTTLS reply, an AUTH exchange failing on a challenge or in its mechanism, the implementor's transport). A refusal read whole, or one before any write, loses nothing.
- `SmtpClientStd` refuses every command unwritten with `ConnectionLost` once one lost the connection; a new `connect` reconnects.
- The `SmtpClient` and `SmtpClientAsync` docs tell an implementor of `run` that the coroutines read with no timeout, and that it must refuse every command once one lost the connection, in io-managesieve's words.

## Consumers

- Himalaya sends through its own host implementing `SmtpClient` (its one-io-free-host change), with the same deadline and the same lost flag.
- A caller building `SmtpClientStdConnectOptions` as a literal names the new field or takes `..Default::default()`; one matching `SmtpClientError` exhaustively gets a new variant.
- After a STARTTLS refused for bytes past its `220`, the std client refuses the upgrade asked next with `ConnectionLost`; io-free's `TlsUpgradeUnread` still refuses an upgrade asked in the same run.

## Found, not fixed here

- A recovery a coroutine sends after a refusal is not seen when it fails: the `*` cancelling an AUTH LOGIN password prompt answered `334`, and the `RSET` of a message send after a refused recipient or DATA. The refusal comes back as is (pinned by `keeps_the_first_error_when_rset_fails` and `invalid_challenge_is_cancelled_with_the_challenge_error`), so `is_connection_lost` cannot tell a stream left out of step by a timed-out RSET or cancel. Trigger: the next change to message.rs or rfc4954/exchange.rs; the fix is to carry the recovery's failure beside the refusal.
- The `pim` backend runs on its application's host, which owns the deadline: nothing changes there.
