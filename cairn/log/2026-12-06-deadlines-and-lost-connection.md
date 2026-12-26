---
cairn: log
change: deadlines-and-lost-connection
landed: 2026-12-06
status: landed
---

# The std client waits a minute at most, and refuses a stream out of step

`SmtpClientStdConnectOptions::read_timeout`, defaulting to `SMTP_READ_TIMEOUT` (60 s), is set by `connect` as the read, connect and write timeouts of its `NetHost`. `SmtpClientError::is_connection_lost` tells a failure that may leave a reply on the stream, and `SmtpClientStd` refuses every command after one with `SmtpClientError::ConnectionLost`, unwritten; the trait docs ask the same of an implementor of `run`.

Folded last of the four. Combined texts:

- "The std client answers with pimalaya-stream's host" (client): this change's MODIFIED text over std-client-on-net-host's, under family-alignment's group answer (see the std-client-on-net-host log).
- "A stream out of step refuses every command": split in two, the classification of `is_connection_lost` going to errors.md as "A lost connection is told apart", with family-alignment's `ProfileUnsupported` and the success reply where an AUTH challenge was expected (`ExpectedContinuationRequest`, kept by `SmtpAuthLost`) added to the errors that lose nothing, "bytes past a greeting" dropped from the lost failures, no greeting error telling such bytes (the doc of `is_connection_lost` in src/client.rs still says it), and the recovery gap of the proposal stated as current behaviour; the refusal by the client and the trait docs staying in client.md. The "no timeout" sentence of the docs is already family-alignment's "One vocabulary over io-free's network group".

Capabilities moved: client ("The std client waits a minute at most" and "A stream out of step refuses every command" added, "End-to-end connect" naming `read_timeout`), errors ("A lost connection is told apart" added).

Left open: carrying the failure of a recovery (the `*` cancelling an AUTH LOGIN prompt, the `RSET` after a refusal) so `is_connection_lost` sees it; its trigger is the next change to src/message.rs or src/rfc4954/exchange.rs.

Verified by tests/hosts.rs `connect::a_silent_server_fails_the_connect_at_its_read_deadline`, `connect::a_command_after_a_lost_connection_is_refused_unwritten`, `the_connection_is_lost_mid_reply_only` and `starttls_plaintext_blocks_the_upgrade_after_it`.
