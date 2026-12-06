---
cairn: tasks
change: deadlines-and-lost-connection
---

- [x] `SMTP_READ_TIMEOUT` (60 s), `SmtpClientStdConnectOptions::read_timeout` and its written `Default`
- [x] `connect` sets the host's read, connect and write timeouts from it (pimalaya-stream's `NetHost::set_read_timeout`, connect-and-write-deadlines)
- [x] `SmtpClientError::ConnectionLost`, `is_connection_lost`; `SmtpClientStd::run` refusing every command once one lost the connection
- [x] The `SmtpClient` and `SmtpClientAsync` docs: reads ask no timeout, and the lost-connection rule for an implementor of `run`
- [x] Tests seen failing on the options and variant stored only (both blocked past 10 s): `connect::a_silent_server_fails_the_connect_at_its_read_deadline`, `connect::a_command_after_a_lost_connection_is_refused_unwritten` (the late reply would have answered the next command; nothing is written after the loss)
- [x] Mutation checks: the host's read timeout left `None` fails both; the lost flag never set fails `a_command_after_a_lost_connection_is_refused_unwritten` and `starttls_plaintext_blocks_the_upgrade_after_it`
- [x] `the_connection_is_lost_mid_reply_only`: the classification, lost and kept
- [x] `starttls_plaintext_blocks_the_upgrade_after_it` kept under its name: the upgrade asked after the injection in another run is now refused with `ConnectionLost`, so the `TlsUpgradeUnread(14)` assertion moved to an upgrade asked in the same run as the STARTTLS, on a second connection; every assertion kept
- [x] CHANGELOG
- [x] Owner review: landing accepted on 2026-12-06, the owner reviewing the folded spec diff
- [ ] Carry the failure of a recovery (AUTH cancel, RSET after a refusal) so `is_connection_lost` sees it (see the proposal, "Found, not fixed here"; open past landing, a follow-up with its own trigger, the gap stated in cairn/spec/errors.md)
- [x] Fold into cairn/spec/client.md and cairn/spec/errors.md with std-client-on-net-host, log, archive (2026-12-06)
