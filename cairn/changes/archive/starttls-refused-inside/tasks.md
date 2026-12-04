---
cairn: tasks
change: starttls-refused-inside
---

# Tasks

- [x] Reproduce: `SmtpClientStd` over `220 ready\r\n500 injected\r\n`, `starttls` returns `Ok(14)`; swapping the public field and sending NOOP gets `Rejected { code: 500, message: "injected" }`
- [x] Add `SmtpStartTlsError::Injection`, make `smtp_start_tls` and `starttls` return `()`, map the error in `smtp_session_open`
- [x] Make `SmtpClientStd::stream` private, add `SmtpClientStd::stream_mut`
- [x] Move the STARTTLS unit tests from the count to the error, keeping the unread-bytes checks
- [x] Test: tests/hosts.rs `starttls_plaintext_is_never_read_from_the_next_stream`
- [x] CHANGELOG, spec, log
