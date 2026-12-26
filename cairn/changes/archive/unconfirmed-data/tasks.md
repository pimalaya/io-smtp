---
cairn: tasks
change: unconfirmed-data
---

# Tasks

- [x] Reproduce: the finder's tests (the Android rule on a 65,534-byte message, the neverest rule on a 116,752-byte message) fail on the flat-io tree
- [x] A length sweep around the first two chunk boundaries, failing each body write then the reply, failing on the previous code
- [x] Add `SmtpDataError::Unconfirmed` (its inner error the source), write the last chunk apart from the reply read, logging the reply as before
- [x] A composite test: `smtp_message_send` returns `Data(Unconfirmed(_))` and writes no `RSET`
- [x] CHANGELOG, spec, log
- [ ] Follow-up outside io-smtp: the Android outbox (`handed`) and neverest (src/sync/submit.rs:768) match `SmtpDataError::Unconfirmed` when they move to this engine
