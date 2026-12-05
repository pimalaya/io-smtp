---
cairn: tasks
change: pim-backend
---

- [x] `smtp_session_connect` and `smtp_session_start`, `smtp_session_open` over both
- [x] Feature `pim`, module `pim`: `SmtpPimBackend`, `SmtpPimConfig`, `SmtpPimSasl`, `SmtpPimVocab`, `SmtpPimAddressError`
- [x] Tests against a loopback server: two sends on one session, a dropped session reopened, a failed start closing its handle (failing first), a refused authentication forgetting the secret, a password command run once for two backends, three instances on three threads pulling one queue
- [x] SCRAM nonce drawn at each session (test failing first)
- [ ] Fold into cairn/spec (session.md or client.md), log
