---
cairn: tasks
change: pim-backend
---

- [x] `smtp_session_connect` and `smtp_session_start`, `smtp_session_open` over both
- [x] Feature `pim`, module `pim`: `SmtpPimBackend`, `SmtpPimConfig`, `SmtpPimSasl`, `SmtpPimVocab`, `SmtpPimAddressError`
- [x] Tests against a loopback server: two sends on one session, a dropped session reopened, a failed start closing its handle (failing first), a refused authentication forgetting the secret, a password command run once for two backends, three instances on three threads pulling one queue
- [x] SCRAM nonce drawn at each session (test failing first)
- [x] Fold into cairn/spec (client.md for the session, a new pim.md for the backend), log (2026-12-06)
