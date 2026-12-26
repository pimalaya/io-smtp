---
cairn: tasks
change: scram-nonce-drawn-by-the-coroutine
---

- [x] Draw an empty nonce in `smtp_auth_scram_sha256`, `Random` error, `NonceEmpty` removed
- [x] `SmtpAuthenticateIo`, `SmtpSessionIo` on it, `Random(RandomBytes)` in `Smtp`, `SmtpRunIo`
- [x] Hand-pumped hosts and layers (tests, fuzz, the coroutine doc) answer or forward `Random`; catalogues (tests, examples) name a random module
- [x] Tests: the coroutine, the session opening, `smtp_authenticate` and a failing random module, each failing against the code before
- [x] Docs, README, CHANGELOG, spec, log
