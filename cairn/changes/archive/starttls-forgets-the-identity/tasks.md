---
cairn: tasks
change: starttls-forgets-the-identity
---

# Tasks

- [x] Reproduce: `starttls_forgets_a_plaintext_identity` in tests/server.rs fails on the identity kept after the upgrade
- [x] Forget the identity in the upgrade arm of `SmtpServerSession::resume`
- [x] Document what the upgrade forgets on `SmtpServerYield::WantsTlsUpgrade`
- [x] CHANGELOG, spec, log
