---
cairn: log
change: starttls-forgets-the-identity
landed: 2026-12-04
---

# The STARTTLS upgrade forgets the plaintext identity

The night audit of 2026-12-03 (finding 25) found that `SmtpServerSession` kept the identity of a plaintext AUTH across the STARTTLS upgrade, against RFC 3207 4.2 and against its own spec, which already listed the identity among what the upgrade forgets. Only the hello, the transaction and the input were cleared.

With `auth_requires_tls = false`, a man in the middle authenticating as himself before forwarding the victim's STARTTLS had every message the victim then submitted over TLS carry his identity in `SmtpServerEnvelope::identity`, passed the `auth_required` check on it, and made the victim's own AUTH fail with `503 Already authenticated`. The released 0.10.0 has the same defect.

The upgrade arm of `SmtpServerSession::resume` now sets the identity to `None`. The error count stays: it is the server's policy, not knowledge from the client. `SmtpServerYield::WantsTlsUpgrade` documents what is forgotten.

Capabilities moved: server (MODIFIED "STARTTLS").

Verified: `starttls_forgets_a_plaintext_identity` in tests/server.rs authenticates as mallory in plaintext, upgrades, then checks the identity is gone, that MAIL gets 530, that AUTH as alice gets 235 and that the received envelope carries alice over TLS. Before the fix it failed with `left: Some(SmtpServerIdentity { authzid: None, authcid: "mallory" })`, `right: None`. After it, `cargo test --all-features` passed (201 unit tests, 24 server tests, 19 doc tests), `cargo clippy --all-features --all-targets -- -D warnings` was clean and `cargo build --no-default-features` passed.
