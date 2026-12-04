---
cairn: change
id: starttls-forgets-the-identity
status: landed
created: 2026-12-04
---

# The STARTTLS upgrade forgets the plaintext identity

## Why

RFC 3207 section 4.2 says the server MUST discard any knowledge obtained from the client that did not come from the TLS negotiation itself. The server spec already says the session forgets the hello, the identity and the transaction after the upgrade, but `SmtpServerSession` cleared only the hello, the transaction and the input: the identity of an AUTH run in plaintext survived.

With `auth_requires_tls = false`, a man in the middle could authenticate in plaintext as himself, then forward the victim's STARTTLS. Everything the victim submitted over TLS carried the attacker's identity in `SmtpServerEnvelope::identity`, the `auth_required` check passed on it, and the victim's own AUTH got `503 Already authenticated`. Found by the night audit of 2026-12-03 (finding 25). The defect is in the released 0.10.0 as well.

## What

- The upgrade arm of `SmtpServerSession::resume` sets the identity to `None` beside the hello, the transaction and the input.
- The STARTTLS requirement of the server spec names the RFC and the consequences: a MAIL under `auth_required` gets 530 until the client authenticates again over TLS, and that AUTH is accepted.
- The rustdoc of `SmtpServerYield::WantsTlsUpgrade` lists what the session forgets.

Left as is: the error count, which is the server's own policy against abuse rather than knowledge taken from the client.
