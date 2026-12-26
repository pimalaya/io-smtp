---
cairn: delta
change: starttls-forgets-the-identity
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: STARTTLS
STARTTLS SHALL be honoured only when advertised and TLS is not active. After its 220 the session SHALL drop any byte already buffered, ask for the upgrade, then forget the hello, the identity and the transaction (RFC 3207 4.2): an identity authenticated in plaintext SHALL NOT reach an envelope received over TLS, a MAIL under `auth_required` SHALL get 530 5.7.0 until the client authenticates again, and that AUTH SHALL be accepted.

## REMOVED Requirements
