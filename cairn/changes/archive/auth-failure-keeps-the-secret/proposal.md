---
cairn: change
id: auth-failure-keeps-the-secret
status: landed
created: 2026-12-06
---

# A failed AUTH exchange forgets the secret only when the server refused it

## Why

The audit of coroutine-v2 of 2026-12-06 found `smtp_pim_auth_refused` (src/pim.rs) answering true for every `Auth*` variant of `SmtpSessionOpenError`. Its caller then forgets the memoized secret, so a read timing out, the end of the stream or a reply that does not parse in the middle of AUTH discarded a good secret: the next session resolved it again (a password command run once more, a keyring prompt) for a failure that said nothing of the secret.

## What

- `smtp_pim_auth_refused` is true only for the refusal variants of the AUTH errors: `Rejected` of LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 and SCRAM-SHA-256, and `RejectedWithError` of OAUTHBEARER and XOAUTH2.
- A SCRAM server may refuse the credentials in its server-final-message instead (RFC 5802 section 7), which io-sasl reports as `SaslScramError::ServerError`, its value without the `e=`: `Mechanism(ServerError(..))` is true for `invalid-proof` and `unknown-user`, false for every other value and every other mechanism error.
- It matches the session error and each AUTH error without a wildcard arm, so a new variant must be classed; only io-sasl's own errors under SCRAM's `Mechanism` are matched by a wildcard.

## Consumers

No public item moves. An application over `SmtpPimBackend` sees its secret source asked again only after a refusal.

## Found, not fixed here

- An OAuth error JSON the server followed with a success reply (`SaslXoauth2Error::Rejected`, `SaslOauthbearerError::Rejected`) comes back as `Mechanism` and keeps the secret, where the old code forgot it. Whether it forgets the token is the owner's ruling.
- A `Rejected` whose code says nothing of the credentials still forgets the secret: 421 (the server closing), 454 (the temporary failure of RFC 4954 section 6), 504 (a mechanism the server does not take). Which codes count is the same ruling.
