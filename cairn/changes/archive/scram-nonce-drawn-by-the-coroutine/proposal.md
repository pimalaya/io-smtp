---
cairn: change
id: scram-nonce-drawn-by-the-coroutine
status: landed
created: 2026-12-09
---

# The SCRAM coroutine draws a client nonce left empty

## Why

Before the app catalogue, `SmtpClientStd::connect` drew a SCRAM client nonce when the caller gave none (24 rand alphanumerics). The catalogue port left drawing to the caller and refused an empty nonce with `NonceEmpty`, a user-visible break: a caller opening a SCRAM session with no nonce, as it always could, now failed. RFC 5802 wants the nonce unpredictable, so it needs randomness, which io-free routes through the host (`RandomBytes`). io-managesieve drew it in its command wrapper, io-imap and io-smtp refused it: three behaviours for one protocol step.

Owner ruling of 2026-12-09: harmonise at the coroutine level, in io-imap, io-smtp and io-managesieve alike. The SCRAM coroutine itself asks `RandomBytes` when it has no nonce, so every caller of it (the commands, a hand-pumped vocabulary, the session opening) gets a drawn nonce; the extension traits need `RandomIo` only because the coroutine asks it. The empty-nonce refusal goes away.

## What

- `smtp_auth_scram_sha256` draws 18 random bytes and writes them in standard base64 (24 characters) when the nonce is empty, before anything is written. 18 bytes base64 rather than the old 24 rand alphanumerics: 144 bits against about 143, no rejection sampling over bytes (62 symbols do not divide 256), and the encoding the `pim` backend already uses.
- `SmtpAuthScramSha256Error::NonceEmpty` (unreleased) gives way to `Random(RandomError)`, nothing written, the connection kept.
- `coroutine::SmtpAuthenticateIo` (`SmtpIo` and `RandomIo`) bounds `smtp_authenticate` and the SCRAM coroutine; `SmtpSessionIo` builds on it; `coroutine::Smtp` holds `Random(RandomBytes)`; `client::SmtpRunIo` (`NetIo` and `RandomIo`) bounds the commands. The bounds hold whatever the features.
- A nonce given is sent untouched.
