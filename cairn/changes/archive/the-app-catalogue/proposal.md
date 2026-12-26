---
cairn: change
id: the-app-catalogue
status: landed
created: 2026-12-09
---

# The app catalogue

## Why

io-smtp's line in io-free's change the-app-catalogue (phase 4, io-free cairn/changes/the-app-catalogue): libraries ship no client building its own host. Applications declare their catalogue with io-free's `app!` and run every protocol's coroutines on its `App`; the net module of that catalogue owns the sockets, TLS, proxy and deadlines. The std client (`SmtpClientStd` on pimalaya-stream's `NetHost`) and the client traits implemented by hand go, and with them the last pimalaya-stream and io-proxy pins of the crate.

## What

- Remove src/client/std.rs and src/client/connect.rs: `SmtpClientStd`, `SmtpClientConnectOptions`, `SMTP_READ_TIMEOUT`, the `SmtpClient` and `SmtpClientAsync` traits, `client::IO` and `client::HANDLE`; the `std` and `connect` features, the pimalaya-stream and `rand` dependencies, the io-proxy and stream patches.
- Generate `client::SmtpRun` and `client::SmtpRunAsync` with `io_free::run_traits!`, bound by `NetIo`, one command per method of the old client plus `smtp_session_open`, each named after its coroutine and taking `&mut SmtpSession` first.
- `client::SmtpSession`, a no_std value holding the handle and the lost flag, with `SmtpSession::run` applying the lost-connection rule: a command on a lost session is refused unwritten, a failure losing the connection (an io-free `NetOutOfStep` refusal included) marks it lost.
- `smtp_session_open` closes the stream of a session failing to start, which its caller never sees.
- `SmtpClientError` loses `AlpnConflict`, `ProfileUnsupported` and `Transport`, which only the std client raised.
- Follow io-free 3bc6759 (one net group): hosts matching `NetYield` refuse the new variants with a wildcard arm.
- Tests on `app!` and `app_async!` catalogues over scripted net modules; the io-pim backend's on a catalogue over loopback streams; live tests and examples on io-free-hosts' blocking net module.

- An empty SCRAM client nonce, no longer drawn by a connect, fails `smtp_auth_scram_sha256` with `SmtpAuthScramSha256Error::NonceEmpty` before any write.
- The gmail and outlook live tests mint their tokens through io-oauth's `Oauth20Run` on the same catalogue.

Not ported: the server session's four requests have no `Route`, so an `app!` cannot serve them yet.
