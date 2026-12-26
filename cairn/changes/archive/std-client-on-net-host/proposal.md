---
cairn: change
id: std-client-on-net-host
status: landed
created: 2026-12-04
---

# The std client runs on pimalaya-stream's NetHost, and the application picks the TLS provider

## Why

io-smtp declared the TLS features `rustls-ring`, `rustls-aws`, `native-tls` and `vendored` and forwarded them to pimalaya-stream, so every protocol crate of the family carried the same four features and every application had to enable the provider once per protocol crate. The owner ruled that cargo features for TLS live in the application only: a protocol crate declares none.

The std client also carried two hosts of its own. `SmtpClientStd` wrapped a `Box<dyn SmtpStream>` and refused connect and upgrade requests; `connect` answered the session requests with a `pimalaya_stream::stream::Stream` in a loop of its own; src/client/net.rs held a `NetHost` answering the whole `NetYield` group, meant to move to pimalaya-stream. That move is done: pimalaya-stream's `net` feature has `pimalaya_stream::net::NetHost`, one method per request, the provider chosen by the features the application enables on pimalaya-stream. himalaya's draft binding (src/smtp/client.rs) validated the shape.

Last, every command ran on the `HANDLE` constant, while `smtp_session_open` returns the handle it opened: the client only worked because a fresh host gives `Handle(0)` first.

## What

- `SmtpClientStd` becomes `{ host: NetHost, handle: Handle, buffer: ReadBuffer }`. Its `run` pumps the coroutine behind `Pin<&mut dyn Future>` (one copy of the pump per output type) and answers the four `Smtp` requests with `NetHost::connect`, `tls_upgrade`, `read` (with the asked timeout, into the buffer's free space) and `write`.
- `new(stream)` goes, with pimalaya-stream's `NetHost::adopt` (owner, 2026-12-05): a host opens its own streams, and the tests scripting a server run over a client implementing `SmtpClient` on a script, with no socket. `connect(url, domain, opts)` keeps its signature and options, the ALPN conflict check and the SCRAM nonce drawing; it builds `NetHost::new(tls, proxy)`, runs `smtp_session_open` through the client's `run`, and keeps the handle the session returned.
- `SmtpClient` and `SmtpClientAsync` gain a provided `handle()` returning `HANDLE`; every command runs on it, `SmtpClientStd` overriding it. `HANDLE` and `IO` stay public for implementations keeping the default (the Android bridge).
- Cargo: the four TLS features and the `anyhow` dependency go; `std` pulls `url`, pimalaya-stream with `net`, and `rand`, and joins the defaults. The dev-dependencies enable pimalaya-stream's `rustls-ring` so tests and examples have a provider. pimalaya-stream is patched to the local checkout until it is released.
- Removed: `stream_mut`, `set_stream`, `SmtpStream`, `client::NetHost`.

## Consequences

- The TLS handshake now runs inside `NetHost::connect` (implicit TLS) and `NetHost::tls_upgrade` (STARTTLS), not at the first byte: a failed handshake fails the session with `SmtpSessionOpenError::Net`, no longer the greeting or the second EHLO.
- A client built with `new` answers a connect request by connecting (default TLS options, proxy from the environment) instead of refusing it.
- Dropping plaintext injected past STARTTLS no longer relies on swapping the stream and the buffer together: the client's buffer outlives every command and io-free's `Io::tls_upgrade` refuses an upgrade while any byte is unread (`TlsUpgradeUnread`).
- An application that enabled `io-smtp/rustls-ring` enables `io-smtp/std` and `pimalaya-stream/rustls-ring` instead. Without a provider on pimalaya-stream, a TLS connect or upgrade fails.

Left out: the loopback suite of the host itself (connect, upgrade, unknown and closed handles, failed upgrades) now belongs to pimalaya-stream (its tests/net.rs); io-smtp keeps only the tests of its binding.
