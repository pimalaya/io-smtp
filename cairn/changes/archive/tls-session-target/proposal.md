---
cairn: change
id: tls-session-target
status: landed
created: 2026-12-04
---

# TLS session target

pimalaya-coroutine's change of the same name (night audit finding 43) makes a TLS session name its target and its ALPN protocols: `NetTlsUpgrade` asks the stream, the certificate name and the protocols, and `NetEndpoint::Tls` carries `alpn`. A host shared by several protocols then offers each session its own protocols, and a layer tunnelling through a proxy names its target instead of letting the host verify the proxy's name.

The session coroutine asks them: `SmtpSessionOpenOptions::alpn` (empty by default, `default_alpn()` being `["smtp"]`) goes on the implicit TLS connect and the STARTTLS upgrade, and the upgrade names the transport host. A unix socket has no such name, so STARTTLS on one fails with `StartTlsOverUnix` before connecting; no std host could upgrade a unix socket anyway.

The hosts honour the request: `SmtpClientStd::connect`, `NetHost` and the tokio example offer the asked protocols, and the std hosts refuse an upgrade naming a host other than the connected one, since `pimalaya_stream::stream::Stream::upgrade_tls` verifies that one only. `NetHost`, shared by several protocols, no longer reads the ALPN list of its `Tls`.

`SmtpClientStd::connect` serves one account, so it must not silently drop an ALPN list its caller configured on `SmtpClientStdConnectOptions::tls` (himalaya fills `tls.rustls.alpn` from its own `alpn` setting through `into_tls(config.alpn)`): with `session.alpn` empty, `tls.rustls.alpn` takes its place, and with both set and different, the connect fails with `SmtpClientError::AlpnConflict` before opening a socket. Callers should still move the list to `SmtpSessionOpenOptions::alpn`.
