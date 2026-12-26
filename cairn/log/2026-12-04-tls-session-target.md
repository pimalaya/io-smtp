---
cairn: log
change: tls-session-target
landed: 2026-12-04
---

# TLS session target

pimalaya-coroutine made a TLS session name its target and its ALPN protocols (night audit finding 43). `smtp_session_open` asks `SmtpSessionOpenOptions::alpn` on the implicit TLS connect and the STARTTLS upgrade, the upgrade naming the transport host, and refuses STARTTLS on a unix socket with `StartTlsOverUnix`. `SmtpClientStd::connect`, `NetHost` and the tokio example offer the asked protocols; the std hosts refuse an upgrade naming another host than the connected one, which `Stream::upgrade_tls` cannot verify. Without that refusal the rustls upgrade succeeds and verifies the connected host later, which the new `NetHost` test caught when the check was mutated away. `NetHost` no longer reads the ALPN list of its `Tls`; `SmtpClientStd::connect` asks `tls.rustls.alpn` when `session.alpn` is empty, so a configured list is never silently dropped, and fails with `SmtpClientError::AlpnConflict` before connecting when both are set and differ (two host tests, one reading the ClientHello, both failing without it). himalaya, which fills `tls.rustls.alpn` from its `alpn` setting, should move it to `SmtpSessionOpenOptions::alpn` in its flat-io migration.

Capabilities moved: client (new: the session asks its TLS name and protocols).
