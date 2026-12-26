---
cairn: tasks
change: tls-session-target
---

# Tasks

- [x] `SmtpSessionOpenOptions::alpn`, asked on the TLS connect and the upgrade, the upgrade naming the transport host
- [x] `StartTlsOverUnix`
- [x] `SmtpClientStd::connect`, `NetHost`, tokio and JMAP examples on the new requests
- [x] Scripted upgrade step checking the name and the protocols; tests for the TLS connect, STARTTLS on a unix socket and the shared host's refusal
- [x] `SmtpClientStd::connect` keeps a configured `tls.rustls.alpn` when `session.alpn` is empty and fails with `AlpnConflict` when both differ; host tests reading the ClientHello and the conflict, both failing without it
- [x] Suite with every feature, clippy, docs
- [x] Fold into spec, log, archive; CHANGELOG
- [ ] himalaya's flat-io migration: move its `alpn` setting from `Tls::rustls.alpn` to `SmtpSessionOpenOptions::alpn` (himalaya repository, outside this change)
