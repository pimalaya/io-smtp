---
cairn: delta
change: tls-session-target
---

## ADDED Requirements

### Requirement: The session asks its TLS name and protocols

`smtp_session_open` SHALL ask the TLS session to offer `SmtpSessionOpenOptions::alpn`, empty by default, on the implicit TLS connect and on the STARTTLS upgrade, and SHALL name the transport host on the upgrade as the one the certificate must carry. STARTTLS on a unix socket SHALL fail with `StartTlsOverUnix` before connecting. The std hosts (`SmtpClientStd::connect`, `NetHost`) SHALL offer the asked protocols and SHALL refuse an upgrade naming a host other than the one the stream connected to, which they cannot verify. `NetHost`, shared by several protocols, SHALL NOT read the ALPN list of its `Tls`. `SmtpClientStd::connect` SHALL NOT drop a configured ALPN list: when `session.alpn` is empty it SHALL ask `tls.rustls.alpn` in its place, and when both are set and differ it SHALL fail with `AlpnConflict` before connecting.

#### Scenario: STARTTLS with the SMTP protocol
- GIVEN `smtp://localhost:587`, STARTTLS and `alpn: default_alpn()`
- WHEN the session upgrades
- THEN the upgrade asks `localhost` and `["smtp"]`

#### Scenario: A shared host asked another name
- GIVEN a `NetHost` stream connected to `127.0.0.1`
- WHEN a coroutine upgrades it naming `smtp.example.org`
- THEN the host fails the upgrade with an `InvalidInput` error instead of verifying `127.0.0.1`

#### Scenario: An ALPN list set on the TLS options only
- GIVEN `SmtpClientStd::connect` with `tls.rustls.alpn` set to `["smtp"]` and `session.alpn` empty
- WHEN it opens the implicit TLS session
- THEN the ClientHello offers `smtp`

#### Scenario: Two different ALPN lists
- GIVEN `SmtpClientStd::connect` with `tls.rustls.alpn` set to `["smtp"]` and `session.alpn` to `["lmtp"]`
- WHEN it connects
- THEN it fails with `AlpnConflict` before opening a socket

## MODIFIED Requirements

## REMOVED Requirements
