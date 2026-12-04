---
cairn: spec
capability: client
status: current
---

# Client

The std-blocking client, the only place this crate touches a socket.

## Requirement: Features

The std-blocking client SHALL sit behind the `std` feature, which implies `client`, the feature gating the client coroutines. The TLS features SHALL imply `std`.

## Requirement: End-to-end connect

With a TLS feature enabled, `SmtpClientStd::connect` SHALL open a whole authenticated session from a URL and an EHLO domain, answering the session coroutine's transport requests with a `pimalaya_stream::stream::Stream`, and SHALL own no protocol decision of its own.

It SHALL take the URL and the EHLO domain as its only required arguments and every optional setting in `SmtpClientStdConnectOptions` (`tls`, `proxy`, `sasl`, `session`), whose default connects directly or through the proxy the environment names, without authenticating. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket.

### Scenario: Default options
- GIVEN `SmtpClientStdConnectOptions::default()`
- WHEN connecting to `smtps://host`
- THEN the connection goes through `Proxy::System` and no `AUTH` is sent

## Requirement: The URL host is what a socket takes

`SmtpSessionTransport::from_url` SHALL yield the host as a connect call and a certificate check take it: a domain as written, an IPv4 address in dotted form, an IPv6 address without the brackets the URL syntax puts around it.

### Scenario: An IPv6 server
- GIVEN the URL `smtp://[2001:db8::25]:587`
- WHEN the transport is read from it
- THEN it is `Tcp { host: "2001:db8::25", port: 587 }`

## Requirement: The session asks its TLS name and protocols

`smtp_session_open` SHALL ask the TLS session to offer `SmtpSessionOpenOptions::alpn`, empty by default, on the implicit TLS connect and on the STARTTLS upgrade, and SHALL name the transport host on the upgrade as the one the certificate must carry. STARTTLS on a unix socket SHALL fail with `StartTlsOverUnix` before connecting. The std hosts (`SmtpClientStd::connect`, `NetHost`) SHALL offer the asked protocols and SHALL refuse an upgrade naming a host other than the one the stream connected to, which they cannot verify. `NetHost`, shared by several protocols, SHALL NOT read the ALPN list of its `Tls`. `SmtpClientStd::connect` SHALL NOT drop a configured ALPN list: when `session.alpn` is empty it SHALL ask `tls.rustls.alpn` in its place, and when both are set and differ it SHALL fail with `AlpnConflict` before connecting.

### Scenario: STARTTLS with the SMTP protocol
- GIVEN `smtp://localhost:587`, STARTTLS and `alpn: default_alpn()`
- WHEN the session upgrades
- THEN the upgrade asks `localhost` and `["smtp"]`

### Scenario: A shared host asked another name
- GIVEN a `NetHost` stream connected to `127.0.0.1`
- WHEN a coroutine upgrades it naming `smtp.example.org`
- THEN the host fails the upgrade with an `InvalidInput` error instead of verifying `127.0.0.1`

### Scenario: An ALPN list set on the TLS options only
- GIVEN `SmtpClientStd::connect` with `tls.rustls.alpn` set to `["smtp"]` and `session.alpn` empty
- WHEN it opens the implicit TLS session
- THEN the ClientHello offers `smtp`

### Scenario: Two different ALPN lists
- GIVEN `SmtpClientStd::connect` with `tls.rustls.alpn` set to `["smtp"]` and `session.alpn` to `["lmtp"]`
- WHEN it connects
- THEN it fails with `AlpnConflict` before opening a socket
