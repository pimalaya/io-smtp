---
cairn: delta
change: std-client-on-net-host
---

## ADDED Requirements

### Requirement: The application picks the TLS provider
io-smtp SHALL declare no TLS cargo feature. The std client SHALL reach TLS through pimalaya-stream, on which the application enables the provider (`rustls-ring`, `rustls-aws` or `native-tls`, and `vendored`), feature unification handing it to the pimalaya-stream io-smtp depends on. Without a provider, a TLS connect or upgrade SHALL fail with the host's error, never fall back to plaintext.

#### Scenario: An application on native TLS
- GIVEN an application depending on `io-smtp` with `std` and on `pimalaya-stream` with `native-tls`
- WHEN it connects to `smtps://host`
- THEN the session is secured by Native TLS, io-smtp naming no provider

### Requirement: The std client answers with pimalaya-stream's host
`SmtpClientStd` SHALL hold a `pimalaya_stream::net::NetHost`, the handle its commands run on and one read buffer, and its `run` SHALL answer the four requests of `Smtp` with the host methods: `Connect` with `connect`, `TlsUpgrade` with `tls_upgrade`, `Read` with `read` into the buffer's free space and with the timeout the read asks, `Write` with `write`. A full buffer SHALL fail the read with `NetError::BufferFull` without reading the stream. `new` SHALL have the host adopt the caller's stream, which stays plain: an upgrade of it SHALL fail. The buffer SHALL outlive every command, so bytes a reply left unread reach the next command, and an upgrade asked while any is unread SHALL be refused before the host sees it (io-free's `TlsUpgradeUnread`).

#### Scenario: Plaintext injected past STARTTLS
- GIVEN an `SmtpClientStd` whose STARTTLS failed with `Injection`, `500 injected\r\n` left in its buffer
- WHEN a coroutine run by the client asks to upgrade its stream
- THEN the upgrade fails with `TlsUpgradeUnread(14)` as the source of its `NetError`

#### Scenario: A reply never consumed
- GIVEN an `SmtpClientStd` over a stream sending more than its buffer limit
- WHEN a coroutine reads without consuming
- THEN a read fails with `NetError::BufferFull`

#### Scenario: An adopted stream
- GIVEN an `SmtpClientStd` built with `new`
- WHEN a coroutine run by the client asks to upgrade its stream
- THEN the upgrade fails with `NetError::Failed`

### Requirement: Commands run on the client's own handle
`SmtpClient` and `SmtpClientAsync` SHALL carry a provided `handle` method returning `HANDLE`, and every command SHALL run its coroutine on the handle `handle` returns. An implementation tracking the handle its session opened SHALL override it: `SmtpClientStd` SHALL return the handle `smtp_session_open` returned to `connect`, or the one its host gave the stream adopted by `new`. `HANDLE` and `IO` SHALL stay public, so an implementation keeping the default compiles unchanged.

#### Scenario: A client on another handle
- GIVEN an `SmtpClient` implementation whose `handle` returns `Handle(3)`
- WHEN it sends NOOP, blocking or async
- THEN its write and its read name `Handle(3)`

## MODIFIED Requirements

### Requirement: Features
The std-blocking client SHALL sit behind the `std` feature, which implies `client` and `url` and pulls pimalaya-stream with its `net` feature and `rand`. `std` SHALL be a default feature, next to `client` and `scram`.

### Requirement: End-to-end connect
`SmtpClientStd::connect` SHALL open a whole authenticated session from a URL and an EHLO domain, running the session coroutine through the client's own `run` over a `NetHost` built from the `tls` and `proxy` options, SHALL keep the handle the session opened for the commands after it, and SHALL own no protocol decision of its own.

It SHALL take the URL and the EHLO domain as its only required arguments and every optional setting in `SmtpClientStdConnectOptions` (`tls`, `proxy`, `sasl`, `session`), whose default connects directly or through the proxy the environment names, without authenticating. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket.

#### Scenario: Default options
- GIVEN `SmtpClientStdConnectOptions::default()`
- WHEN connecting to `smtps://host`
- THEN the connection goes through `Proxy::System` and no `AUTH` is sent

#### Scenario: A plaintext peer under TLS
- GIVEN a peer answering the TLS handshake with plaintext
- WHEN `connect` opens an implicit TLS session, or upgrades after STARTTLS
- THEN the session fails with `SmtpSessionOpenError::Net`, the handshake running inside the connect or the upgrade

### Requirement: The session asks its TLS name and protocols
`smtp_session_open` SHALL ask the TLS session to offer `SmtpSessionOpenOptions::alpn`, empty by default, on the implicit TLS connect and on the STARTTLS upgrade, and SHALL name the transport host on the upgrade as the one the certificate must carry. STARTTLS on a unix socket SHALL fail with `StartTlsOverUnix` before connecting. `SmtpClientStd` SHALL hand the asked endpoint, host and protocols to `NetHost::connect` and `NetHost::tls_upgrade` unchanged, the host offering them and refusing an upgrade naming a host other than the one the stream connected to. `SmtpClientStd::connect` SHALL NOT drop a configured ALPN list: when `session.alpn` is empty it SHALL ask `tls.rustls.alpn` in its place, and when both are set and differ it SHALL fail with `AlpnConflict` before connecting.

#### Scenario: STARTTLS with the SMTP protocol
- GIVEN `smtp://localhost:587`, STARTTLS and `alpn: default_alpn()`
- WHEN the session upgrades
- THEN the upgrade asks `localhost` and `["smtp"]`

#### Scenario: An ALPN list set on the TLS options only
- GIVEN `SmtpClientStd::connect` with `tls.rustls.alpn` set to `["smtp"]` and `session.alpn` empty
- WHEN it opens the implicit TLS session
- THEN the ClientHello offers `smtp`

#### Scenario: Two different ALPN lists
- GIVEN `SmtpClientStd::connect` with `tls.rustls.alpn` set to `["smtp"]` and `session.alpn` to `["lmtp"]`
- WHEN it connects
- THEN it fails with `AlpnConflict` before opening a socket

### Requirement: A write answered has reached the transport
`SmtpClientStd` SHALL answer a write request `Ok` only once `NetHost::write` wrote its bytes whole and flushed them, and SHALL answer a failure of either as a `NetError`.

#### Scenario: A stream buffering its writes
- GIVEN a `SmtpClientStd` over a stream whose writes wait in a buffer until flushed
- WHEN it sends `EHLO`
- THEN the command reaches the server and the client reads its reply

### Requirement: A read asking a timeout times out at it
`SmtpClientStd` SHALL hand the timeout a read asks to `NetHost::read`, so a read on a stream its host opened answers `NetError::TimedOut` once the timeout passes without a byte. A stream adopted by `new` SHALL keep its own timeouts.

#### Scenario: A silent peer
- GIVEN an `SmtpClientStd` connected to a peer saying nothing after its EHLO reply
- WHEN a coroutine run by the client reads with a timeout of 200 ms
- THEN the read fails with `NetError::TimedOut` after at least 200 ms

### Requirement: One coroutine per framed mechanism
io-smtp SHALL frame ANONYMOUS (RFC 4505), LOGIN, PLAIN (RFC 4616), OAUTHBEARER (RFC 7628), XOAUTH2 and SCRAM-SHA-256 (RFC 7677), each as its own coroutine under the `sasl` module. SCRAM-SHA-256 SHALL sit behind the `scram` feature, which is what pulls the hash crates; the rest SHALL be unconditional.

The `scram` feature SHALL NOT pull `rand`: the coroutine takes the client nonce with the credentials, so the coroutine layer with `scram` builds without std. `rand` SHALL come with the `std` feature, the connect it carries being the only code drawing a nonce, and without its default features beyond `thread_rng`.

io-sasl computes more mechanisms than this crate frames. A session opened with credentials for one io-smtp has no coroutine for SHALL fail with `SmtpSessionOpenError::UnsupportedMechanism`, naming the mechanism, rather than skipping the exchange silently: a caller learns which of its credentials this crate cannot use. A mechanism io-sasl gains under a feature this crate does not enable falls into that same arm, so a build combining the two cannot authenticate by accident.

## REMOVED Requirements

### Requirement: The std client swaps its stream and buffer together
