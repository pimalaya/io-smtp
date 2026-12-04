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

## Requirement: STARTTLS refuses bytes past its reply

`smtp_start_tls`, and through it `SmtpClient::starttls` and `SmtpClientAsync::starttls`, SHALL fail with `SmtpStartTlsError::Injection` when the server sent any byte past its 220 reply, whatever reads the reply and those bytes came in, and SHALL leave those bytes unread. `smtp_session_open` SHALL fail with `SmtpSessionOpenError::StartTlsInjection` then, before asking for the upgrade. No STARTTLS surface SHALL return a count of those bytes for the caller to check.

### Scenario: A command injected after the 220
- GIVEN a server answering STARTTLS with `220 ready\r\nRSET\r\n` in one segment
- WHEN `smtp_start_tls` runs
- THEN it fails with `SmtpStartTlsError::Injection` and `RSET\r\n` stays unread in the host's buffer

### Scenario: A rejection with bytes past it
- GIVEN a server answering STARTTLS with `454 not now\r\nRSET\r\n` in one segment
- WHEN `smtp_start_tls` runs
- THEN it fails with `SmtpStartTlsError::Rejected`, the rejection reported before any injection, and `RSET\r\n` stays unread

## Requirement: The std client swaps its stream and buffer together

`SmtpClientStd` SHALL keep its stream private: `stream_mut` SHALL lend it as `&mut dyn SmtpStream`, and `set_stream` SHALL be the only way to replace it, dropping every byte read from the old stream and left unread.

### Scenario: A stream swap after a refused STARTTLS
- GIVEN an `SmtpClientStd` whose STARTTLS failed with `Injection`, `500 injected\r\n` left in its buffer
- WHEN the caller calls `set_stream` with a stream answering `250 over tls\r\n` and sends NOOP
- THEN NOOP succeeds on the new stream's reply

## Requirement: The commands borrow their arguments

The methods of `SmtpClient` and `SmtpClientAsync` SHALL accept their paths, domains, parameters and raw command line with any lifetime, not only `'static`: a command runs to completion within the call, so a caller SHALL be able to send with values borrowed from its own strings, without copying them.

### Scenario: Paths parsed from the caller's strings
- GIVEN a reverse path and forward paths parsed from strings the caller owns
- WHEN it calls `send` with them, then drops the strings
- THEN the code compiles and the server receives `MAIL FROM`, `RCPT TO` and `DATA`

## Requirement: A write answered has reached the transport

Every host of the crate (`SmtpClientStd`, `SmtpClientStd::connect`, `NetHost`) SHALL write the bytes of a write request whole and flush them before answering it `Ok`, and SHALL answer a failure of either as a `NetError`.

### Scenario: A stream buffering its writes
- GIVEN a `SmtpClientStd` over a stream whose writes wait in a buffer until flushed
- WHEN it sends `EHLO`
- THEN the command reaches the server and the client reads its reply

## Requirement: A read asking a timeout times out at it

The hosts of the crate over a pimalaya-stream `Stream` (`NetHost`, `SmtpClientStd::connect`) SHALL wait at most the timeout a read asks for a byte and then answer it `NetError::TimedOut`, and SHALL put the stream's own `Retry` and read deadline back after that read. A read asking no timeout SHALL wait as the stream's own `Retry` allows, its running out answered as `NetError::Failed`.

### Scenario: A silent peer
- GIVEN a `NetHost` stream to a peer sending nothing
- WHEN a coroutine reads it with a timeout of 200 ms
- THEN the read answers `NetError::TimedOut` after at least 200 ms, and a later read asking no timeout waits past 200 ms for the peer
