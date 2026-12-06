---
cairn: delta
change: deadlines-and-lost-connection
---

## ADDED Requirements

### Requirement: The std client waits a minute at most

`SmtpClientStdConnectOptions::read_timeout` SHALL default to `SMTP_READ_TIMEOUT`, 60 s, and `SmtpClientStd::connect` SHALL set it as the read, connect and write timeouts of the `NetHost` it builds: each socket read of a read asking no timeout, each socket operation of the connect (the TCP connect to each resolved address, a proxy's connect and handshake, a TLS handshake of the connect or of an upgrade) and each socket write SHALL wait that long at most, then fail with `NetError::TimedOut`. A read asking its own timeout SHALL keep it. `None` SHALL wait for ever. The name resolution and the connect of a Unix-domain socket are not bounded.

#### Scenario: A server that never greets
- GIVEN a server accepting the connection and sending nothing
- WHEN `connect` runs with a read timeout of 200 ms
- THEN it fails with `SessionOpen(Greeting(Net(TimedOut)))` within seconds, and the error loses the connection

### Requirement: A stream out of step refuses every command

`SmtpClientError::is_connection_lost` SHALL be true for a failure that may leave a reply, or part of one, on the stream: a network failure or a deadline passed, the end of the stream, a reply past `SMTP_MAX_REPLY_LEN` or that does not parse, `SmtpDataError::Unconfirmed`, bytes past a greeting or a STARTTLS reply (`Injection`, `StartTlsInjection`), an AUTH exchange failing on a challenge or in its mechanism, `Transport` and `ConnectionLost`. It SHALL be false for a refusal read whole and for a refusal before any write (`AlpnConflict`, `StartTlsOverTls`, `StartTlsOverUnix`, `UnsupportedMechanism`, the URL errors). Once a command of `SmtpClientStd` failed with such an error, the client SHALL refuse every command with `SmtpClientError::ConnectionLost` without writing it. The `SmtpClient` and `SmtpClientAsync` docs SHALL tell an implementor of `run` to do the same, and that the coroutines read with no timeout.

#### Scenario: A late reply after a deadline
- GIVEN an `SmtpClientStd` whose `NOOP` timed out, the server sending `250 late` after
- WHEN it sends another `NOOP`
- THEN it fails with `ConnectionLost` and the server receives nothing more

## MODIFIED Requirements

### Requirement: The std client answers with pimalaya-stream's host

`SmtpClientStd` SHALL hold a `pimalaya_stream::net::NetHost`, the handle its commands run on and one read buffer, and its `run` SHALL answer the four requests of `Smtp` with the host methods: `Connect` with `connect`, `TlsUpgrade` with `tls_upgrade`, `Read` with `read` into the buffer's free space and with the timeout the read asks (the host's read timeout when it asks none), `Write` with `write`. A full buffer SHALL fail the read with `NetError::BufferFull` without reading the stream. The client SHALL be built by `connect` only, its host opening the stream: `new` taking a caller's stream is gone. The buffer SHALL outlive every command, so bytes a reply left unread reach the next command, and an upgrade asked while any is unread SHALL be refused before the host sees it (io-free's `TlsUpgradeUnread`).

#### Scenario: Plaintext injected past STARTTLS
- GIVEN an `SmtpClientStd` whose STARTTLS failed with `Injection`, `500 injected\r\n` left in its buffer
- WHEN a coroutine run by the client asks to upgrade its stream
- THEN the client refuses it with `ConnectionLost`; asked in the same run as the STARTTLS, the upgrade fails with `TlsUpgradeUnread(14)` as the source of its `NetError`

#### Scenario: A reply never consumed
- GIVEN an `SmtpClientStd` over a stream sending more than its buffer limit
- WHEN a coroutine reads without consuming
- THEN a read fails with `NetError::BufferFull`

## REMOVED Requirements
