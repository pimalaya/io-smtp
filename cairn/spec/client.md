---
cairn: spec
capability: client
status: current
---

# Client

The session coroutines, the client traits, and the std-blocking client implementing them, the only place this crate touches a socket.

## Requirement: Features

The client traits (`SmtpClient`, `SmtpClientAsync`), `SmtpClientError`, `IO` and `HANDLE` SHALL sit behind the `client` feature, the feature gating the client coroutines, and SHALL build without std: `client` SHALL pull neither pimalaya-stream nor `rand`. `io-free` SHALL be optional, pulled by `client`. The connect options (`client::connect::SmtpClientConnectOptions`, `SMTP_READ_TIMEOUT`) and their runtime-free preparation SHALL sit behind the `connect` feature, which implies `client` and `url` and pulls pimalaya-stream with its `std` feature (not `net`) and `rand`, so that a client on another runtime shares them without the blocking one. The std-blocking client (`client::std::SmtpClientStd`) and its connect SHALL sit behind the `std` feature, which implies `connect` and adds pimalaya-stream's `net`. `std` SHALL be a default feature, next to `client` and `scram`. The io-pim backend SHALL sit behind the `pim` feature, which implies `client` and pulls io-pim.

## Requirement: The application picks the TLS provider

io-smtp SHALL declare no TLS cargo feature. The std client SHALL reach TLS through pimalaya-stream, on which the application enables the provider (`rustls-ring`, `rustls-aws` or `native-tls`, and `vendored`), feature unification handing it to the pimalaya-stream io-smtp depends on. Without a provider, a TLS connect or upgrade SHALL fail with the host's error, never fall back to plaintext.

### Scenario: An application on native TLS
- GIVEN an application depending on `io-smtp` with `std` and on `pimalaya-stream` with `native-tls`
- WHEN it connects to `smtps://host`
- THEN the session is secured by Native TLS, io-smtp naming no provider

## Requirement: End-to-end connect

`SmtpClientStd::connect` SHALL open a whole authenticated session from a URL and an EHLO domain, running the session coroutine through the client's own `run` over a `NetHost` built from the `tls` and `proxy` options, SHALL keep the handle the session opened for the commands after it, and SHALL own no protocol decision of its own.

Every step of a connect a runtime does not change SHALL live in `SmtpClientConnectOptions::prepare`, before any socket opens: the profile check, the ALPN lists reconciled, the URL read into a `SmtpSessionTransport`, an empty SCRAM nonce drawn, and the `smtp_session_open` coroutine built. It SHALL return the host's settings (`tls`, `proxy`, `read_timeout`) and that coroutine in a `SmtpClientConnect`, so a runtime only builds its host and pumps.

It SHALL take the URL and the EHLO domain as its only required arguments and every optional setting in `SmtpClientConnectOptions` (`tls`, `proxy`, `sasl`, `session`, `read_timeout`), whose default connects directly or through the proxy the environment names, without authenticating, and waits `SMTP_READ_TIMEOUT` at most. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket.

### Scenario: Default options
- GIVEN `SmtpClientConnectOptions::default()`
- WHEN connecting to `smtps://host`
- THEN the connection goes through `Proxy::System` and no `AUTH` is sent

### Scenario: A plaintext peer under TLS
- GIVEN a peer answering the TLS handshake with plaintext
- WHEN `connect` opens an implicit TLS session, or upgrades after STARTTLS
- THEN the session fails with `SmtpSessionOpenError::Net`, the handshake running inside the connect or the upgrade

## Requirement: The URL host is what a socket takes

`SmtpSessionTransport::from_url` SHALL yield the host as a connect call and a certificate check take it: a domain as written, an IPv4 address in dotted form, an IPv6 address without the brackets the URL syntax puts around it.

### Scenario: An IPv6 server
- GIVEN the URL `smtp://[2001:db8::25]:587`
- WHEN the transport is read from it
- THEN it is `Tcp { host: "2001:db8::25", port: 587 }`

## Requirement: The session connects with its network profile

`smtp_session_connect` SHALL ask the connection with a `NetConnectTo` holding the endpoint of its transport and the `NetProfile` of its options (`SmtpSessionOpenOptions::profile`), `NetProfile(0)` by default.

### Scenario: A profile of its own
- GIVEN session options naming profile 3
- WHEN the session connects
- THEN the connect request names profile 3

## Requirement: A session started on a connection

`smtp_session_connect` SHALL connect as the transport says and return the handle; `smtp_session_start` SHALL run the greeting, EHLO, STARTTLS and authentication on it. `smtp_session_open` SHALL run both.

### Scenario: A session failing to start
- GIVEN a connection whose authentication the server refuses
- WHEN `smtp_session_start` fails
- THEN the caller still holds the handle, and may close it

## Requirement: The session asks its TLS name and protocols

`smtp_session_open` SHALL ask the TLS session to offer `SmtpSessionOpenOptions::alpn`, empty by default, on the implicit TLS connect and on the STARTTLS upgrade, and SHALL name the transport host on the upgrade as the one the certificate must carry. STARTTLS on a unix socket SHALL fail with `StartTlsOverUnix` before connecting. `SmtpClientStd` SHALL hand the asked endpoint, host and protocols to `NetHost::connect` and `NetHost::tls_upgrade` unchanged, the host offering them and refusing an upgrade naming a host other than the one the stream connected to. `SmtpClientConnectOptions::prepare`, and through it `SmtpClientStd::connect`, SHALL NOT drop a configured ALPN list: when `session.alpn` is empty it SHALL ask `tls.rustls.alpn` in its place, and when both are set and differ it SHALL fail with `AlpnConflict` before connecting.

### Scenario: STARTTLS with the SMTP protocol
- GIVEN `smtp://localhost:587`, STARTTLS and `alpn: session::transport::default_alpn()`
- WHEN the session upgrades
- THEN the upgrade asks `localhost` and `["smtp"]`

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

## Requirement: The std client answers with pimalaya-stream's host

`SmtpClientStd` SHALL hold a `pimalaya_stream::net::NetHost`, the handle its commands run on and one read buffer, and its `run` SHALL answer every request of io-free's network group with `NetHost::answer`: a connect with the endpoint and profile it asks, an upgrade with the host and protocols it asks, a read into the buffer's free space with the timeout it asks (the host's read timeout when it asks none), a write, and a close, which drops the stream. A full buffer SHALL fail the read with `NetError::BufferFull` without reading the stream. The client SHALL be built by `connect` only, its host opening the stream: no constructor takes a caller's stream. The buffer SHALL outlive every command, so bytes a reply left unread reach the next command, and an upgrade asked while any is unread SHALL be refused before the host sees it (io-free's `TlsUpgradeUnread`).

### Scenario: Plaintext injected past STARTTLS
- GIVEN an `SmtpClientStd` whose STARTTLS failed with `Injection`, `500 injected\r\n` left in its buffer
- WHEN a coroutine run by the client asks to upgrade its stream
- THEN the client refuses it with `ConnectionLost`; asked in the same run as the STARTTLS, the upgrade fails with `TlsUpgradeUnread(14)` as the source of its `NetError`

### Scenario: A reply never consumed
- GIVEN an `SmtpClientStd` over a stream sending more than its buffer limit
- WHEN a coroutine reads without consuming
- THEN a read fails with `NetError::BufferFull`

## Requirement: Commands run on the client's own handle

`SmtpClient` and `SmtpClientAsync` SHALL carry a provided `handle` method returning `HANDLE`, and every command SHALL run its coroutine on the handle `handle` returns. An implementation tracking the handle its session opened SHALL override it: `SmtpClientStd` SHALL return the handle `smtp_session_open` returned to `connect`. `HANDLE` and `IO` SHALL stay public, so an implementation keeping the default compiles unchanged.

### Scenario: A client on another handle
- GIVEN an `SmtpClient` implementation whose `handle` returns `Handle(3)`
- WHEN it sends NOOP, blocking or async
- THEN its write and its read name `Handle(3)`

## Requirement: The commands borrow their arguments

The methods of `SmtpClient` and `SmtpClientAsync` SHALL accept their paths, domains, parameters and raw command line with any lifetime, not only `'static`: a command runs to completion within the call, so a caller SHALL be able to send with values borrowed from its own strings, without copying them.

### Scenario: Paths parsed from the caller's strings
- GIVEN a reverse path and forward paths parsed from strings the caller owns
- WHEN it calls `message_send` with them, then drops the strings
- THEN the code compiles and the server receives `MAIL FROM`, `RCPT TO` and `DATA`

## Requirement: A write answered has reached the transport

`SmtpClientStd` SHALL answer a write request `Ok` only once `NetHost::write` wrote its bytes whole and flushed them, and SHALL answer a failure of either as a `NetError`.

### Scenario: A stream buffering its writes
- GIVEN a `SmtpClientStd` over a stream whose writes wait in a buffer until flushed
- WHEN it sends `EHLO`
- THEN the command reaches the server and the client reads its reply

## Requirement: A read asking a timeout times out at it

`SmtpClientStd` SHALL hand the timeout a read asks to `NetHost::read`, so a read on a stream its host opened answers `NetError::TimedOut` once the timeout passes without a byte.

### Scenario: A silent peer
- GIVEN an `SmtpClientStd` connected to a peer saying nothing after its EHLO reply
- WHEN a coroutine run by the client reads with a timeout of 200 ms
- THEN the read fails with `NetError::TimedOut` after at least 200 ms

## Requirement: The std client waits a minute at most

`SmtpClientConnectOptions::read_timeout` SHALL default to `SMTP_READ_TIMEOUT`, 60 s, and `SmtpClientStd::connect` SHALL set it as the read, connect and write timeouts of the `NetHost` it builds: each socket read of a read asking no timeout, each socket operation of the connect (the TCP connect to each resolved address, a proxy's connect and handshake, a TLS handshake of the connect or of an upgrade) and each socket write SHALL wait that long at most, then fail with `NetError::TimedOut`. A read asking its own timeout SHALL keep it. `None` SHALL wait for ever. The name resolution and the connect of a Unix-domain socket are not bounded.

### Scenario: A server that never greets
- GIVEN a server accepting the connection and sending nothing
- WHEN `connect` runs with a read timeout of 200 ms
- THEN it fails with `SessionOpen(Greeting(Net(TimedOut)))` within seconds, and the error loses the connection

## Requirement: A stream out of step refuses every command

Once a command of `SmtpClientStd` failed with an error whose `SmtpClientError::is_connection_lost` is true (see the errors capability), the client SHALL refuse every command with `SmtpClientError::ConnectionLost` without writing it; a new `connect` reconnects. The `SmtpClient` and `SmtpClientAsync` docs SHALL tell an implementor of `run` to do the same.

### Scenario: A late reply after a deadline
- GIVEN an `SmtpClientStd` whose `NOOP` timed out, the server sending `250 late` after
- WHEN it sends another `NOOP`
- THEN it fails with `ConnectionLost` and the server receives nothing more

### Scenario: A command after a 421
- GIVEN an `SmtpClientStd` whose `NOOP` the server refused with `421`, the connection left open
- WHEN it sends another `NOOP`
- THEN it fails with `ConnectionLost` and the server receives nothing more

## Requirement: The async client trait tells of a dropped run

The docs of `SmtpClientAsync` SHALL say that a `run` future dropped before it completes (a timeout, a `select`) leaves a reply of its command on the stream, and that an implementation SHALL NOT run the next command on that stream: it opens a new one, or refuses with io-free's `RunGuard`, returned as a lost connection.

## Requirement: Only the async client trait asks Send

`SmtpClientAsync` SHALL have `Send` as a supertrait and SHALL spell its `run` and command return types as `impl Future<..> + Send`, so every command future can be spawned on a multi-threaded runtime: a plain `async fn` in a trait cannot promise a `Send` future. `SmtpClient` SHALL carry no `Send` bound: a blocking call returns a value, and the bound would exclude a client built on a thread-affine handle.

## Requirement: Only the network profile the std client holds

`SmtpClientConnectOptions::prepare`, and through it `SmtpClientStd::connect`, SHALL fail with `SmtpClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: the host built from the options holds their TLS and proxy as profile 0 only. The error SHALL NOT tell a lost connection.

### Scenario: Profile 3
- GIVEN session options naming `NetProfile(3)`
- WHEN `connect` runs against a listening socket
- THEN it fails with `ProfileUnsupported(NetProfile(3))`, reading `SMTP network profile 3 unsupported: the std client connects with profile 0 only`, and the socket accepted no connection

## Requirement: One vocabulary over io-free's network group

`coroutine::Smtp` SHALL embed io-free's network group (`Net(group io_free::net_group)`), so that pimalaya-stream's `NetHost::answer` answers it whole, as `SmtpClientStd` does. The coroutines SHALL stay bounded by `SmtpIo` and `SmtpSessionIo`, never by `Smtp`. The `run` docs of `SmtpClient` and `SmtpClientAsync` SHALL say that the coroutines read with no deadline of their own, a host setting its own, that `run` takes any future and panics at the first resume of one that is no coroutine over `Smtp`, and that the traits are not dyn-compatible.

### Scenario: A close asked through run
- GIVEN an `SmtpClientStd` connected to a server
- WHEN a coroutine closing its stream runs through `run`
- THEN the server reads the end of the stream, and the next command fails with an error telling a lost connection
