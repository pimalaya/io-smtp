# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **BREAKING**: Added `SmtpSessionOpenOptions::alpn`, the ALPN protocols the session asks on its TLS connect and its STARTTLS upgrade, empty by default (`session::transport::default_alpn()` is `["smtp"]`). A caller building the options as a struct literal adds the field or `..Default::default()`.
- **BREAKING**: Added `SmtpSessionOpenOptions::profile`, the io-free `NetProfile` the session connects with, `NetProfile(0)` by default: an application host maps it to the TLS and proxy of this session's own configuration. A caller building the options as a struct literal adds the field or `..Default::default()`.
- **BREAKING**: Added `SmtpSessionOpenError::StartTlsOverUnix`: STARTTLS on a unix socket fails before connecting, having no host name to verify. A caller matching the enum exhaustively adds the arm.
- **BREAKING**: Added `SmtpClientError::AlpnConflict`: `SmtpClientStd::connect` fails before connecting when `tls.rustls.alpn` and `session.alpn` are both set and differ. A caller matching the enum exhaustively adds the arm.
- **BREAKING**: Added `SmtpClientConnectOptions::read_timeout`, 60 s by default (`client::connect::SMTP_READ_TIMEOUT`), as the streams of pimalaya-stream 0.4 waited for 0.10.0: a command against a silent server fails, its connection lost, instead of blocking for ever. It bounds the connect too, through a proxy or not, the TLS handshake of the connect and of STARTTLS, and each write to a server that stops reading, as the read, connect and write timeouts of pimalaya-stream's `NetHost`, each socket operation having the whole timeout; the name resolution and a Unix-domain connect wait for ever. A caller building the options as a struct literal adds the field or `..Default::default()`.
- **BREAKING**: Added `SmtpClientError::ConnectionLost` and `SmtpClientError::is_connection_lost`. SMTP has no tags, so a command failing after its write (a network failure or a deadline passed, the end of the stream, a reply too long or that does not parse, `SmtpDataError::Unconfirmed`, bytes past a STARTTLS reply, an AUTH exchange failing on a challenge or in its mechanism, the RSET of a message send failing) may leave the rest of its reply on the stream, where it would answer the next command: `SmtpClientStd` then refuses every command unwritten with `ConnectionLost`, and the `SmtpClient` and `SmtpClientAsync` docs ask an implementor of `run` to do the same. A command refused with 421 loses the connection too, the server closing it (RFC 5321 3.8). Any other refusal read whole loses nothing. A caller matching the enum exhaustively adds the arm.
- Added `SmtpClient::handle` and `SmtpClientAsync::handle`, the handle the commands run on, `HANDLE` by default.
- Added `client::IO` and `client::HANDLE`, the vocabulary token and the stream handle every client command runs with by default.
- Added `session::smtp_session_connect` and `session::smtp_session_start`, the two halves of `smtp_session_open`: the connect returns the handle of the connection, the start reads the greeting, sends EHLO, upgrades with STARTTLS and authenticates on it, so a host opening its own connections, or lending one, runs the start alone.
- Added the `pim` feature: `pim::SmtpPimBackend`, an io-pim backend serving `mail.submit` over the application's vocabulary (bound by `pim::SmtpPimVocab`), keeping its session between submissions, resolving its credentials through an io-pim secret source when it opens one and forgetting them only once the server refused them; `pim::SmtpPimConfig` and `pim::sasl::SmtpPimSasl` configure it, and `pim::submit::SmtpPimAddressError` reports an envelope address SMTP cannot carry.
- **BREAKING**: Added io-free's `RandomBytes` to what `pim::SmtpPimVocab` asks, whatever the features: the vocabulary of an application running `SmtpPimBackend` holds it, and its host answers it.

  `SmtpPimSasl::ScramSha256` asks its client nonce of the host, 18 random bytes written in base64, and needs the `scram` feature only. A host without a source of random bytes fails the submission before any connection.

- **BREAKING**: Added the `SmtpDataError::Unconfirmed` variant.

  The DATA coroutine and `smtp_message_send` fail with it once the `.` line went out and the reply to the body failed: the server may have taken the message, so a host must not send it again as a message never sent. `Send` now means the terminator did not go out, provided the host answers a write Ok only once its bytes went out. Hosts telling a possibly delivered message from the bytes they wrote (the Android outbox, neverest) move to matching this variant.

- **BREAKING**: Added `SmtpClientError::ProfileUnsupported(NetProfile)`: `SmtpClientStd::connect` refuses session options naming a network profile other than 0 before opening any socket, its host holding the TLS and proxy of its options as profile 0 only. A caller matching the enum exhaustively adds the arm.
- Added `rfc4954::authenticate::smtp_authenticate`, `SmtpAuthenticateOptions` and `SmtpAuthenticateError`: one coroutine running the AUTH exchange of the mechanism the io-sasl credentials name, `UnsupportedMechanism` naming one this crate does not frame before anything is written.
- **BREAKING**: Added `SmtpMessageSendError::ResetFailed { failure, cause }`: the RSET recovering from a refused recipient or DATA command that was not written, or whose reply was not read whole, wraps the refusal, and `SmtpClientError::is_connection_lost` tells it lost. A refused RSET still leaves the refusal as is. A caller matching the enum exhaustively adds the arm.
- Added the `connect` cargo feature and `client::connect::SmtpClientConnectOptions::prepare`, the steps of a connect no runtime changes.

  It checks the profile and the ALPN lists, reads the URL, draws an empty SCRAM nonce and builds the `smtp_session_open` coroutine, returned with the host's settings in a `SmtpClientConnect`: a client on another runtime only builds its host and pumps. `connect` implies `client` and `url`, and pulls pimalaya-stream with its `std` feature (no `net`) and `rand`; `std` implies it.

- Added `rfc5321::response::SmtpResponseParseError` and `SmtpResponseExpected`, telling where a malformed reply breaks, the byte found there and what the grammar expected.
- Added `SmtpGreeting::from_response` and `SmtpEhloResponse::from_response`, reading a parsed reply whatever its code.
- Added `TryFrom<&str>` for `SmtpText` and `TryFrom<u16>` for `SmtpReplyCode`.
- **BREAKING**: Added `SmtpSyntaxError::Text` and `SmtpSyntaxError::ReplyCode`, the failures of those two. A caller matching the enum exhaustively adds the arms.

### Changed

- **BREAKING**: Follows io-free's master: its connect and TLS requests moved to `io_free::net::connect` and `io_free::net::tls`, and a host answering `SmtpYield::Net` reads named params (`NetYield::Read(params)` then `params.handle`) instead of tuples.

- Raised the minimum supported Rust version to 1.92, the single MSRV of the Pimalaya io-* family: the std client's async methods failed to compile on 1.89 to 1.91 (E0308, "one type is more general than the other").
- **BREAKING**: Ported the client onto [io-free](https://github.com/pimalaya/io-free). Every coroutine is now an `async fn(io, handle, ...)` asking network requests of a vocabulary a host answers, in place of `SmtpCoroutine::resume` with the `WantsRead` and `WantsWrite` yields. `SmtpFooBar::new(..)` becomes `smtp_foo_bar(io, handle, ..)` (`SmtpNoop` is `smtp_noop`, `SmtpMessageSend` is `smtp_message_send`, `SmtpSessionOpen` is `session::smtp_session_open`, `SmtpCommandSend` is `send::smtp_command_send`, and so on); options and outputs keep their names, and so do the errors but those of the six commands with no failure of their own (`SmtpCommandError`, below). `coroutine::Smtp` is the vocabulary of the commands, its `SmtpYield` and `SmtpOutput` the sums of its requests and answers; `SmtpIo` and `SmtpSessionIo` are the bounds a host's own vocabulary meets. The `SmtpCoroutine` trait, the old `SmtpYield` enum, the `smtp_try!` macro, `SmtpCommandSendOk` and `SmtpSessionOpenYield` are gone, and so is `SmtpCoroutineState` with the server port (below).
- **BREAKING**: Changed every error to print its own level only: an error wrapping another no longer repeats its message, such as `SMTP NOOP failed` instead of `SMTP NOOP failed: SMTP command failed: network request failed`, the wrapped error being its source.

  A printed chain (anyhow's `Caused by:` list, a JSON `sources` array) named each cause up to three times; an application printing the outermost message alone walks `Error::source` to print the whole chain. A former transparent variant (`SmtpClientError`, `SmtpSessionOpenError`, the `Ehlo` variants of the SASL errors) shows and sources as its inner error. `SmtpMessageSendError::RcptTo` prints `Recipient <path>` and returns its step's error as its source, which it did not return before. Every error message starts with a capital (`Invalid AUTH capability string`, the core's `Network request failed`).

- **BREAKING**: Wrote every error by hand, `SmtpClientError` included: the crate no longer depends on thiserror, and `From<NetError> for SmtpGreetingGetError` is gone.

- **BREAKING**: Replaced the error enums of the six commands with no failure of their own with `send::SmtpCommandError`.

  `SmtpHeloError`, `SmtpMailError`, `SmtpRcptError`, `SmtpNoopError`, `SmtpRsetError` and `SmtpQuitError` are gone. Their coroutines fail with `SmtpCommandError { command, failure }`, `command` naming the command in the message and `failure` being `SmtpCommandFailure::Rejected { code, message }` or `Send(err)`. The messages and their sources are the same.

- **BREAKING**: Replaced the six variants `SmtpClientError` held for those commands with `SmtpClientError::Command(SmtpCommandError)`.

  `Helo`, `Mail`, `Rcpt`, `Noop`, `Rset` and `Quit` are gone: `SmtpClientError::Noop(SmtpNoopError::Rejected { code, message })` is matched as `SmtpClientError::Command(err)`, its reply read from `err.failure`.

- **BREAKING**: Changed `SmtpMessageSendError::MailFrom` and `SmtpMessageSendError::RcptTo` to hold a `SmtpCommandError`.

  `From<SmtpMailError> for SmtpMessageSendError` is gone with the enum, and nothing replaces it: two variants hold the same error.

- **BREAKING**: Boxed the forward path of `SmtpMessageSendError::RcptTo`.

  It is `RcptTo { forward_path: Box<SmtpForwardPath<'static>>, error }`: the variant reached 128 bytes with the name of the command in its error.

- **BREAKING**: Changed the STARTTLS upgrade to name the transport host as the certificate's, and the hosts to offer the ALPN protocols the session asks.

  pimalaya-stream's `NetHost`, which the std client runs on, never reads the ALPN list of its `Tls`, being shared by the sessions of several protocols: each session asks its own through `SmtpSessionOpenOptions::alpn`. `SmtpClientStd::connect` offers `session.alpn`, or `tls.rustls.alpn` when the session's list is empty, so a list configured on the TLS options keeps being offered; a caller setting `tls.rustls.alpn` (such as himalaya, through `into_tls(config.alpn)`) should move it to `SmtpSessionOpenOptions::alpn`. The host refuses an upgrade naming another host than the one the stream connected to.

- **BREAKING**: Changed `smtp_start_tls`, `SmtpClient::starttls` and `SmtpClientAsync::starttls` to refuse bytes past the 220 reply themselves.

  They return `()` and fail with the new `SmtpStartTlsError::Injection` when the server sent anything past its 220 reply, so no caller can upgrade past a STARTTLS injection by ignoring what came back. A rejection code is still reported first, as `Rejected`. `smtp_session_open` still fails with `SmtpSessionOpenError::StartTlsInjection`.

- **BREAKING**: Changed `SmtpClientStd` to run on pimalaya-stream's `NetHost` (its `net` feature): the client holds the host, the handle of the stream its commands run on and its read buffer, and answers each request of the `Smtp` vocabulary with the matching host method (connect, TLS upgrade, read with the asked timeout, write). The public `stream` field of 0.10.0 is gone.

  A client is built by `SmtpClientStd::connect` only, its host opening the stream (see Removed for `new`). `SmtpClientStd::connect` keeps its arguments (its options renamed, below), builds the host from `tls` and `proxy`, and runs `smtp_session_open` through the client's own pump; the TLS handshake now runs inside the connect (implicit TLS) or the upgrade (STARTTLS), so a failed handshake fails the session with `SmtpSessionOpenError::Net` instead of failing the first exchange over TLS. The client's buffer outlives every command, so plaintext a server injected past its STARTTLS reply blocks any upgrade after it (io-free's `TlsUpgradeUnread`).

- **BREAKING**: Changed the `SmtpClient` and `SmtpClientAsync` commands to run on the handle their `handle` method returns instead of the `HANDLE` constant. The default stays `HANDLE`, so an implementation that does not track its session's handle (the Android bridge) is unchanged; `SmtpClientStd` returns the handle its session opened.

- **BREAKING**: Left the choice of the TLS provider to the application: io-smtp declares no TLS feature, and a provider enabled on the application's own pimalaya-stream dependency (`rustls-ring`, `rustls-aws`, `native-tls`, `vendored`) reaches the client through feature unification. The `std` feature now pulls `connect` (`url`, pimalaya-stream and `rand`) and pimalaya-stream's `net`, and joins the defaults (`client`, `scram`, `std`). A build depending on `io-smtp/rustls-ring` depends on `io-smtp/std` and `pimalaya-stream/rustls-ring` instead. Without a provider, a TLS connect or upgrade fails.

- Changed the server DATA reader to append runs of lines at once, only a line ending followed by a dot or by the end of the read stopping a run: about 39% fewer instructions for a 10 MiB message read in 16 KiB pieces.

- Changed the `DATA` body rewrite to skip the CRLF line endings it leaves as they are in one tight loop, one iterator round per rewritten ending only: 10 MiB of 75-byte CRLF lines sent through `smtp_message_send` to an in-memory host cost 11.74 M instructions, against 13.22 M in 0.10.0.

- Changed `SmtpResponse::parse` to read replies by hand, without parser combinators: a `NOOP` costs about half as many instructions and a 103-line `EHLO` response about a quarter.

- Relaxed the arguments of the `SmtpClient` and `SmtpClientAsync` commands from `'static` to any lifetime: `message_send`, `mail`, `rcpt`, `ehlo`, `helo`, `raw` and the `auth_*` methods accept paths, domains and parameters borrowed from the caller's own strings, as 0.10.0's `SmtpMessageSend::new` did. Existing calls compile unchanged.
- **BREAKING**: Changed `coroutine::Smtp` to embed io-free's whole network group (`Net(group io_free::net_group)`): `SmtpYield::Read`, `Write`, `Connect` and `TlsUpgrade` become `SmtpYield::Net(NetYield::Read(..))` and so on, `SmtpOutput` likewise (`SmtpOutput::Net(NetOutput::Write(..))`), and the vocabulary now asks `NetClose` too, so a host's match answers `NetYield::Close`. A host on pimalaya-stream answers the whole group with `NetHost::answer(ask, answer)` in one arm. A vocabulary holding a group has no generated `SmtpYield::forward` nor `Relay` impl: a layer writes `SmtpYield::Net(ask) => ask.forward(io, answer)`, its own vocabulary yielding `NetClose` as well (`NetIo`). `SmtpIo` and `SmtpSessionIo` are unchanged.
- **BREAKING**: Replaced `SmtpClient::auth_anonymous`, `auth_login`, `auth_plain`, `auth_oauthbearer`, `auth_xoauth2` and `auth_scram_sha256`, and their async twins, with one `authenticate(sasl, domain, opts)` taking io-sasl's `Sasl` and `SmtpAuthenticateOptions`: `client.auth_plain(None, "alice", &password, domain)` becomes `client.authenticate(Sasl::Plain(SaslPlainCreds { authzid: None, authcid: "alice".into(), passwd: password }), domain, Default::default())`, and `auth_scram_sha256(creds, domain, scram)` passes `SmtpAuthenticateOptions { scram, ..Default::default() }`. The six `SmtpClientError::Auth*` variants become `SmtpClientError::Authenticate(SmtpAuthenticateError)`, its variants `Anonymous`, `Login`, `Plain`, `Oauthbearer`, `Xoauth2` and `ScramSha256` holding the same errors. `SmtpSessionOpenError` is unchanged.
- **BREAKING**: Renamed `SmtpClientError::SmtpGreeting` to `Greeting`.
- **BREAKING**: Renamed the `send` method of `SmtpClient` and `SmtpClientAsync` to `message_send`, after the `smtp_message_send` coroutine it runs: `client.send(from, to, message, options)` becomes `client.message_send(from, to, message, options)`.
- **BREAKING**: Changed the `client` module, with `SmtpClient`, `SmtpClientAsync`, `IO`, `HANDLE` and `client::error::SmtpClientError`, to compile under the `client` feature, without std: an application implementing the traits on its own host builds with `default-features = false, features = ["client"]`. The connect options sit under `connect` and `SmtpClientStd` under `std` (below). `io-free` is optional, pulled by `client`.
- Changed `SmtpClientStd` to answer every network request with `NetHost::answer`. The `run` docs of both traits say the coroutines read with no deadline of their own, a host setting its own, that `run` takes any future and panics at the first resume of one that is no coroutine over `Smtp`, and that the traits are not dyn-compatible.
- **BREAKING**: Flattened `rfc5321` into one public module per type, with no re-export: `rfc5321::SmtpDomain` becomes `rfc5321::domain::SmtpDomain`.

  So do `address_literal` (`SmtpAddressLiteral`, `SmtpGeneralAddressLiteral`), `ehlo_domain`, `local_part`, `mailbox`, `parameter`, `reply_code`, `response`, `string`, `syntax_error`, `text` and `vec1`. `SmtpForwardPath` and `SmtpReversePath` live in `rfc5321::path`, `SmtpGreeting` in `rfc5321::greeting` and `SmtpEhloResponse` in `rfc5321::ehlo`.

- **BREAKING**: Gated `SmtpGreeting` and `SmtpEhloResponse` behind the `client` feature, beside the coroutines reading them.
- **BREAKING**: Changed `SmtpResponse::parse` to fail with `SmtpResponseParseError` instead of a list of chumsky `Rich` errors, and `SmtpCommandSendError::ParseResponse` to hold it instead of a `String`.

  The variant prints `Malformed SMTP reply` and returns the parse error as its source, such as `Parse SMTP response error: expected '-', ' ' or CRLF at byte 3, found "x"`.

- **BREAKING**: Changed `SmtpGreetingGetError` and `SmtpEhloError` to `Rejected { code, message }` and `Send(SmtpCommandSendError)`, as the other command errors.

  `Eof`, `TooLarge`, `ParseResponse` and `Net` move under `Send`: `SmtpEhloError::Eof` is matched as `SmtpEhloError::Send(SmtpCommandSendError::Eof)`. `Send` prints `SMTP greeting failed`, respectively `SMTP EHLO failed`, the exchange error being its source. Both take a `From<SmtpCommandSendError>`, and `SmtpEhloError` a `From<NetError>`.

- **BREAKING**: Changed `send::smtp_command_send` to take one command, as `impl Into<Cow<[u8]>>`, instead of a list of pieces: `smtp_command_send(io, handle, &[b"RSET\r\n"])` becomes `smtp_command_send(io, handle, b"RSET\r\n")`. A command built in a `Vec` reaches the host without a copy.
- **BREAKING**: Split the `client` module by concern: `SmtpClientError` moves to `client::error`, `SmtpClientStd` to `client::std` and `SMTP_READ_TIMEOUT` to `client::connect`.
- **BREAKING**: Renamed `SmtpClientStdConnectOptions` to `client::connect::SmtpClientConnectOptions`, under the `connect` feature: the options need no blocking runtime, and a client on another runtime takes them too.
- **BREAKING**: Split the `session` module by concern: `SmtpSessionOpenError` moves to `session::error`, `SmtpSessionTransport`, `default_alpn` and `default_port` to `session::transport`.
- **BREAKING**: Ported the server session onto io-free: `SmtpServerSession::serve(io, handle)` is an `async fn` serving the whole connection over any vocabulary meeting `SmtpServerIo`, in place of `resume(SmtpServerArg)` returning a `SmtpServerState`.

  `WantsRead`, `WantsWrite` and `WantsTlsUpgrade` become io-free's `NetRead`, `NetWrite` and `NetTlsAccept`, the server side of the handshake: the host brings its own certificate, the session names no host. `WantsAuth`, `WantsMailFrom`, `WantsRcptTo` and `WantsMessage` become the requests `SmtpServerCredentialsVerify`, `SmtpServerSenderAccept` (a `SmtpServerSender`), `SmtpServerRecipientAccept` (a `SmtpServerRecipient`) and `SmtpServerMessageDeliver` (a `SmtpServerMessage`, envelope and data).

  The first three are answered with a `SmtpServerVerdict` (`Accept`, `Reply`), the message with a `SmtpServerDelivery` (`Accept`, `Reply`, `Replies`). `server::session::SmtpServer` is the vocabulary of these requests, its `SmtpServerYield` and `SmtpServerOutput` their sums. A host may await its own work before answering, and the `serve` future is `Send`.

- **BREAKING**: Changed `SmtpServerError`: `UnexpectedArg` becomes `UnexpectedVerdict`, an SMTP message answered with no reply or with several, and `Closed` (a session served twice) and `Net` (a failed read, write or TLS upgrade, the host's error as its source) are new. The enum is no longer `PartialEq` nor `Eq`.
- **BREAKING**: Changed the `server` feature to pull io-free, and the `coroutine` module to need the `client` feature.
- Changed the reply, DATA and server line searches to the memchr crate, without its default features, a new dependency of `client` and `server`.

### Removed

- **BREAKING**: Removed `rfc3207::starttls::SmtpStartTlsCommand`, `rfc5321::data::SmtpDataCommand`, `rfc5321::data::SmtpDataBody`, `rfc5321::quit::SmtpQuitCommand` and `rfc5321::rset::SmtpRsetCommand`: since the coroutines moved to the flat core they write their command bytes as literals, and these types no longer said what goes on the wire.
- **BREAKING**: Removed the `rustls-ring`, `rustls-aws`, `native-tls` and `vendored` cargo features, and the `anyhow` dependency: the application enables the provider on pimalaya-stream.
- **BREAKING**: Removed `SmtpClientStd::stream_mut`, `SmtpClientStd::set_stream` and the `SmtpStream` trait with its `as_any_mut` downcast: the client holds no stream of its own, its host does.
- **BREAKING**: Removed `SmtpClientStd::new`, which wrapped a stream the caller opened: a host opens its own streams, so a client is built by `SmtpClientStd::connect`, and a caller with a transport of its own implements `SmtpClient::run` on it.
- Removed the chumsky dependency, and six crates of the normal build with it.
- **BREAKING**: Removed `SmtpGreeting::parse`, `SmtpEhloResponse::parse`, `SmtpDomain::parse`, `SmtpText::parse` and `SmtpReplyCode::parse`.

  A reply is read with `SmtpResponse::parse`, then `SmtpGreeting::from_response` or `SmtpEhloResponse::from_response`; a domain and a text with `TryFrom<&str>`, a reply code with `TryFrom<u16>`.

- **BREAKING**: Removed `SmtpAtom`, which no command took.
- **BREAKING**: Removed the `client::default_alpn` and `client::default_port` re-exports, and `SmtpClientStd::default_alpn` and `SmtpClientStd::default_port`: `session::transport::default_alpn` and `default_port` stay.
- **BREAKING**: Removed `SmtpServerArg`, `SmtpServerState`, `SmtpServerSession::resume` and `coroutine::SmtpCoroutineState`, with the hand-written server state machine.

### Fixed

- Fixed an AUTH LOGIN exchange whose server prompted past the password and never answered the cancellation reporting a refusal read whole: it fails with the cancellation's `Send` error, which `SmtpClientError::is_connection_lost` tells lost.

- Fixed `SmtpClientStd` and `SmtpClientStd::connect` answering a write before flushing it: a stream buffering its writes, such as a TLS session, kept the command from the server while the client waited for the reply, or reported a transport error only on the next read.

- Fixed the reply readers searching the whole unread reply again for its end at each read: they resume where the last search stopped, so a reply arriving in k reads costs its length to search, not up to k times it.

- Fixed the server message buffer growing past the size cap: it doubled as `Vec` does, so a peer choosing its read lengths could end a message just under the cap in a buffer of almost twice the cap (50 MiB under the default 25 MiB). It now grows up to the cap at most.

- Fixed `server::session::SmtpServerSession` keeping a plaintext AUTH identity across the STARTTLS upgrade (RFC 3207 4.2): a man in the middle authenticating as himself before forwarding STARTTLS had the client's messages over TLS carry his identity.

- Fixed the greeting, `EHLO`, `STARTTLS` and command coroutines reading the bytes past a reply as part of it.

  Each now consumes and parses its reply alone, up to its last line, and leaves the bytes past it unread for the next coroutine, so a reply ends the same whatever reads the server's bytes came in. `SMTP_MAX_REPLY_LEN` bounds that reply only: early bytes after a complete reply no longer make it `TooLarge`.

## [0.10.0] - 2026-11-19

### Added

- Added the `server` cargo feature and the `server` module: `server::command::SmtpServerCommand` (command parser), `server::reply::SmtpServerReply` (reply writer, multiline, enhanced status codes) and `server::session::SmtpServerSession`, an I/O-free SMTP submission and LMTP session with PIPELINING, SIZE, 8BITMIME, SMTPUTF8, ENHANCEDSTATUSCODES, DSN, STARTTLS and AUTH PLAIN and LOGIN through the io-sasl server side.

- Added `rfc3461::parameter::xtext_decode`, and `SmtpDsnNotify::is_never` and `SmtpDsnNotify::contains`.

- Added a `server` fuzz target.

### Changed

- **BREAKING**: Changed the io-sasl dependency to 0.3.
- **BREAKING**: Renamed the `client` cargo feature, the std-blocking client, to `std`.

  A consumer enabling it changes `features = ["client"]` to `features = ["std"]`. The TLS features now imply `std`.

- **BREAKING**: Gated the client coroutines behind a new `client` cargo feature, on by default.

  `message`, `send`, `session`, `sasl`, `rfc7628`, `rfc7677`, `rfc3207::starttls`, `rfc4954::auth`, `rfc4954::auth_data` and the command modules of `rfc5321` need it; the wire-format types do not. A `default-features = false` consumer using the coroutines adds `features = ["client"]`.

- **BREAKING**: Required io-sasl with its `client` feature for the client side and its `server` feature for the server side.

## [0.9.0] - 2026-11-13

### Changed

- **BREAKING**: Changed the pimalaya-stream dependency to 0.4.

  Its `tls::Tls` moved the trusted certificate from `cert` to `server`, and gained `client`, the certificate presented when the server asks for one (mutual TLS).

## [0.8.0] - 2026-11-13

### Added

- Added `SmtpSyntaxError`, returned by the constructors of the command arguments.

- Added `TryFrom<&str>` for `SmtpLocalPart`, `SmtpDomain`, `SmtpAddressLiteral`, `SmtpEhloDomain` and `SmtpMailbox`.

  A mailbox parses from its wire form, such as `alice@example.org` or `"john doe"@[192.0.2.1]`. Non-ASCII characters are accepted (RFC 6531 3.3).

- Added `SmtpLocalPart::quote`, building a local part from unquoted content.

- Added `SmtpParameter::new`, with the `keyword` and `value` readers.

- Added `SmtpGeneralAddressLiteral`.

- Added `SmtpString`, the atom or quoted string `NOOP` takes.

- Added `SmtpAuthMechanism`, the SASL mechanism name `AUTH` takes.

- Added `SmtpMessageSendOptions::skip_refused_recipients`, sending to the recipients the server accepts when it refuses others.

  **BREAKING**: a struct literal of the options needs `..Default::default()`.

- Added `SmtpMessageSendRefusal`, a refused recipient with the reply code and text.

- Added `SmtpMessageSendError::NoRecipient`, for a send whose every recipient was refused.

- Added `SmtpResponse::message`, every line of a reply joined by a space.

- Added `SmtpAuthScramSha256Options::scram`, the bounds of the iteration count a server may announce.

  **BREAKING**: a struct literal of the options needs the field.

- Added `SmtpSessionOpenOptions::scram_min_iterations` and `scram_max_iterations`, the same bounds for a session and for `connect`.

  **BREAKING**: a struct literal of the options needs `..Default::default()`.

### Changed

- **BREAKING**: Made the field of `SmtpLocalPart` and of `SmtpDomain` private.

- **BREAKING**: Made the fields of `SmtpParameter` private.

  The keyword is an esmtp-keyword, no `SmtpAtom` any more.

- **BREAKING**: Changed `SmtpAddressLiteral::General` to hold a `SmtpGeneralAddressLiteral`.

- **BREAKING**: Changed `SmtpParameter::envid` and `SmtpParameter::orcpt_rfc822` to return a `Result`.

  They take the value before encoding and refuse what is not printable US-ASCII.

- **BREAKING**: Changed `SmtpNoopCommand::string` to a `SmtpString`.

- **BREAKING**: Changed `SmtpAuthCommand::mechanism` to a `SmtpAuthMechanism`.

- Changed `SmtpMessageSend` to remove the `Resent-Bcc` field too (RFC 5322 3.6.6).

- **BREAKING**: Changed `SmtpMessageSendError::RcptTo` to name the recipient.

  It is `RcptTo { forward_path, error }`.

- **BREAKING**: Changed `SmtpMessageSend` and the `send` method of both client traits to return the refused recipients.

  The list is empty unless `skip_refused_recipients` is set.

- **BREAKING**: Changed `SmtpGreeting::domain` and `SmtpEhloResponse::domain` to a `SmtpText`, the name as the server gave it.

- Changed the `scram` feature to pull no randomness: `rand` comes with the TLS features, without its default features.

  The coroutines with `scram` build without std; only `connect` draws a nonce.

- **BREAKING**: Changed the io-sasl dependency to 0.2.

  PLAIN and SCRAM-SHA-256 now prepare their credentials in every build (RFC 4013): a password SASLprep alters is sent prepared, and one it prohibits fails the exchange. A SCRAM client nonce shorter than 18 bytes is refused.

- **BREAKING**: Changed the `auth_scram_sha256` method of both client traits to take a `SaslScramOptions`.

### Fixed

- Fixed a failed `AUTH` exchange leaving the server waiting for a response.

  When a mechanism refuses a challenge, or a challenge is not base64, the six mechanism coroutines send `*` and read the reply before failing (RFC 4954 4), so the connection takes another command.

- Fixed the `tokio_session` example not requiring the `client` feature.

- Fixed a refused greeting or `EHLO` being reported as a parse error.

  `SmtpGreetingGetError` and `SmtpEhloError` gained `Rejected { code, message }`, so a `554` banner or a `550` to `EHLO` keeps its code and text. **BREAKING**: both enums are exhaustive.

- Fixed the greeting and `EHLO` failing on a server name that is not a strict domain, such as an address literal (RFC 5321 4.2).

- Fixed a rejection keeping only the first line of a multi-line reply.

  Every `Rejected` message joins the lines with a space.

- Fixed `SmtpMessageSend` leaving the transaction open after a refused recipient or a refused `DATA` command.

  It sends `RSET` before failing, so the connection takes another `MAIL FROM`.

- Fixed `SmtpSessionTransport::from_url` keeping the brackets of an IPv6 host.

- Fixed a `Bcc` field following a bare CR line ending being transmitted to every recipient.

  The removal reads lines as `DATA` ends them: at CRLF, a bare CR or a bare LF.

- Fixed a local part needing quotes, such as `john doe`, being sent unquoted.

  `TryFrom<&str>` refuses it and `SmtpLocalPart::quote` quotes it.

- Fixed `ENVID` and `ORCPT` values being sent without their xtext encoding (RFC 3461 4).

### Security

- Fixed caller strings reaching the `MAIL FROM`, `RCPT TO`, `EHLO`, `HELO`, `NOOP` and `AUTH` lines unchecked.

  A CR LF in a local part, a domain, a parameter, an address literal, a `NOOP` string or a mechanism name added commands to the session.

- Fixed SCRAM-SHA-256 deriving its key for whatever iteration count the server announced.

  A count below 4096 or above five million fails the exchange before the derivation, unless the options move the bounds.

## [0.7.1] - 2026-11-03

### Security

- Raised the pimalaya-stream requirement to 0.3.1, fixing RUSTSEC-2026-0346 to RUSTSEC-2026-0349.

  It requires rustls 0.23.46, and its io-proxy 0.1.1 no longer pulls the base64 crate.

## [0.7.0] - 2026-11-03

### Added

- Added `SmtpAuthCapability::available_mechanisms`, the advertised mechanisms this build frames, most preferred first.

- Added a `reply` fuzz target over the reply parsers and the coroutines reading them.

### Changed

- **BREAKING**: Replaced the base64 crate with [base64-codec](https://crates.io/crates/base64-codec) for the `AUTH` payloads.

  `SmtpAuthDataError::Base64` and `SmtpAuthChallengeError::Base64` carry no base64 crate error any more. Payloads decode leniently: a missing padding, non-zero trailing bits and blanks are accepted, any other byte outside the alphabet refused.

- Changed the minimum Rust version to 1.89.

- Changed `SmtpData` and `SmtpMessageSend` to prepare the message in one pass.

  A message needing no rewrite is sent without a copy, up to 14 times faster.

### Fixed

- Fixed a reply whose last line is the code alone, such as `250\r\n`, never completing (RFC 5321 4.2.1).

- Fixed a reply text holding non-ASCII bytes failing the parse.

  Bytes from 0x80 decode as UTF-8, with replacement characters when invalid.

- Fixed bare CR and bare LF line endings reaching the server in `DATA` (RFC 5321 2.3.8).

  `SmtpData` sends every line ending as CRLF and doubles the dot after a bare one too.

- Fixed a reply never ending growing the client memory without limit.

  The greeting, `EHLO`, `STARTTLS` and command coroutines fail with `TooLarge` past `SMTP_MAX_REPLY_LEN`, 64 KiB. **BREAKING**: `SmtpCommandSendError`, `SmtpEhloError` and `SmtpGreetingGetError` gained the `TooLarge` variant.

- Fixed a one-word SCRAM-SHA-256 success reply, such as `235 2.7.0 Accepted`, failing a verified exchange with `UnexpectedChallenge`.

## [0.6.0] - 2026-10-09

### Added

- Added `mail_parameters` and `rcpt_parameters` to `SmtpMessageSendOptions`, the ESMTP parameters of MAIL FROM and of every RCPT TO, such as the DSN ones (RFC 3461).

### Changed

- **BREAKING**: `SmtpMessageSendOptions` gained two fields, so a struct literal needs `..Default::default()`.

## [0.5.0] - 2026-09-29

### Added

- Added `SmtpClientStdConnectOptions`, whose `proxy` field tunnels the connection through a SOCKS5 or HTTP proxy.

### Changed

- **BREAKING**: `SmtpClientStd::connect` takes `(url, domain, opts)`, the TLS configuration, the SASL mechanism and the session options moving into `SmtpClientStdConnectOptions`.

## [0.4.0] - 2026-09-26

### Added

- Added `SmtpMessageSendOptions`, whose `keep_bcc` field transmits the `Bcc` field as given.

### Changed

- **BREAKING**: `SmtpMessageSend::new` and the `send` method of both client traits take a `SmtpMessageSendOptions`.

### Fixed

- Fixed the `Bcc` field being transmitted to every recipient (RFC 5322 3.6.3).

  `SmtpMessageSend` removes it before `DATA`, folded lines included, unless `keep_bcc` is set.

## [0.3.0] - 2026-08-15

### Added

- Added the `session` module and its `SmtpSessionOpen` coroutine, covering everything from an address to an authenticated session.

  It yields transport requests (`WantsTcpConnect`, `WantsTlsConnect`, `WantsUnixConnect`, `WantsTlsUpgrade`), so any runtime answers them with its own sockets. `SmtpSessionTransport::from_url` maps `smtp://` (25), `smtps://` (465) and `unix://`.

- Added the `SmtpClient` and `SmtpClientAsync` traits: implement `run`, inherit every command.

  The futures of `SmtpClientAsync` are `Send`, so its default bodies survive `tokio::spawn`.

- Added `rfc4954::auth_data::parse_challenge`, and a `Challenge` error variant on every SASL coroutine for a payload that is not valid base64.

- Added a tokio session example.

- Added the `url` cargo feature, gating `SmtpSessionTransport::from_url`. The TLS features enable it.

- Added `session::default_alpn` and `session::default_port`, reachable without the `client` feature.

### Changed

- **BREAKING**: `SmtpClientStd::connect` takes `SmtpSessionOpenOptions` in place of `starttls`, and returns the capabilities of the last EHLO.

- **BREAKING**: Moved the command methods from `SmtpClientStd` to the `SmtpClient` trait.

  Their arguments are now owned or `'static`, so one signature serves both traits.

- **BREAKING**: Renamed `SmtpClientStdError` to `SmtpClientError`, with a new `Transport` variant for transports whose errors are not `std::io::Error`.

- **BREAKING**: Took the SASL mechanisms and credentials from io-sasl.

  The coroutines keep the SMTP framing and send the same bytes. Their errors gained a `Mechanism` variant, and `SmtpSessionOpenError::UnsupportedMechanism` names a mechanism this crate does not frame.

- **BREAKING**: `SmtpAuthPlain::new` takes the authorization identity, and `SmtpAuthOauthbearer::new` the username, host and port (RFC 7628 3.1).

- **BREAKING**: `SmtpAuthScramSha256::new` takes a `SaslScramCreds`, which carries the nonce and the channel binding.

- Made pimalaya-stream an optional dependency, enabled by the TLS features.

- Raised the minimum supported Rust version to 1.88.

### Removed

- **BREAKING**: Removed the `UrlMissingHost`, `UrlUnsupportedScheme`, `StartTlsOverTls` and `ScramSha256NotEnabled` client error variants, folded into `SessionOpen`.

- **BREAKING**: Removed `sasl::auth_login::SmtpAuthLoginCommand`, LOGIN now using `SmtpAuthCommand` like every other mechanism.

### Fixed

- Fixed `Resource temporarily unavailable` errors mid-exchange by bumping pimalaya-stream to 0.3.

  A stream reporting it is not ready is retried for a minute, and a read deadline stops a silent server from blocking forever.

- Refused the STARTTLS upgrade when bytes follow the `220` reply, a plaintext injection RFC 3207 forbids.

- Fixed `SmtpStartTls` always returning an empty remainder past the `220` reply.

- Refused a SCRAM-SHA-256 exchange that ends without a verified server signature.

- Fixed the JSON a server sends when rejecting an XOAUTH2 or OAUTHBEARER token being dropped. It now comes back in `RejectedWithError`.

## [0.2.3] - 2026-07-26

### Added

- Added `SmtpClientStd::default_port`: 465 for `smtps`, 25 otherwise.

## [0.2.2] - 2026-07-25

### Added

- Added back the `unix://` URL scheme to `SmtpClientStd::connect`, to reach a local socket proxy such as sirup.

## [0.2.1] - 2026-07-25

### Fixed

- Disabled the `EHLO` capability refresh after authentication by default.

  Some servers treat it as a session reset, Proton Bridge then rejecting `MAIL FROM`. Re-enable it with the `ensure_capabilities` option.

## [0.2.0] - 2026-07-15

### Added

- Added the raw passthrough coroutine and its client method, for simple request/reply commands.

### Changed

- Prefixed every RFC 5321 wire type with `Smtp` (`SmtpDomain`, `SmtpMailbox`, `SmtpResponse` and the rest).

- Renamed `SendSmtpCommand` to `SmtpCommandSend`, along with its `Ok` and `Error` types.

- Moved the free helpers onto their types, such as `SmtpParameter::envid` and `SmtpClientStd::default_alpn`, and made the utils module private.

- Flattened the RFC 5321 wire types into `rfc5321`: `rfc5321::types::domain::SmtpDomain` is now `rfc5321::SmtpDomain`.

- Bumped pimalaya-stream to 0.1.

## [0.1.0] - 2026-06-03

### Added

- Added the `SmtpCoroutine` trait, mirroring `core::ops::Coroutine`, with the shared `SmtpYield`.

- Added the `smtp_try!` macro, the coroutine equivalent of `?`.

- Added `SendSmtpCommand`, the base coroutine sending one command and parsing its reply.

- Added the RFC 5321 coroutines: greeting, EHLO, HELO, MAIL, RCPT, DATA with dot-stuffing, NOOP, QUIT and RSET.

- Added the `SmtpMessageSend` composite coroutine: MAIL FROM, RCPT TO, then DATA.

- Added the STARTTLS coroutine (RFC 3207).

- Added the SASL coroutines ANONYMOUS, LOGIN, PLAIN, XOAUTH2, OAUTHBEARER (RFC 7628) and SCRAM-SHA-256 (RFC 7677, behind the `scram` feature).

- Added the `initial_request` and `ensure_capabilities` options on every authentication coroutine.

- Added the `client` cargo feature and `SmtpClientStd`, a blocking client over any `Read + Write` stream.

- Added the `rustls-ring` (default), `rustls-aws` and `native-tls` cargo features, enabling `SmtpClientStd::connect` over `smtp://` and `smtps://`.

- Added the `vendored` cargo feature, forwarded to pimalaya-stream.

[Unreleased]: https://github.com/pimalaya/io-smtp/compare/v0.10.0..HEAD
[0.10.0]: https://github.com/pimalaya/io-smtp/compare/v0.9.0..v0.10.0
[0.9.0]: https://github.com/pimalaya/io-smtp/compare/v0.8.0..v0.9.0
[0.8.0]: https://github.com/pimalaya/io-smtp/compare/v0.7.1..v0.8.0
[0.7.1]: https://github.com/pimalaya/io-smtp/compare/v0.7.0..v0.7.1
[0.7.0]: https://github.com/pimalaya/io-smtp/compare/v0.6.0..v0.7.0
[0.6.0]: https://github.com/pimalaya/io-smtp/compare/v0.5.0..v0.6.0
[0.5.0]: https://github.com/pimalaya/io-smtp/compare/v0.4.0..v0.5.0
[0.4.0]: https://github.com/pimalaya/io-smtp/compare/v0.3.0..v0.4.0
[0.3.0]: https://github.com/pimalaya/io-smtp/compare/v0.2.3..v0.3.0
[0.2.3]: https://github.com/pimalaya/io-smtp/compare/v0.2.2..v0.2.3
[0.2.2]: https://github.com/pimalaya/io-smtp/compare/v0.2.1..v0.2.2
[0.2.1]: https://github.com/pimalaya/io-smtp/compare/v0.2.0..v0.2.1
[0.2.0]: https://github.com/pimalaya/io-smtp/compare/v0.1.0..v0.2.0
[0.1.0]: https://github.com/pimalaya/io-smtp/compare/root..v0.1.0
