---
cairn: delta
change: family-alignment
---

## ADDED Requirements

### Requirement: Only the network profile the std client holds

`SmtpClientStd::connect` SHALL fail with `SmtpClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: its `NetHost` holds the TLS and proxy of its options as profile 0 only. The error SHALL NOT tell a lost connection.

#### Scenario: Profile 3
- GIVEN session options naming `NetProfile(3)`
- WHEN `connect` runs against a listening socket
- THEN it fails with `ProfileUnsupported(NetProfile(3))`, reading `SMTP network profile 3 unsupported: the std client connects with profile 0 only`, and the socket accepted no connection

### Requirement: One vocabulary over io-free's network group

`coroutine::Smtp` SHALL embed io-free's network group (`Net(group io_free::net_group)`), so that pimalaya-stream's `NetHost::answer` answers it whole, and `SmtpClientStd` SHALL answer every network request with it, a read asking no timeout waiting the host's read timeout. The coroutines SHALL stay bounded by `SmtpIo` and `SmtpSessionIo`, never by `Smtp`. The `run` docs of `SmtpClient` and `SmtpClientAsync` SHALL say that the coroutines read with no deadline of their own, a host setting its own, that `run` takes any future and panics at the first resume of one that is no coroutine over `Smtp`, and that the traits are not dyn-compatible.

#### Scenario: A close asked through run
- GIVEN an `SmtpClientStd` connected to a server
- WHEN a coroutine closing its stream runs through `run`
- THEN the server reads the end of the stream, and the next command fails with an error telling a lost connection

### Requirement: The scripted host

The scripted host of src/coroutine/script.rs SHALL take the shape io-imap's and io-managesieve's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, and `Scripted`, running coroutines one after the other over one read buffer, which a test implements the client traits on. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes.

## MODIFIED Requirements

### Requirement: Features

The client traits (`SmtpClient`, `SmtpClientAsync`), `SmtpClientError`, `IO` and `HANDLE` SHALL sit behind the `client` feature, the feature gating the client coroutines, and SHALL build without std: `client` SHALL pull neither pimalaya-stream nor `rand`. The std-blocking client, its options and its connect SHALL sit behind the `std` feature, which implies `client`. `io-free` SHALL be optional, pulled by `client`.

### Requirement: One coroutine per framed mechanism

io-smtp SHALL frame ANONYMOUS (RFC 4505), LOGIN, PLAIN (RFC 4616), OAUTHBEARER (RFC 7628), XOAUTH2 and SCRAM-SHA-256 (RFC 7677), each as its own coroutine under the `sasl` module. SCRAM-SHA-256 SHALL sit behind the `scram` feature, which is what pulls the hash crates; the rest SHALL be unconditional.

`rfc4954::authenticate::smtp_authenticate` SHALL run the coroutine of the mechanism the credentials (io-sasl's `Sasl`) name, with `SmtpAuthenticateOptions`, and SHALL be the only SASL method of the client traits, `authenticate(sasl, domain, opts)`, and the SASL step of `smtp_session_open`.

The `scram` feature SHALL NOT pull `rand`: the coroutine takes the client nonce with the credentials, so the coroutine layer with `scram` builds without std. `rand` SHALL come with the `std` feature, the connect it gates being the only code drawing a nonce, and without its default features beyond `thread_rng`.

io-sasl computes more mechanisms than this crate frames. Credentials for one io-smtp has no coroutine for SHALL fail `smtp_authenticate` with `SmtpAuthenticateError::UnsupportedMechanism`, and a session with `SmtpSessionOpenError::UnsupportedMechanism`, naming the mechanism, before anything is written, rather than skipping the exchange silently: a caller learns which of its credentials this crate cannot use. A mechanism io-sasl gains under a feature this crate does not enable falls into that same arm, so a build combining the two cannot authenticate by accident.

#### Scenario: Credentials for EXTERNAL
- GIVEN EXTERNAL credentials
- WHEN `smtp_authenticate` runs
- THEN it fails with `UnsupportedMechanism(External)`, nothing written

## REMOVED Requirements
