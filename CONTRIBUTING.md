# Contributing guide

Thank you for investing your time in contributing to I/O SMTP.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs: it is the architecture document of this crate;
4. the [cairn/](./cairn) folder for the development history and living plans (the Cairn convention: spec/, changes/, log/).

Everything below documents only what differs from the Pimalaya standards.

## Cairn

This repository follows [Cairn](https://github.com/pimalaya/cairn): a living spec, reviewable change proposals and a dated log, kept next to the code. Non-trivial work starts with a change folder under cairn/changes, and nothing behavioural is done until its delta is folded into cairn/spec and an entry is appended to cairn/log. The activation stanza is [AGENTS.md](./AGENTS.md).

## Feature matrix

The crate splits by side: the wire-format types build in every shape, `client` gates the client coroutines and the client traits, `server` the server side, `std` the std-blocking client on pimalaya-stream's `NetHost` on top of `client`, and `pim` the io-pim backend. The default is `client`, `scram` and `std`. On top of the standard layered checks, io-smtp gates the SCRAM-SHA-256 mechanism behind the scram feature (it pulls the hmac, pbkdf2 and sha2 crates through io-sasl), so build both sides of that gate too. The feature pulls no randomness: the coroutine takes the client nonce with the credentials, and `rand` comes with `std`, whose `connect` draws a nonce the caller left empty.

The crate picks no TLS provider: an application enables one on pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and the dev-dependency enables `rustls-ring` for the tests.

```sh
cargo build --no-default-features                           # types only
cargo build --no-default-features --features client         # client coroutines, no std leak
cargo build --no-default-features --features client,scram   # client coroutines + SCRAM-SHA-256
cargo build --no-default-features --features server         # server side only, no std leak
cargo build --no-default-features --features std            # std client, no SCRAM
cargo build --no-default-features --features pim            # io-pim backend over the client coroutines
cargo build --release                                       # default: std client + scram
cargo build --all-features                                  # everything
```

## Layers

tests/nesting.rs drives whole sessions through relays and ciphers stacked up to three deep, against a server that sends each reply once and answers any further read as a stall, as a socket blocks, and that fails a TLS upgrade over plaintext still in the socket. Its seeded sweep is the STARTTLS-injection guard: whatever the read sizes, the layers and their buffers, a session never takes plaintext sent past the `220` for bytes sent over TLS. A change to the session, STARTTLS or the readers keeps it green.

## Provider tests

The tests folder ships ignored end-to-end tests against real servers: fastmail, gmail and outlook read credentials from environment variables (documented in each file's header), stalwart expects a local instance started with tests/stalwart.sh. Run one with cargo test --test followed by its name and -- --ignored.

## Fuzzing

The fuzz folder holds two cargo-fuzz targets, one over the reply parsers and the coroutines reading them, one over the server session; [fuzz/README.md](./fuzz/README.md) has the oracle and the command, run through the `fuzz` devShell of the flake.

## Coverage

Line coverage is measured with tarpaulin from the devshell; .tarpaulin.toml keeps cairn/ and fuzz/ out of the figure, since cargo test compiles neither:

```sh
cargo tarpaulin --all-features --engine llvm --out Stdout
```
