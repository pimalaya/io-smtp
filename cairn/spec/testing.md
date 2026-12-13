---
cairn: spec
capability: testing
status: current
---

# Testing

The hosts the tests run the coroutines on.

## Requirement: The scripted host

The scripted host of tests/scripted/mod.rs SHALL take the shape io-imap's and io-managesieve's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade`, `Close` and `Fail`, answered by a `Script`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, and `Scripted`, running coroutines one after the other over one read buffer. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes.

## Requirement: Commands run on test catalogues

The tests of the commands SHALL run them on `app!` and `app_async!` catalogues over net modules written in tests/scripted/ and its random module (tests/scripted/random.rs, the bytes 0, 1, 2 and so on, which `Scripted` gives too), never a real server: `net` answering a `Script`, and `replies` answering each read with the next canned reply, accepting every write and failing the read past the last reply as a reset connection. Each module SHALL refuse a network request no SMTP command asks with a wildcard arm. The io-pim backend's tests SHALL run on a catalogue of their own over plain loopback streams. Live tests SHALL run on a catalogue over io-net-std's blocking net module and io-random-std's random module, ignored by default.

## Requirement: Tests through the public API live in tests/

A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries; src/ SHALL keep only the unit tests of private items.
