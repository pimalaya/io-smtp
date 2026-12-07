---
cairn: spec
capability: testing
status: current
---

# Testing

The hosts the tests run the coroutines on.

## Requirement: The scripted host

The scripted host of tests/scripted/mod.rs SHALL take the shape io-imap's and io-managesieve's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, and `Scripted`, running coroutines one after the other over one read buffer and implementing the client traits. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. Beside it, `Replies` SHALL answer each read with the next canned reply, accept every write, and fail the read past the last reply as a reset connection.

## Requirement: Tests through the public API live in tests/

A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries; src/ SHALL keep only the unit tests of private items.
