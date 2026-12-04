---
cairn: change
id: flushed-writes
status: landed
created: 2026-12-04
---

# A write answered is a write flushed

## Why

Finding 41 of the night audit of 2026-12-03 (angle app-neverest). `SmtpClientStd::run` and `SmtpClientStd::connect` answered a write `Ok` after `write_all`, without `flush`; only `NetHost` flushed. Every coroutine reads the reply once its write is answered, so a stream that buffers its writes, which `std::io::Write` allows and which `SmtpClientStd::new` accepts, kept the command from the peer while the client waited for the reply. A rustls `Stream` accepts the plaintext and drops the transport error of that write (`let _ = self.conn.complete_io(self.sock)` in rustls 0.23 src/stream.rs), reporting it on the next call; tokio-rustls returns `Ok` with TLS records left in the session when the socket is not ready, and its read does not send them. The examples and the live-test driver copied the same loop.

## What

- One `client::write` helper writes the bytes whole then flushes them, and answers either failure as a `NetError`; `run`, `connect` and `NetHost` answer every write through it.
- The examples answering writes over TLS (std_coroutine, tokio_coroutine, tokio_session) and the live-test driver flush after writing.
- A host test runs the std client over a loopback socket whose writes wait in a `BufWriter`: it timed out on the `EHLO` reply before.
