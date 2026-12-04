---
cairn: log
change: flushed-writes
landed: 2026-12-04
---

# A write answered is a write flushed

Finding 41 of the night audit of 2026-12-03. `SmtpClientStd::run` and `SmtpClientStd::connect` answered a write `Ok` once `write_all` returned, without flushing; `NetHost` alone flushed. The same holds on master. The new test `a_write_answered_has_reached_the_peer` (tests/hosts.rs) runs the std client over a loopback socket whose writes go through a `BufWriter`, with a read timeout of 2 seconds: on the previous code `EHLO` stayed in the buffer and the client failed with `Ehlo(Net(Failed(Os { code: 11, kind: WouldBlock, .. })))`, waiting for a reply to a command the server never received.

The TLS streams the crate and its examples use buffer too. A rustls `Stream` accepts the plaintext, tries the socket and drops that error (rustls 0.23 src/stream.rs, `let _ = self.conn.complete_io(self.sock)`), so a transport failure came back on the next read rather than on the write; its read sends what is pending first, unless plaintext is already buffered. tokio-rustls returns `Ok` with records left in the session when the socket is not ready, and its read does not send them: a deadlock on the reply.

`client::write` writes the bytes whole, flushes them, and maps either failure to a `NetError`; `run`, `connect` and `NetHost` answer every write through it. The examples std_coroutine, tokio_coroutine and tokio_session (its TLS variant) and the live-test driver in tests/common.rs flush after writing. The doc examples of the command modules write to a `TcpStream`, which buffers nothing, and are left as they are.

Capabilities moved: client (ADDED "A write answered has reached the transport").
