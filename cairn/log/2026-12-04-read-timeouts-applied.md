---
cairn: log
change: read-timeouts-applied
landed: 2026-12-04
---

# A read asking a timeout times out at it

Finding 42 of the night audit of 2026-12-03. `NetHost` dropped the timeout of a `NetRead` and read under the stream's own strategy, pimalaya-stream's default `Retry::Until(60 s)` with a socket read deadline of 60 s, whose running out it answered as `NetError::Failed` around an `io::Error` of kind `TimedOut`. The new test `a_silent_peer_times_the_read_out_at_its_timeout` (tests/net_host.rs) reads with a timeout of 200 ms from a silent loopback peer: on the previous code the host gave no answer within the test's 10 s bound, blocked in the 60 s budget.

`net::read` now reads a `Stream` for a request. With a timeout asked, it sets the stream's public `retry` to `Retry::Until(timeout)` and its socket read deadline to the same value, reads, then puts back the strategy the stream was opened with and the deadline it implies (none for `Retry::Never`); the budget running out, which pimalaya-stream reports as an `io::Error` of kind `TimedOut`, answers `NetError::TimedOut`. Keeping a `Retry::Until` rather than `Retry::Never` with a bare deadline keeps the transient `WouldBlock` some platforms report mid-exchange from ending the wait early. A zero timeout, which a socket refuses, stands as 1 µs. With no timeout asked nothing changes. `NetHost` and `SmtpClientStd::connect` answer reads through it; the SMTP coroutines ask no timeout today, so `connect` behaves as before. `client::read` now takes a read already mapped to a `NetError`. The test also checks the restore: the peer speaks 400 ms after the timed read, and a read without a timeout waits for it; with the restore removed it failed with `TimedOut`.

`SmtpClientStd::run` still reads its boxed `Read + Write` stream without the asked timeout, having no deadline to set on it; no SMTP coroutine asks one.

Capabilities moved: client (ADDED "A read asking a timeout times out at it").
