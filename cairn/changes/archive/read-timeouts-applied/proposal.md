---
cairn: change
id: read-timeouts-applied
status: landed
created: 2026-12-04
---

# A read asking a timeout times out at it

## Why

Finding 42 of the night audit of 2026-12-03 (angle app-himalaya). `NetHost` dropped the timeout of a `NetRead` (`NetYield::Read((handle, _))`) and read under the stream's own strategy: pimalaya-stream opens every stream with `Retry::Until(60 s)` and a socket read deadline of 60 s, then turns the budget running out into an `io::Error` of kind `TimedOut`, which the host answered as `NetError::Failed`. A coroutine waiting with a deadline, such as the IMAP port's `imap_idle_wait` re-issuing IDLE on `NetError::TimedOut`, waited 60 s instead of its timeout and then failed instead of timing out. The struct documented it: "Read timeouts are not applied yet".

## What

- `net::read` reads a pimalaya-stream `Stream` for a request: with a timeout asked, the stream's `Retry` becomes `Retry::Until(timeout)` and its socket read deadline the same for this read alone, both put back after it; the budget running out answers `NetError::TimedOut`. A zero timeout stands as the shortest deadline a socket takes (1 µs), so bytes already there still come back.
- `NetHost` and `SmtpClientStd::connect` answer reads through it; `client::read` takes a read already mapped to a `NetError`.
- A test over the loopback: a read asking 200 ms from a silent peer answers `TimedOut` after at least 200 ms, then a read asking none waits 400 ms for the peer, so the stream's own budget came back.
