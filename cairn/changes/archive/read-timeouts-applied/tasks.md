---
cairn: tasks
change: read-timeouts-applied
---

# Tasks

- [x] Reproduce: `NetHost` reading 200 ms from a silent loopback peer gives no answer within 10 s
- [x] Add `net::read` (asked timeout as budget and deadline for one read, put back after, `TimedOut` answered), answer reads of `NetHost` and `connect` through it
- [x] Test the stream's own budget restored after a timed read
- [x] Spec, log; no CHANGELOG entry: `NetHost` was never released, so its timed read goes into the flat-io Added entry when that is written
