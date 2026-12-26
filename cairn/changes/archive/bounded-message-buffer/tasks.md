---
cairn: tasks
change: bounded-message-buffer
---

# Tasks

- [x] Test a message just under the cap read in chunks chosen to overshoot it, failing against the previous code (capacity 2,096,640 under a 1 MiB cap)
- [x] Grow the message buffer up to the cap at most
- [x] Append DATA in runs, stopping only at a line ending followed by a dot or by the end of the input
- [x] Test random bodies in random reads against a byte-by-byte reader, and check it catches mutants of the run loop
- [x] Count instructions before and after
- [x] CHANGELOG, spec, log
