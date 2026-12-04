---
cairn: change
id: bounded-message-buffer
status: landed
created: 2026-12-04
---

# Bound the server message buffer by the size cap, append DATA in runs

## Why

The night audit of 2026-12-03 found two faults in `SmtpServerSession::read_data`, the same on master (5a5b993).

The size cap was checked on the bytes received, not on the buffer: `extend_from_slice` let `Vec` double the capacity, so a peer choosing its read lengths could end a message just under the cap in a buffer of almost twice the cap. 256 reads of 4095 bytes plus one byte, under a 1 MiB cap, end in a buffer of 2,096,640 bytes; under the default 25 MiB cap a connection can hold almost 50 MiB, and the buffer reaches the caller as is in `WantsMessage`.

The reader also handled one line per turn (a search, the size check, an append, the line start bookkeeping), 140,000 small appends for a 10 MiB message, although only a line ending followed by a dot needs a look at the line start.

## What

- `Data::append` grows the message buffer by doubling, as `Vec` does, but never past the cap (no bound when the cap is 0, `usize::MAX` when the cap does not fit a `usize`).
- `read_data` extends a chunk over every LF until one ends a CRLF line followed by a dot or by the end of the input, then counts and appends the run once. The size grows monotonically, so the cap trips at the same total.
- Not done: reserving from the SIZE parameter of MAIL (a client's claim, which would let it make the server reserve up to the cap without sending), nor streaming the body to the caller, which changes the public `WantsMessage`.
