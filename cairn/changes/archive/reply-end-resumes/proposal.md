---
cairn: change
id: reply-end-resumes
status: landed
created: 2026-12-04
---

# The search for a reply's end resumes

## Why

`response_read` runs its closure on the whole unread view after every read, and `reply_end` searched that view from its start each time. A reply of n bytes arriving k bytes at a time cost about n²/k to search: up to 64 KiB (`SMTP_MAX_REPLY_LEN`) searched again at each read of a slow or adversarial server. The core's `Io::read_until` documentation names the cure: a closure resumes from an offset it keeps. `response_read` already kept one for the trace log (`traced`).

## What

- `reply_end` becomes `ReplyEnd`, a search keeping the start of the line it is in and how far its search for that line's LF went; `response_read` keeps one across the reads of a reply.
- Nothing is consumed before the reply ends, so the view only grows from the same start between two calls, which the resumed offsets rely on.
- A differential test compares the resumed search with the former fresh scan on every read of seeded byte streams cut into seeded reads.

Consumers: none; the reply readers return what they returned.
