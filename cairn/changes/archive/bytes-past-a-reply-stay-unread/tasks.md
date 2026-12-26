---
cairn: tasks
change: bytes-past-a-reply-stay-unread
---

# Tasks

- [x] Reproduce: two replies in one read across two commands, a reply followed by more than 64 KiB, and the std client reading a greeting and an early NOOP reply in one read and in two (three failing tests)
- [x] Frame `response_read` by `reply_end`, bound the reply alone, leave the rest unread
- [x] Read the STARTTLS reply through `response_read`, count the bytes past it with a peek
- [x] CHANGELOG, spec, log
