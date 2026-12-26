---
cairn: tasks
change: reply-fast-path
---

# Tasks

- [x] Read a well-formed reply in `SmtpResponse::parse` without chumsky, falling back to it on anything else
- [x] Differential unit test against the chumsky parser on every input one byte away from six replies, checked against mutants (TAB dropped, class 1, DEL, trailing bytes, subject 9)
- [x] Instruction counts before and after (`NOOP`, session, 103-line `EHLO`)
- [x] CHANGELOG, spec, log
