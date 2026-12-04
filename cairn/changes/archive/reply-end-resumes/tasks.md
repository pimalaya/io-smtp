---
cairn: tasks
change: reply-end-resumes
---

# Tasks

- [x] `ReplyEnd` keeps the current line's start and how far its LF search went; `response_read` keeps one across reads
- [x] Differential test against the former fresh scan over 20,000 seeded streams cut into seeded reads; it fails on a mutant resuming the line at the search offset
- [x] Spec, log, CHANGELOG
