---
cairn: log
change: reply-end-resumes
landed: 2026-12-04
---

# The search for a reply's end resumes

`response_read` runs its closure on the whole unread view after every read, and `reply_end` searched that view from its start each time, so a reply of n bytes arriving k bytes at a time cost about n²/k to search, up to the 64 KiB of `SMTP_MAX_REPLY_LEN`. The core's `Io::read_until` documentation names the cure, an offset the closure keeps, as `response_read` already did for its trace log.

`reply_end` became `ReplyEnd`, which keeps the start of the line it is in and how far its search for that line's LF went; `response_read` keeps one across the reads of a reply. Nothing is consumed before the reply ends, so the view only grows from the same start between two calls.

`a_resumed_search_matches_a_fresh_one_over_any_reads` cuts 20,000 seeded reply-like streams into seeded reads of 1 to 24 bytes and compares the resumed search with the former fresh scan after every read. It fails on a mutant resuming the line at the search offset instead of the line's start. No timing was taken.

Capabilities moved: replies (ADDED "The end of a reply is searched once").

Verified: `cargo test --all-features`, `cargo clippy --all-targets` with all features, without default features, with `client` alone and with `server` alone, `cargo doc --no-deps --all-features`, and the fuzz crate's `cargo check --bins`.
