---
cairn: log
change: reply-fast-path
landed: 2026-12-04
---

# Well-formed replies are read by hand

The night audit of 2026-12-03 (finding 7) measured that the chumsky reply parser dominated the client: it builds its alternative errors even when it succeeds. `perf stat -e instructions:u` on a scripted in-memory server, per iteration: a `NOOP` cost 5,517 instructions, a session (greeting, `EHLO`, `AUTH PLAIN`, a 2 KiB message, `QUIT`) 81,046, a 103-line `EHLO` response 525,394.

`SmtpResponse::parse` now reads `*( code "-" [text] CRLF ) code [SP [text]] CRLF` by hand, with the parser's code (`2`-`5`, digit, digit) and text (HT, 0x20 to 0x7E, 0x80 and up) byte classes, the same `String::from_utf8_lossy` lines and the code of the last line. On any other input it returns nothing and the chumsky parser runs, so the errors of a malformed reply are unchanged. After: `NOOP` 2,641, session 47,382, `EHLO` 137,303.

The `SmtpGreeting::parse` and `SmtpEhloResponse::parse` public functions keep the chumsky parser: the coroutines read greetings and `EHLO` responses through `SmtpResponse::parse`.

Capabilities moved: replies (ADDED "Well-formed replies skip the parser").

Verified: `well_formed_path_matches_the_parser` compares both on every input one byte away from six replies (each byte replaced by every value, every value inserted, each truncation); it fails on mutants dropping TAB from the text bytes, taking class 1, taking DEL, taking bytes after the last line or refusing subject 9. `cargo test --all-features` and `cargo clippy --all-targets --all-features` clean.
