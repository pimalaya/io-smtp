---
cairn: log
change: bytes-past-a-reply-stay-unread
landed: 2026-12-04
---

# A reply reader takes its reply, nothing more

Findings 21 and 29 of the night audit of 2026-12-03. `response_read`, behind the greeting, `EHLO` and every command, consumed every unread byte once they ended like a reply and parsed them as one. Three tests failed on the previous code: the std client reading `220 mx\r\n250 early\r\n` in one read got `SMTP greeting failed: parse error: expected end of input, found '2' at byte 8` then `SMTP NOOP failed: Reached unexpected EOF on SMTP stream`, where the same bytes in two reads gave a greeting and a NOOP reply; two NOOPs over `250-first\r\n250 one\r\n251 second\r\n` in one read: the first failed to parse both replies as one, and the second asked for a read where its reply was already buffered; a `250 ok\r\n` followed by 64 KiB of early bytes failed with `TooLarge(65536)`.

`response_read` now searches the first `SMTP_MAX_REPLY_LEN` unread bytes for the end of the first reply with `reply_end`, the function STARTTLS already framed by, moved into src/send.rs. It consumes and parses those bytes alone and leaves the rest in the host's buffer, which the core's `read_until` hands to the next reader before asking for a read. `TooLarge` comes only when no reply ends within the limit, so the bytes after a reply no longer count against it. Its `is_complete` parameter is gone; the public `is_complete` functions of the reply types stay.

`smtp_start_tls` reads its reply through `response_read` and counts the bytes left past it with `Io::peek`, so every reader frames replies the same way. Its outcome is unchanged except for one case: a 220 followed by more than 64 KiB of early bytes used to fail with `TooLarge`, and now returns their count, which the session refuses as `StartTlsInjection`.

An unasked reply still answers the next command, the client never pipelining: a server can lie in its replies anyway, and refusing early bytes would depend on whether they arrived before or after the next command was written. The framing costs more per read than before. The old `SmtpResponse::is_complete` returned at once unless the buffer ended with CRLF, and otherwise scanned the last line only, so its cost per read was close to constant. `reply_end` rescans every unread byte on each read, so a reply sent one byte per read costs a quadratic scan, bounded by the 64 KiB window: about 2^31 byte comparisons at worst, from a server the client chose to connect to. It is the cost the STARTTLS reader already paid before this change. Resuming the scan from the last incomplete line, an offset kept in the `read_until` closure, would make it linear; it was left out, being unmeasured.

Capabilities moved: replies (ADDED "A reply reader takes its reply alone"; MODIFIED "Replies are bounded").

Verified: `cargo test --all-features` passed, 324 tests (3 new: two unit tests and tests/replies.rs), 13 ignored; `cargo clippy --all-targets` clean with all features, without default features and with `client` alone.
