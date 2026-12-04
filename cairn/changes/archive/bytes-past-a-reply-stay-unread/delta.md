---
cairn: delta
change: bytes-past-a-reply-stay-unread
---

## ADDED Requirements

### Requirement: A reply reader takes its reply alone
The coroutines reading a reply (the greeting, `EHLO`, `STARTTLS` and every command) SHALL consume and parse the bytes up to the end of the first complete reply only, and SHALL leave every byte past it unread in the host's buffer for the next reader, so that how the server's bytes were cut into reads never changes how a reply ends.

#### Scenario: A reply sent before its command
- GIVEN a server sending `220 mx\r\n250 early\r\n` before the client sent anything
- WHEN the client reads the greeting, then sends `NOOP`
- THEN the greeting is `220 mx` and `NOOP` completes with `250 early`, whether the bytes came in one read or in two

## MODIFIED Requirements

### Requirement: Replies are bounded
The coroutines reading a reply (the greeting, `EHLO`, `STARTTLS` and every command) SHALL fail with `TooLarge(SMTP_MAX_REPLY_LEN)` once the bytes buffered for one reply exceed `SMTP_MAX_REPLY_LEN`, 64 KiB, instead of reading on. Bytes past the end of a complete reply SHALL not count against it. A reply line holds 512 bytes at most (RFC 5321 4.5.3.1.5), so the limit leaves room for the longest `EHLO` response while a server that never ends its reply cannot exhaust memory.

## REMOVED Requirements
