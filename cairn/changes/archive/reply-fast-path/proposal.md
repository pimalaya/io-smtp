---
cairn: change
id: reply-fast-path
status: landed
created: 2026-12-04
---

# Read well-formed replies by hand

## Why

Every reply (greeting, `EHLO`, `STARTTLS`, each command) goes through `SmtpResponse::parse`, a chumsky parser that builds its alternative errors even when it succeeds. On the flat-io branch it costs about 2,900 instructions for `250 2.0.0 Ok` and about 3,700 per `EHLO` line: half of a `NOOP` round trip through the pump, three quarters of a long `EHLO`, more than the coroutine core's own cost per request (night audit of 2026-12-03, finding 7).

## What

- `SmtpResponse::parse` first reads `*( code "-" [text] CRLF ) code [SP [text]] CRLF` by hand, with the parser's code and text byte classes, and builds the same response.
- Any input it does not take goes to the chumsky parser, so the errors of a malformed reply are unchanged.
- A unit test checks that both agree on every input one byte away from a set of replies.
