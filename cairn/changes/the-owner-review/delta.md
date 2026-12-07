---
cairn: delta
change: the-owner-review
---

## ADDED Requirements

None yet: each lane adds its own when it lands.

## MODIFIED Requirements

- client.md: the connect options are `SmtpClientConnectOptions` (task 2).
- replies.md: a malformed reply fails with the hand-written `SmtpResponseParseError`, no parser combinator behind the fast path (task 14).
- testing.md: the scripted host lives in tests/scripted/, src/ keeps only unit tests of private items (task 1).
- server.md: the server session is an io-free coroutine (task 3).

## REMOVED Requirements

- replies.md: the agreement test between the fast path and the chumsky parser (task 14).
