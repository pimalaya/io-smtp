---
cairn: spec
capability: replies
status: current
---

# Replies

How the coroutines read what a server answers: the greeting, the `EHLO` response and the reply to every other command (RFC 5321 4.2).

## Requirement: Replies are bounded

The coroutines reading a reply (the greeting, `EHLO`, `STARTTLS` and every command) SHALL fail with `SmtpCommandSendError::TooLarge(SMTP_MAX_REPLY_LEN)`, held by their `Send` variant, once the bytes buffered for one reply exceed `SMTP_MAX_REPLY_LEN`, 64 KiB, instead of reading on. Bytes past the end of a complete reply SHALL not count against it. A reply line holds 512 bytes at most (RFC 5321 4.5.3.1.5), so the limit leaves room for the longest `EHLO` response while a server that never ends its reply cannot exhaust memory.

### Scenario: An endless multi-line reply
- GIVEN a server answering with `250-` continuation lines forever
- WHEN the coroutine has buffered more than 64 KiB
- THEN it completes with `TooLarge(65536)` and asks for no further read

## Requirement: A reply reader takes its reply alone

The coroutines reading a reply (the greeting, `EHLO`, `STARTTLS` and every command) SHALL consume and parse the bytes up to the end of the first complete reply only, and SHALL leave every byte past it unread in the host's buffer for the next reader, so that how the server's bytes were cut into reads never changes how a reply ends.

### Scenario: A reply sent before its command
- GIVEN a server sending `220 mx\r\n250 early\r\n` before the client sent anything
- WHEN the client reads the greeting, then sends `NOOP`
- THEN the greeting is `220 mx` and `NOOP` completes with `250 early`, whether the bytes came in one read or in two

## Requirement: Replies are fuzzed

A `reply` fuzz target SHALL feed arbitrary reads followed by EOF to the reading coroutines and to the LOGIN and SCRAM-SHA-256 exchanges, and the first read to the reply and challenge parsers, asserting no panic, no read asked for after EOF more than twice, and no `TooLarge` before the limit was passed. It SHALL also assert that a parsed reply is complete and reads as a greeting and as an `EHLO` response, that a parse error points at a byte of the input or at its end and names the byte found there, and that neither the greeting nor the `EHLO` coroutine reports a 220, respectively 250, as refused.

## Requirement: A last line may be the code alone

The reply parser and the reply, greeting and `EHLO` completeness checks SHALL take a last line of the code alone, with or without its space, as the end of the reply (RFC 5321 4.2.1), its text being empty.

### Scenario: A bare code
- GIVEN a server answering `250-First line\r\n250\r\n`
- WHEN the reply is read
- THEN it completes with code 250 and an empty last line

## Requirement: Any reply text is acceptable

Reply text SHALL accept HT, every byte from 0x20 but DEL, decoded as UTF-8 with replacement characters for invalid sequences (RFC 5321 4.2), so a server answering in UTF-8 still yields its code.

## Requirement: A refused greeting or EHLO is a rejection

`smtp_greeting_get` and `smtp_ehlo` SHALL read their reply as any other reply, and SHALL complete with `Rejected { code, message }` when its code is not 220, respectively 250. `Send(ParseResponse(..))` SHALL be left to bytes that are no reply at all. `SmtpGreeting::from_response` and `SmtpEhloResponse::from_response` SHALL read a reply whatever its code: checking it is the coroutines' part. A caller can so tell a transient refusal from a permanent one, and an `EHLO` the server does not know (500, 502) from the rest.

### Scenario: A banner turning the client away
- GIVEN a server greeting with `554-5.7.1 Service unavailable\r\n554 5.7.1 client host blocked\r\n`
- WHEN the greeting is read
- THEN it completes with `Rejected { code: 554, message: "5.7.1 Service unavailable 5.7.1 client host blocked" }`

## Requirement: A rejection carries every line

The `message` of every `Rejected` error SHALL be the text of all the lines of the reply, joined by a space, empty lines left out.

## Requirement: The server name is taken as given

The greeting and the `EHLO` response SHALL take the first word of their first line as the name the server gives itself, without checking it against a grammar, and the rest of that line as text. A first line with no word SHALL yield an empty name. Every other line of an `EHLO` response that is not empty SHALL be a capability. The strict `Domain` production stays with what the client sends.

### Scenario: An address literal in the banner
- GIVEN a server greeting with `220 [192.0.2.1] ESMTP ready\r\n`
- WHEN the greeting is read
- THEN it completes with the name `[192.0.2.1]` and the text `ESMTP ready`

## Requirement: A malformed reply names where it breaks

`SmtpResponse::parse`, which every reading coroutine calls, SHALL read `*( code "-" [text] CRLF ) code [SP [text]] CRLF` by hand, consuming its whole input, with no parser combinator crate. On any other input it SHALL fail with `SmtpResponseParseError`: the `offset` of the first byte off the grammar, the byte `found` there (none at the end of the input), and what the grammar `expected` there: `ReplyCode` (a digit, the first 2 to 5), `Separator` (`-`, a space or CRLF after the code), `Text` (a text byte or the CRLF ending the line), `Crlf` (the LF after a CR) or `End` (nothing past the last line). Its message SHALL print the found byte escaped, so a peer's bytes cannot break the line it is printed on. A reading coroutine SHALL return it as the source of `SmtpCommandSendError::ParseResponse`. Tests SHALL pin each class, and SHALL check on every input one byte away from a set of replies that the error points at a byte of the input or at its end.

### Scenario: A malformed reply under NOOP
- GIVEN a server answering `NOOP` with `250x a\r\n250 b\r\n`
- WHEN the error chain is walked through `source()`
- THEN it reads `SMTP NOOP failed`, `Malformed SMTP reply`, `Parse SMTP response error: expected '-', ' ' or CRLF at byte 3, found "x"`

## Requirement: The greeting and EHLO wrap the exchange

`SmtpGreetingGetError` and `SmtpEhloError` SHALL hold `Rejected { code, message }` and `Send(SmtpCommandSendError)`, as the other command errors do. `Send` SHALL print `SMTP greeting failed`, respectively `SMTP EHLO failed`, and SHALL return the exchange error (end of stream, oversized or malformed reply, network failure) as its source.

## Requirement: The end of a reply is searched once

The reply readers SHALL resume their search for the end of the first reply where the previous read left it, so that each byte of a reply is searched once, however many reads it arrives in, and SHALL find the same end a search from the start of the unread bytes finds.

### Scenario: A long reply in small reads
- GIVEN a 64 KiB `EHLO` response arriving a few bytes per read
- WHEN the client reads it
- THEN the search for its end goes over each byte once, not over the whole unread reply again at each read
