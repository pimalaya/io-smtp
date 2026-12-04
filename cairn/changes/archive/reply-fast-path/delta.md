---
cairn: delta
change: reply-fast-path
---

## ADDED Requirements

### Requirement: Well-formed replies skip the parser
`SmtpResponse::parse`, which every reading coroutine calls, SHALL read a well-formed reply without the parser combinators and SHALL return for it what the chumsky parser returns. Any other input SHALL go to the chumsky parser, so that the errors of a malformed reply stay its own. A unit test SHALL check that both agree on every input one byte away from a set of replies.

## MODIFIED Requirements

## REMOVED Requirements
