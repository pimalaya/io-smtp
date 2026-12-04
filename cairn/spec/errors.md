---
cairn: spec
capability: errors
status: current
---

# Errors

How the errors of this crate read once printed, link by link through `source()`.

## Requirement: An error names its cause once

An error of this crate wrapping another error SHALL print its own level only and SHALL return the wrapped error from `source()`, or SHALL be transparent, printing the inner error's message and returning the inner error's source. No error SHALL print the message of an error it returns as a source. A variant holding a cause opaque to the caller (a parser's message, a reply's text, the payload of an error challenge) MAY print it. Every error message SHALL start with a capital and SHALL NOT end with a dot.

### Scenario: A read fails under a command
- GIVEN a client whose stream fails a read with `peer reset`
- WHEN it sends `NOOP`
- THEN the error chain reads `SMTP NOOP failed`, `SMTP command failed`, `Network request failed`, `peer reset`

### Scenario: A recipient's step fails under send
- GIVEN a client whose server accepts `MAIL FROM`, then whose stream fails a read with `peer reset`
- WHEN it sends a message to `b@localhost`
- THEN the error chain reads `Recipient <b@localhost>`, `SMTP RCPT TO failed`, `SMTP command failed`, `Network request failed`, `peer reset`
