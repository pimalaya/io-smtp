---
cairn: delta
change: borrowed-client-arguments
---

## ADDED Requirements

### Requirement: The commands borrow their arguments
The methods of `SmtpClient` and `SmtpClientAsync` SHALL accept their paths, domains, parameters and raw command line with any lifetime, not only `'static`: a command runs to completion within the call, so a caller SHALL be able to send with values borrowed from its own strings, without copying them.

#### Scenario: Paths parsed from the caller's strings
- GIVEN a reverse path and forward paths parsed from strings the caller owns
- WHEN it calls `send` with them, then drops the strings
- THEN the code compiles and the server receives `MAIL FROM`, `RCPT TO` and `DATA`

## MODIFIED Requirements

## REMOVED Requirements
