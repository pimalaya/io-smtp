---
cairn: delta
change: unconfirmed-data
---

## ADDED Requirements

### Requirement: A possibly delivered message is told apart

`SmtpData`, and `SmtpMessageSend` through it, SHALL fail with `SmtpDataError::Unconfirmed` when every write of the body, its `.` line included, succeeded and reading the reply to it then failed (EOF, a network failure or interruption, an oversized or unparsable reply), and with `SmtpDataError::Send` when a failure came before, whatever writes the body was cut into. The server may have taken the message after the first. After the second it never did, provided the host answers a write Ok only once all its bytes went out and fails it only when its tail did not: a host unsure of that MAY still treat a failed final write as uncertain. Either way a host retrying a send decides from the variant, never from the bytes it wrote. No `RSET` follows either.

#### Scenario: A connection lost after the dot
- GIVEN a message of 65,534 bytes ending with CRLF, its body written in two writes of which the second holds only the last LF of the `.` line, and a server answering 354 to `DATA`
- WHEN the stream ends before the reply to the body
- THEN the send fails with `Data(Unconfirmed(Eof))`, and with `Data(Send(..))` when either body write fails instead

## MODIFIED Requirements

## REMOVED Requirements
