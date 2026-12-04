---
cairn: delta
change: flushed-writes
---

## ADDED Requirements

### Requirement: A write answered has reached the transport
Every host of the crate (`SmtpClientStd`, `SmtpClientStd::connect`, `NetHost`) SHALL write the bytes of a write request whole and flush them before answering it `Ok`, and SHALL answer a failure of either as a `NetError`.

#### Scenario: A stream buffering its writes
- GIVEN a `SmtpClientStd` over a stream whose writes wait in a buffer until flushed
- WHEN it sends `EHLO`
- THEN the command reaches the server and the client reads its reply

## MODIFIED Requirements

## REMOVED Requirements
