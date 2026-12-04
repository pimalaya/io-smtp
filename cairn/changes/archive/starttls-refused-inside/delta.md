---
cairn: delta
change: starttls-refused-inside
---

## ADDED Requirements

### Requirement: STARTTLS refuses bytes past its reply
`smtp_start_tls`, and through it `SmtpClient::starttls` and `SmtpClientAsync::starttls`, SHALL fail with `SmtpStartTlsError::Injection` when the server sent any byte past its 220 reply, whatever reads the reply and those bytes came in, and SHALL leave those bytes unread. `smtp_session_open` SHALL fail with `SmtpSessionOpenError::StartTlsInjection` then, before asking for the upgrade. No STARTTLS surface SHALL return a count of those bytes for the caller to check.

#### Scenario: A command injected after the 220
- GIVEN a server answering STARTTLS with `220 ready\r\nRSET\r\n` in one segment
- WHEN `smtp_start_tls` runs
- THEN it fails with `SmtpStartTlsError::Injection` and `RSET\r\n` stays unread in the host's buffer

#### Scenario: A rejection with bytes past it
- GIVEN a server answering STARTTLS with `454 not now\r\nRSET\r\n` in one segment
- WHEN `smtp_start_tls` runs
- THEN it fails with `SmtpStartTlsError::Rejected`, the rejection reported before any injection, and `RSET\r\n` stays unread

### Requirement: The std client swaps its stream and buffer together
`SmtpClientStd` SHALL keep its stream private: `stream_mut` SHALL lend it as `&mut dyn SmtpStream`, and `set_stream` SHALL be the only way to replace it, dropping every byte read from the old stream and left unread.

#### Scenario: A stream swap after a refused STARTTLS
- GIVEN an `SmtpClientStd` whose STARTTLS failed with `Injection`, `500 injected\r\n` left in its buffer
- WHEN the caller calls `set_stream` with a stream answering `250 over tls\r\n` and sends NOOP
- THEN NOOP succeeds on the new stream's reply

## MODIFIED Requirements

## REMOVED Requirements
