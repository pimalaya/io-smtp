---
cairn: delta
change: borrow-the-message
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: An io-pim backend

(The first paragraph and the scenarios already there are unchanged.)

It SHALL refuse an envelope address SMTP cannot carry (`SmtpPimAddressError`) before any I/O, SHALL resolve its credentials through its io-pim secret source only when it opens a session, and SHALL never authenticate over a unix socket. It SHALL lend the send the bytes the params borrow, copying none itself: the send alone copies the message, and only to remove a `Bcc` or `Resent-Bcc` field. Its `close` SHALL send `QUIT` on the session it keeps, then close the handle. SCRAM-SHA-256 SHALL sit behind the `std` feature too, its client nonce drawn from the thread's random source at each session.

## REMOVED Requirements
