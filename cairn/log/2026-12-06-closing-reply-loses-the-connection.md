---
cairn: log
change: closing-reply-loses-the-connection
landed: 2026-12-06
status: landed
---

# A command refused with 421 loses the connection

`SmtpClientError::is_connection_lost` answered false for a refusal carrying 421, as for any refusal read whole, though the server closes the connection after it (RFC 5321 sections 3.8 and 4.2.2): `SmtpClientStd` wrote the next command to a dead stream. It is now true for a 421 answering any command, or any step of a message send or of a session open, so the std client refuses the next command unwritten with `ConnectionLost`. The code 421 is `message::CLOSING`, which the message send already skipped its `RSET` on. Every other answer of `is_connection_lost` is unchanged. Found by the audit of coroutine-v2 of 2026-12-06.

`SmtpPimBackend` needed no change: it closes the handle after any failed send or start.

Capabilities moved: errors ("A lost connection is told apart" names the 421 and what it does not tell, one scenario added), client ("A stream out of step refuses every command", one scenario added), pim ("An io-pim backend", one scenario added).

Left open: `smtp_raw` returns a 421 as its answer, with no error to tell it; the `RSET` of a message send refused with 421 leaves the first refusal as is, `SmtpMessageSendError::ResetFailed` holding no reply.

Verified by tests/hosts.rs `a_421_reply_loses_the_connection_whatever_the_command` and `connect::a_command_after_a_421_reply_is_refused_unwritten`, both seen failing on the old code, and tests/pim.rs `a_session_the_server_is_closing_is_not_kept`.
