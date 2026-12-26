---
cairn: tasks
change: closing-reply-loses-the-connection
---

- [x] Tests seen failing on the old code: tests/hosts.rs `a_421_reply_loses_the_connection_whatever_the_command` (false for the greeting answered 421; its 450 and 550 rows passed on the old code), `connect::a_command_after_a_421_reply_is_refused_unwritten` (the second `NOOP` was written and timed out)
- [x] `is_connection_lost` true for a refusal carrying 421, per command and per step of a message send and a session open; `message::CLOSING` shared with the client
- [x] The pim backend checked: tests/pim.rs `a_session_the_server_is_closing_is_not_kept` (passed on the old code too)
- [x] Spec (errors, client, pim), log, CHANGELOG
