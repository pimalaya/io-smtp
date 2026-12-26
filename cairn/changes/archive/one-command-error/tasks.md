---
cairn: tasks
change: one-command-error
---

- [x] Pin written first and seen passing on the code before the change: `client::tests::a_failed_command_names_itself_and_says_each_level_once`, the six commands with no failure of their own and both steps of a message send holding their error (MAIL FROM, RCPT TO), through the client, against a 550, a 421 and a read timing out, asserting the chain of messages and the lost connection, naming no per-command error type
- [x] `SmtpCommandError`, `SmtpCommandFailure` and the crate-private `smtp_command_reply` in the send module
- [x] The six coroutines return the common error, their enums removed, their tests changing their constructors only
- [x] `SmtpMessageSendError::MailFrom` and `RcptTo { error }` holding the common error, no `From` for it, each site mapping by name
- [x] `SmtpMessageSendError::RcptTo` boxing its forward path, the variant having reached the 128 bytes of clippy's `result_large_err`
- [x] `SmtpClientError::Command` in place of the six variants, `command_lost` in place of ten arms and two helpers, the greeting, EHLO and AUTH helpers naming every variant
- [x] Docs (send module, crate header), CHANGELOG, spec folded (errors: one requirement added, "A lost connection is told apart" modified; submission: "A refused recipient is named" modified), log written
- [x] Gate: fmt, clippy on all targets with warnings denied on twelve feature sets, the tests of five feature sets, rustdoc with warnings denied, cairn/verify.sh
