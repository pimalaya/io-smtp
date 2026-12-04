---
cairn: log
change: unconfirmed-data
landed: 2026-12-04
---

# A failure past the DATA terminator is told apart

Finding 37 of the night audit of 2026-12-03. `SmtpDataError::Send` covered every failure of the DATA exchange, before the `.` line went out and after it, so hosts read the outcome from the bytes they wrote, a rule master's single body write made hold. On the flat core the body goes out in chunks of `WRITE_CHUNK` and both known rules failed: the Android one (a write ending with `CRLF.CRLF`) on a 65,534-byte message ending with CRLF, whose last write is the single LF, and the neverest one (write `rcpts + 2` ending with `.\r\n`) on a 116,752-byte message, a connection lost after the dot then counting as a message never sent and resent. The new sweep test, over messages of 0 to 7 bytes and within 8 bytes of one and two chunks, ending with nothing, CRLF or a bare CR, got `Send(Eof)` for an EOF after the last body write on the previous code.

`SmtpDataError` gained `Unconfirmed(#[source] SmtpCommandSendError)`, the inner error kept as the source of the chain: `smtp_data` writes its last chunk with `Io::write_owned` (cairn log 2026-12-04-bytes-past-a-reply-stay-unread and the owned-writes entry of flat-io-feasibility), then reads the reply through `response_read`, logging it as `smtp_command_send` did, and maps any failure of that read (EOF, network failure or interruption, oversized or unparsable reply) to `Unconfirmed`. A failed body write stays `Send(Net(..))`, wherever the chunks cut the terminator. `smtp_message_send` returns it as `Data(Unconfirmed(_))` and sends no `RSET`, as before. Hosts now decide from the variant, provided a write is answered Ok only once its bytes went out (std and tokio `write_all` plus `flush` do); a host unsure of that may still treat a failed final write as uncertain. Follow-up outside io-smtp: the Android outbox (rust/src/mail/smtp.rs, `handed`) and neverest (src/sync/submit.rs:768) must match `SmtpDataError::Unconfirmed` instead of reading the bytes they wrote when they move to this engine.

Capabilities moved: submission (ADDED "A possibly delivered message is told apart").

Verified: the sweep test got `Send(Eof)` on the previous code; `cargo test --all-features`, `cargo clippy --all-targets` with all features, without default features and with `client` alone, and `cargo doc --all-features` pass on the merged tree.
