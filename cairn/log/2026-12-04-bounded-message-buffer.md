---
cairn: log
change: bounded-message-buffer
landed: 2026-12-04
---

# The server message buffer stays under the size cap, DATA is appended in runs

Found by the night audit of 2026-12-03 (findings 23 and 24 of pimalaya-coroutine cairn/changes/night-audit), the same on master.

`SmtpServerSession::read_data` checked the size cap on the bytes received and let `Vec` double the buffer, so a peer choosing its read lengths could end a message just under the cap in a buffer of almost twice the cap, handed to the caller as is. The new `a_message_below_the_cap_holds_no_more_than_the_cap` test reads 256 chunks of 4095 bytes then one byte under a 1 MiB cap: the previous code ends in a capacity of 2,096,640 bytes. The buffer now doubles up to the cap and stops there.

The reader also went line by line. It now extends a chunk over every LF until one ends a CRLF line followed by a dot or by the end of the input, then counts and appends the run once. `random_bodies_in_random_reads_match_a_byte_by_byte_reader` feeds 3000 seeded bodies of `a`, dots, CR, LF and CRLF in reads of 1 to 40 bytes and compares the message with a byte-by-byte reader; it passes against both versions, and fails when the run loop takes an LF at offset 0 for a line end whatever the previous CR, which no other test catches.

Instructions per message (`perf stat -e instructions:u`, release, difference of 0 and N iterations, 76-byte lines with one in 50 dot-stuffed): 10 MiB in 16 KiB reads 17,088,540 to 10,446,149 (-39%), in 1 KiB reads 20,901,754 to 14,486,016 (-31%), 2 KiB in one read 48,095 to 45,997 (-4%).

Capabilities moved: server (MODIFIED "Message data").

Verified: `cargo test --all-features` and `cargo clippy --all-targets --all-features` clean.
