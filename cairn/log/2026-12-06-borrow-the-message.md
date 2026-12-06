---
cairn: log
change: borrow-the-message
landed: 2026-12-06
status: landed
---

# Borrow the message

`smtp_pim_submit` follows io-pim's params, which borrow the message since io-pim's change of the same id (`PimMailSubmitParams<'_>`, `message: &[u8]`), and lends those bytes to `smtp_message_send`. The send was already borrowing: it copies a message only to remove a `Bcc` or `Resent-Bcc` field, and writes the DATA body a chunk at a time. No public item of this crate changes, and no behaviour, so the CHANGELOG has no entry: the `pim` feature it lists is unreleased.

With the same change in io-pim, io-imap and Himalaya, a send with a filed copy holds two copies of the message through its upload where `coroutine-v2` held five.

Capabilities moved: pim ("An io-pim backend" modified: the backend lends the bytes the params borrow).

No test was added: the backend lent the message before this change too, so none would fail on the previous code. tests/pim.rs lends the bodies of its messages, and each suite passes.

Left open: the re-lock on io-pim, once its change is pushed. Until then the tree builds only with a path override to it.
