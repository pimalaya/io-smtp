---
cairn: change
id: borrow-the-message
status: landed
created: 2026-12-06
---

# Borrow the message

## Why

Sending a message with a filed copy held about five copies of it on `coroutine-v2`, against two on master. None was made here: `smtp_message_send` already borrows its message, and copies it only to remove a `Bcc` or `Resent-Bcc` field (`strip_bcc` returns a `Cow`), the DATA body going out in chunks. The copies came from the layers above, io-pim's params owning a `Vec<u8>` among them.

io-pim's change of the same id makes the params of `mail.submit` borrow the message (`PimMailSubmitParams<'a>`, `message: &'a [u8]`). The backend follows the type.

## Owner ruling, 2026-12-06

Accepted on a prototype over the four repositories (io-pim, io-imap, io-smtp, Himalaya): borrow, since nothing on the path mutates or owns the bytes.

## What

`smtp_pim_submit` takes `&PimMailSubmitParams<'_>` and lends the send the bytes the params borrow. Nothing else moves: no public item of this crate changes, and no behaviour.

## No test added

The backend lent the message of the params to the send before this change as well, so no test fails on the previous code. What the send holds on the heap is pinned by tests/allocations.rs already.
