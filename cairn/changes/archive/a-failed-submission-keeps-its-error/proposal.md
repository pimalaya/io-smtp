---
cairn: change
id: a-failed-submission-keeps-its-error
status: landed
created: 2026-12-25
landed: 2026-12-25
---

# A failed submission keeps its error

## Why

The binding turned the failure of a send into text. A host queueing messages could not tell a refusal for good from a refusal for now, nor from a message sent whose reply was lost, which it must not send twice.

## What

The `SmtpClientError` is the origin of the `PimError`, codes and texts unchanged.
