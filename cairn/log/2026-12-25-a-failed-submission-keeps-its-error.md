---
cairn: log
change: a-failed-submission-keeps-its-error
landed: 2026-12-25
---

# A failed submission keeps its error

The failure of `submit` keeps its `SmtpClientError` as the origin of the `PimError`; codes and texts are unchanged. Asked for by Android's queue. Capability moved: pim.
