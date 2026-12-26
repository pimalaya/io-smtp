---
cairn: log
change: session-capabilities-kept
landed: 2026-12-21
---

# Session capabilities kept

`SmtpSession` holds the capability lines of the last EHLO, whether `smtp_session_open` or the binding's `session_open` opened it: an application running its own commands on the binding's session reads whether the server takes DSN. Capabilities moved: client, pim.
