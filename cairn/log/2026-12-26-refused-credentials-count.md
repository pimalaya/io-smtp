---
cairn: log
change: refused-credentials-count
landed: 2026-12-26
---

# Refused credentials count

Two holes of the server session the audit before the merge found.

- Ten thousand refused passwords went through one connection: only the errors the session itself writes were counted. A refused `AUTH` now counts; a sender or a recipient the host refuses does not, a message to ten dead addresses keeping its session.
- An `ENVID` or an `ORCPT` decoding to CR LF reached the host whole. A host writes those values in a notification.

Capabilities touched: server.
