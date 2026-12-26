---
cairn: log
change: no-dependency-in-the-api
landed: 2026-12-26
---

# No dependency in the API

The audit before the merge looked for what is public with no caller: `rfc3461::parameter::xtext_decode` served the parser of server commands alone.

Capabilities touched: none.
