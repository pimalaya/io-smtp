---
cairn: log
change: sasl-on-io-free
landed: 2026-12-25
---

# SASL on io-free

io-sasl's mechanisms became io-free coroutines: the AUTH coroutines and the server session run them through a pump in place of `resume`. Requests, replies and errors are unchanged, no test moved. Capabilities touched: auth, server (names only).
