---
cairn: log
change: follow-io-free-master
landed: 2026-12-08
---

# Follow io-free master

io-smtp locks io-free's master (3732c52), with io-proxy and pimalaya-stream moved to it the same day. Imports follow io-free's modules by concern (`net::connect`, `net::tls`), and every host in the examples, tests, doc examples and fuzz targets reads named params (`params.handle`, `params.bytes`) instead of tuples. The tokio client drops its pump once the run completed, before moving its buffer, now that a pump has a `Drop`.

The server session asks `NetTlsAccept` for STARTTLS, the server side of the handshake with the host's own certificate, in place of `NetTlsUpgrade` naming the config's hostname: `SmtpServerIo` and the `SmtpServer` vocabulary carry `TlsAccept`.

Tests: 424 passed and 10 ignored before and after.

Capabilities moved: server (STARTTLS asks `NetTlsAccept`).
