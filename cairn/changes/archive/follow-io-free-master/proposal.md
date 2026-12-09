---
cairn: change
id: follow-io-free-master
status: landed
created: 2026-12-08
---

# Follow io-free master

## Why

io-free landed on its master on 2026-12-08 (3732c52): requests moved into modules by concern, the network requests ask named params instead of tuples, a dropped pump marks its buffers out of step, and the server side of a TLS handshake has its own request, `NetTlsAccept`. The owner asked io-smtp to follow, first of the family; io-proxy and pimalaya-stream move with it, being in its dependency tree.

## What

- Re-lock io-free on master; imports follow the new paths (`net::connect`, `net::tls`).
- Every host in the examples and tests reads `params.handle`, `params.bytes` instead of destructuring tuples.
- The server session asks `NetTlsAccept` for STARTTLS instead of `NetTlsUpgrade` with the config's hostname: `SmtpServerIo` and the `SmtpServer` vocabulary carry `TlsAccept`. The session still drops the plaintext buffered past STARTTLS first, so io-free never refuses the accept.
