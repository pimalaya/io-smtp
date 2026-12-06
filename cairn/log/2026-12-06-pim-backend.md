---
cairn: log
change: pim-backend
landed: 2026-12-06
status: landed
---

# A backend for io-pim

`smtp_session_open` runs `smtp_session_connect` (returning the handle) then `smtp_session_start` (greeting, EHLO, STARTTLS, authentication on that handle), so a host kept alive closes the handle of a session failing to start. The `pim` feature adds `SmtpPimBackend`, serving `mail.submit` of io-pim's catalogue: one session kept between submissions and checked with `RSET`, envelope addresses refused before any I/O, credentials resolved through an io-pim secret source when a session opens and forgotten when the server refuses them, the handle closed on a failed start or send, `close` sending `QUIT`, SCRAM-SHA-256 under `std` with a nonce drawn at each session.

Folded third, after connect-profiles. The session requirement joins the other session requirements in client.md; the backend gets a capability of its own, pim.md, which also states what the proposal held beyond the delta's one requirement (addresses refused before I/O, credentials resolved per session, no authentication over a unix socket, `close`, SCRAM under `std`), each checked in src/pim.rs.

Capabilities moved: client ("A session started on a connection" added, "Features" naming `pim`), pim (new capability, "An io-pim backend" added), auth ("One coroutine per framed mechanism": the `pim` backend draws a SCRAM nonce too).

Verified by tests/pim.rs (two sends on one session, a dropped session reopened, a failed start closing its handle and forgetting the password, a password command run once for two backends, three instances on three threads, a first authentication failing stopping the batch) and `pim::tests::a_scram_session_draws_its_nonce`.
