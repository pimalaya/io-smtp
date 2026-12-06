---
cairn: change
id: pim-backend
status: landed
created: 2026-12-05
---

# A backend for io-pim

## Why

io-pim's change capability-catalogue validates a catalogue of PIM capabilities, which a protocol library serves through a backend of its own. SMTP serves `mail.submit`; this change ships that backend, behind a `pim` feature, for Himalaya to send through.

## What

- `session`: `smtp_session_open` split into `smtp_session_connect` (the connection, returning its handle) and `smtp_session_start` (greeting, EHLO, STARTTLS, authentication on that handle). `smtp_session_open` runs both and is unchanged; a caller keeping its host alive closes the handle of a session that failed to start, which `smtp_session_open` cannot tell it.
- Feature `pim`, module `pim`: `SmtpPimBackend<S, V>`, holding its configuration (`SmtpPimConfig<S>`, the credentials unresolved, as a secret source `S` of io-pim), the session it keeps and the token of the application's vocabulary `V`.
  - `mail.submit`: refuses an envelope address SMTP cannot carry before any I/O, reuses its session when it still answers `RSET`, else opens one (the credentials resolved then, the handle closed when the session fails to start, the secret forgotten when authentication fails), sends, and closes the session on a failed send.
  - `close`: `QUIT`, then closes the handle.
  - SCRAM-SHA-256 under the `std` feature only, its client nonce drawn from the thread's random source at each session, as `SmtpClientStd::connect` draws it.
- The trial is on io-pim's path (`../io-pim`), which has no remote yet: this branch is not pushed before io-pim is.
