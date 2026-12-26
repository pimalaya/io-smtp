---
cairn: log
change: std-client-on-net-host
landed: 2026-12-06
status: landed
---

# The std client runs on pimalaya-stream's NetHost, and the application picks the TLS provider

io-smtp declares no TLS feature: the application enables the provider on pimalaya-stream. `SmtpClientStd` holds a `NetHost`, the handle its session opened and one read buffer outliving every command; `connect` is its only constructor, building the host from the `tls` and `proxy` options and running `smtp_session_open` through the client's own `run`. Every command runs on the handle `SmtpClient::handle` returns (`HANDLE` by default). `new`, `stream_mut`, `set_stream`, `SmtpStream` and the crate's own `NetHost` are gone, the host's loopback suite living in pimalaya-stream.

Landed on 2026-12-06 with connect-profiles, pim-backend and deadlines-and-lost-connection, the owner accepting the landing and reviewing the folded spec diff. Folded first of the four, under family-alignment (landed earlier the same day), whose text wins where they overlap:

- "Features": family-alignment's `client`/`std` split, plus this change's `std` implying `url` and pulling pimalaya-stream `net` and `rand`, and joining the defaults; the `pim` feature line comes from pim-backend.
- "The std client answers with pimalaya-stream's host": this change's requirement as deadlines-and-lost-connection modified it, its "four requests of `Smtp`" rewritten as `NetHost::answer` over io-free's whole network group (connect, upgrade, read, write, close), as family-alignment's log asked. "One vocabulary over io-free's network group" keeps the vocabulary and the `run` docs and points at it.
- "One coroutine per framed mechanism" (auth): this change's MODIFIED text is older than family-alignment's, which stays, its `rand` sentence now naming the std connect and the `pim` backend as the code drawing a nonce.
- "End-to-end connect": this change's text, the options gaining `read_timeout` from deadlines-and-lost-connection.

Capabilities moved: client ("The application picks the TLS provider", "The std client answers with pimalaya-stream's host", "Commands run on the client's own handle" added; "Features", "End-to-end connect", "The session asks its TLS name and protocols", "A write answered has reached the transport", "A read asking a timeout times out at it" modified; "The std client swaps its stream and buffer together" removed, with the shared-host scenario of the TLS name requirement, that behaviour being pimalaya-stream's).

Two auth.md sentences family-alignment left behind are corrected with the fold, checked against src: "A session authenticates at most once" names `smtp_session_open` and `smtp_session_start` in place of the `SmtpSessionOpen` type of the old model, and "The SCRAM iteration count is bounded" names `SmtpAuthenticateOptions::scram` of `authenticate` in place of the `auth_scram_sha256` methods the traits no longer carry.

Left open: the pimalaya-stream patch, a git pin on its `coroutine-v2` branch until the family release.
