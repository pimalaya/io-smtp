---
cairn: log
change: scram-nonce-drawn-by-the-coroutine
landed: 2026-12-09
status: landed
---

# The SCRAM coroutine draws a client nonce left empty

Owner ruling of 2026-12-09, landed the same way in io-imap and io-managesieve: the SCRAM coroutine draws a client nonce left empty from the host's random bytes, so the app-catalogue port no longer breaks a caller opening a SCRAM session with no nonce, which `SmtpClientStd::connect` allowed. The change is archived.

`rfc7677::auth_scram_sha_256::smtp_auth_scram_sha256` asks 18 bytes with io-free's `RandomBytes` when the nonce is empty and writes them in standard base64 (24 characters) before anything is written; a nonce given is sent untouched. `SmtpAuthScramSha256Error::NonceEmpty` (unreleased) is gone, `Random(RandomError)` added, telling no lost connection (`SmtpClientError::is_connection_lost`, by hand now that the variant holds a value, and the `pim` backend's refusal check). `coroutine::SmtpAuthenticateIo` (`SmtpIo` and `RandomIo`) bounds `rfc4954::authenticate::smtp_authenticate` and the SCRAM coroutine, `SmtpSessionIo` builds on it, `coroutine::Smtp` holds `Random(RandomBytes)`, and `client::SmtpRunIo` (`NetIo` and `RandomIo`) replaces `NetIo` as the bound of `SmtpRun` and `SmtpRunAsync`. The `pim` backend keeps drawing its own nonce, which the coroutine then sends untouched.

Encoding: 18 bytes in base64 rather than the std client's 24 rand alphanumerics, for 144 bits against about 143, no rejection sampling over random bytes, and the encoding the `pim` backend and io-managesieve already used.

Tests: tests/auth.rs `an_empty_nonce_is_drawn_from_the_host` (replacing `empty_nonce_fails_before_any_write`), tests/client.rs `a_scram_session_without_a_nonce_draws_it_from_the_random_module` (replacing `a_scram_session_without_a_nonce_fails_before_auth`), `smtp_authenticate_draws_an_empty_scram_nonce` and `a_random_module_failing_writes_no_auth`; each fails against the code before, which refused with `NonceEmpty` or had no random module to ask. tests/scripted/random.rs is the test catalogues' random module, `Scripted` answers `Random` with the bytes 0, 1, 2 and so on; the layers of tests/nesting.rs and tests/soundness.rs forward it, their bottom hosts and the one of tests/server.rs refuse it. The examples std_session (io-free-hosts' `random`, now a dev feature) and tokio_session (a random module of its own over rustls' secure source, io-free-hosts' `RandomHost` serving no `ServeAsync`), the fuzz target reply and the layer example of `coroutine` follow.

Capabilities moved: auth ("One coroutine per framed mechanism" modified, a scenario replaced and one added), client ("Commands on any catalogue", "Opening a session", "One vocabulary over io-free's network group" modified), testing ("Commands run on test catalogues" modified).

Verified against io-free 09fc536 and io-free-hosts fe5300a by path, which the live tests and the examples on io-free-hosts' net module follow (a configuration holding the shared `Arc<NetView>`, no leaked view): `cargo test --all-features`, clippy with `-D warnings` on all targets with all features and on the lib with the default set, none, `client`, `client,scram`, `scram`, `server`, `client,pim`; `cargo doc` with warnings denied; `cargo fmt --check`; the fuzz targets checked.
