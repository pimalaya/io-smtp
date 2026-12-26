---
cairn: log
change: pim-on-endpoints
landed: 2026-12-19
---

# The pim binding on io-pim's endpoints

io-smtp follows io-pim's changes the-account-layer (the binding shape) and endpoints-by-delegation (the endpoint holding the session and the secret, `PimBackend::KEEP`, the capability traits in a `Send` and a local variant), both in ~/code/pimalaya/io-pim/cairn/changes. There is no change folder here: io-pim's endpoints-by-delegation drives it. Commits, local on `coroutine-v2`, io-pim as a path patch until it is pushed:

- bd72a1d lends the session: `SmtpPimBackend` becomes `SmtpPimConfig` with `type Session = SmtpSession`, its `session` method gone; `PimSessionOpen` opens the session with the secret given in clear and closes it with `QUIT`, and `submit` takes `PimSubmitParams` and gives `PimSubmitOutput` (no id), sending on the session lent and leaving it open. A refused authentication fails coded `secret` where it yielded `PimSecretForget`; no `PimSecretGet` is asked.
- 030e648 makes `pim` enable `scram`: the binding matches on the SCRAM-SHA-256 refusal, so `--no-default-features --features pim` failed to build.
- b20c97b sets `KEEP` to false: the endpoint closes the session after each call, a server dropping an idle SMTP session before a REPL's second send (point 4 of endpoints-by-delegation). It builds on io-pim's `Send` capability traits too, io-process joining the patches io-pim's secret source needs.
- 8e79e20 patches pimalaya-config, io-fs and io-notify for io-pim's secret.

Spec moved:

- pim: "An io-pim backend" (`SmtpPimBackend`, a session kept between submissions and checked with `RSET`, a secret source resolved and forgotten) and "The SCRAM nonce is asked of the host" (`SmtpPimVocab`, `SmtpPimSasl`, the nonce drawn before connecting) removed; "The binding is the configuration", "The session opens with the secret in clear", "The session is told lost and closed", "A submission" and "SCRAM with the pim feature" added. The removed requirements were stale already: 0948c92 of 2026-12-16 had made the backend open a session per submission and dropped `SmtpPimVocab` and src/pim/.
- client: "Features" says `pim` implies `scram`.
- auth: "One coroutine per framed mechanism" says the binding leaves the SCRAM nonce empty for the coroutine to draw.
- testing: "Unit tests in src/" drops `smtp_pim_auth_refused`, `smtp_pim_sasl`, `smtp_pim_session_open` and `smtp_pim_submit` (gone with src/pim/ in 0948c92 of 2026-12-16) for the binding's own hand-driven tests; "Fakes waiting on the owner" drops tests/pim.rs, deleted by the same commit.

What a SCRAM server-final-message reporting `invalid-proof` or `unknown-user` does to the secret was in the removed requirement; the binding codes `secret` only a `Rejected` reply, so the spec no longer claims it.
