---
cairn: tasks
change: the-app-catalogue
---

# Tasks

- [x] Remove the std client, the connect options, the client traits, `IO` and `HANDLE`, the `std` and `connect` features, pimalaya-stream, `rand`, the io-proxy and stream patches
- [x] `SmtpRun` and `SmtpRunAsync` through `run_traits!`, `SmtpSession` with the lost-connection rule
- [x] A session failing to start closes its stream
- [x] An empty SCRAM nonce fails before any write
- [x] Live tests mint their tokens through io-oauth's `Oauth20Run`
- [x] Follow io-free's one net group in tests, examples and fuzz targets
- [x] Tests on scripted catalogues; pim on a loopback catalogue; live tests and examples on io-free-hosts
- [x] fmt, clippy matrix, tests (all, default, none), doc, layout guard, fuzz check, cairn verify
- [x] Fold into cairn/spec (client, errors, auth, pim, testing), log, archive; README, CONTRIBUTING, CHANGELOG, deny.toml
