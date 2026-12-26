---
cairn: tasks
change: std-client-on-net-host
---

# Tasks

- [x] `SmtpClientStd { host, handle, buffer }`, `run` binding the four `Smtp` arms to the `NetHost` methods behind `Pin<&mut dyn Future>`
- [x] `connect` builds `NetHost::new(tls, proxy)`, runs `smtp_session_open` through `run`, keeps the returned handle; ALPN conflict check and SCRAM nonce drawing kept
- [x] `SmtpClient::handle` and `SmtpClientAsync::handle` (default `HANDLE`), the `smtp_client_commands!` invocation binding `|handle|` in every generated body
- [x] Remove `stream_mut`, `set_stream`, `SmtpStream`, src/client/net.rs, the private `read`/`write` helpers and `other_transport`
- [x] Cargo.toml: drop the TLS features and `anyhow`; `std` pulls `url`, `pimalaya-stream/net`, `rand`; `default = ["client", "scram", "std"]`; dev-dependency on pimalaya-stream with `net` and `rustls-ring`; `[patch.crates-io]` pimalaya-stream path; examples on `std`
- [x] Tests: live suites and tests/common.rs gated on `std`; tests/net_host.rs deleted (pimalaya-stream tests/net.rs covers the host); tests/hosts.rs rewritten for the new API (see below)
- [x] tests/hosts.rs: `starttls_plaintext_blocks_the_upgrade_after_it`, `unconsumed_bytes_past_the_buffer_limit_fail_the_read`, `commands_run_on_the_handle_the_client_tracks` (sync and async), `connect::a_read_asking_a_timeout_times_out_at_it`, `connect::a_plaintext_peer_fails_the_handshake`; removed the `NetHost` tests (`the_shared_host_refuses_an_upgrade_naming_another_host`, module `connect::net_host`), `a_connected_client_refuses_another_transport`, `a_swapped_stream_drops_the_bytes_injected_before_it`
- [x] Examples: std_jmap_levels and send-backends bind pimalaya-stream's `NetHost` with an explicit match; send-backends depends on pimalaya-stream `net` + `rustls-ring` and io-smtp `std` (both left the crate on 2026-12-06 with the flat-io-feasibility verdict)
- [x] CI: the live suites run without `--features rustls-ring`
- [x] Docs: src/lib.rs header, client module docs, README, CHANGELOG
- [x] Owner review: landing accepted on 2026-12-06, the owner reviewing the folded spec diff
- [x] Fold delta.md into cairn/spec/client.md and cairn/spec/auth.md, write the log entry, archive the change (2026-12-06, with connect-profiles, pim-backend and deadlines-and-lost-connection; the auth.md requirement is the one family-alignment wrote since)
- [ ] Drop the pimalaya-stream patch once pimalaya-stream with `net` is released, and bump the dependency to that version (open past landing: the patch is a git pin on pimalaya-stream's `coroutine-v2` branch, per io-free's family-migration rulings, until the family release)
- [x] `new(stream)` dropped with `NetHost::adopt`: replies.rs, error_chain.rs and the failed read of hosts.rs over tests/scripted (a client implementing `SmtpClient` on a script); the std client's own behaviours (send, STARTTLS injection, buffer limit) over `connect` against a loopback server; `an_adopted_stream_is_never_upgraded`, `a_write_answered_has_reached_the_peer` and the example std_client_light removed, their subject gone
