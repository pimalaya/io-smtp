---
cairn: log
change: the-owner-review
landed: 2026-12-07
---

# The owner's review

The owner read the crate on 2026-12-07 and ruled on fifteen points; all landed the same day, in four lanes run in parallel between a structural step and a style step.

Structure: src/rfc5321 has one module per type, no types/ folder, the greeting and EHLO response living in their coroutine files and client-only. The scripted host and every test going through the public API moved to tests/; src/ keeps the unit tests of private items. client.rs keeps the traits, its error, std client and runtime-free connect preparation are submodules, the options renamed `SmtpClientConnectOptions` behind a new `connect` feature (a future tokio or smol client adds only its pump). session.rs and pim.rs split the same way. src/server.rs became an aggregator.

Wire path: chumsky is gone, its six crates with it; a malformed reply fails with `SmtpResponseParseError`, naming the byte offset, what was expected and what was found. The greeting and EHLO errors wrap the send error like every other command, `smtp_command_send` takes one `impl Into<Cow<[u8]>>` (allocations unchanged, measured), and memchr replaces the hand-rolled byte search. `SmtpAtom` went, used by nothing.

Server: the SMTP/LMTP session runs on io-free, `SmtpServerSession::serve` asking its host for the stream and for each decision as a request (`SmtpServerCredentialsVerify`, `SenderAccept`, `RecipientAccept`, `MessageDeliver`), so `SmtpCoroutineState` went. Command lines parse in the host's buffer, one allocation fewer per command. Every server test kept its expectation; two mutations confirmed the rewritten ones bite.

Style: every module opens with a titled header, the docs shrank (`///` lines 2167 to 1600, no block over the inline ceilings), imports and items follow GUIDELINES crate-004 and the new crate-010, checked by .github/scripts/check-rust-layout.sh. README and CHANGELOG follow; three ignored doc examples with stale names now run.

Tests: 419 passed and 13 ignored at 50259a5, 424 and 10 after (ten parser tests added, the chumsky agreement test replaced by one per error class, the atom test removed, three doc examples un-ignored).

Left for the family (io-free cairn/changes/family-migration, rulings of 2026-12-07): the same test layout, the options rename and the client split in the other crates, memchr in io-http, the guard applied crate by crate. himalaya, neverest and sirup follow the new paths when they move.

Capabilities moved: client (connect options and `prepare`, the `connect` feature), replies (hand-written parse errors), server (on io-free), testing (public-API tests in tests/), auth (the nonce drawn by `prepare`).
