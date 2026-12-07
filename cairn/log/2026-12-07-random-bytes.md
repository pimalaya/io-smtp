---
cairn: log
change: random-bytes
landed: 2026-12-07
status: landed
---

# The SCRAM nonce is asked of the host

The audit of 2026-12-06 found the io-pim backend drawing the SCRAM client nonce with `rng()` inside a coroutine, which tied `SmtpPimSasl::ScramSha256` to the `std` feature and left the nonce out of reach of a test. The owner ruled the same day that the nonce comes from a randomness request the host answers, not from a seed parameter; io-free 840cad1 has it (`RandomBytes`, `RandomIo`, `Io::random_bytes`).

`SmtpPimVocab` asks `RandomIo` whatever the features: a feature never changes the bounds of a public trait. `smtp_pim_sasl` asks 18 bytes when the configured mechanism is SCRAM and the session authenticates (not over a unix socket), before it resolves the password, and writes them in base64 with the crate's base64-codec: 24 characters of the alphabet RFC 5802 section 5.1 allows. It now returns a `PimError` itself: a secret that cannot be resolved stays a refusal, a `RandomError` is a failure, met before any connection and before the password is asked, so nothing is forgotten. The variant, its two arms and its imports are gated on `scram` alone, and `rand` left src/pim.rs.

The docs of `SmtpClientAsync` say that a `run` future dropped before it completes leaves a reply of its command on the stream, and name io-free's `RunGuard`. Doc only: `SmtpClientStd` is blocking and runs every coroutine to its end.

Breaking for an application: its vocabulary holds `RandomBytes` (`Random(RandomBytes)` in its `vocab!`) and its host answers it, whatever the mechanism it configures. `coroutine::Smtp` does not hold the request.

Cargo.lock: io-free moved from 45a7cce to 840cad1, nothing else.

Capabilities moved: pim ("The SCRAM nonce is asked of the host" added; "An io-pim backend" lost its sentence on the `std` feature), auth ("One coroutine per framed mechanism": only `SmtpClientStd::connect` draws a nonce), client ("The async client trait tells of a dropped run" added).

Verified by three tests of tests/pim.rs, whose vocabulary and host now hold and answer `RandomBytes`, a host answering `Unavailable` unless a test scripts its bytes (the SCRAM tests already there script them). `a_scram_nonce_is_the_random_bytes_of_the_host` and `a_scram_submission_fails_on_a_host_without_random_bytes` were seen failing on the previous code, re-locked on the same io-free: the host was asked nothing (`[]` for `[18]`), and the submission went on to the server. `a_plain_submission_asks_no_random_bytes` is a guard and passed there. The nonce test reads the client-first-message a server refusing the authentication received.

The unit test of src/pim.rs asserted the old generator's alphabet (`is_ascii_alphanumeric`) over `coroutine::Smtp` and a dummy `ReadBuffer::new(1, 1)`. It is now `a_scram_nonce_is_printable_without_a_comma`: 24 characters, each printable and none a comma, for random bytes of all zeros, all `0xfb` (the `+` and `/` of base64) and all ones, over a vocabulary holding `RandomBytes` alone and io-free's `ReadBufferNone`. It states the rule of the protocol, which the old alphanumerics met too, so it passed on the previous code; it runs without the `std` feature.

Left out: `SmtpClientStd::connect` keeps drawing the nonce of credentials left without one from the thread's random source, being host code, and tests/hosts.rs keeps asserting that generator's alphabet; pimalaya-stream answering `RandomBytes` is its own change.
