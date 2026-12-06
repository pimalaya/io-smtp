---
cairn: change
id: flat-io-feasibility
status: landed
created: 2026-12-02
---

# Feasibility of flat I/O coroutines

## Why

The `flat-io` branch rewrites the io-smtp coroutines as `async fn` driven without a runtime: a coroutine asks requests of a vocabulary, an application declares that vocabulary once with `vocab!` and answers it in one match. The trial showed vertical composition working (a send coroutine choosing between SMTP and a sendmail-like program by configuration, one JMAP coroutine answered either as HTTP exchanges or as bytes), cargo features gating backends without pulling `pimalaya-stream`, and host loops back to the size of master.

What it did not show is whether the design is safe, whether it holds for every host the family has, and whether it stays as light once a second protocol crate shares it. Seven questions are open, each able to stop the design on its own. This change answers them before any of it lands, in io-smtp or anywhere else.

## What

One study per question, each with its exit criterion and a verdict written in report.md of this folder. The order puts the cheapest stopping questions first; a failed gate stops the study, and the branch stays a trial.

1. **Soundness.** Eight `unsafe` sites carry the design (lifetime erasure of requests and replies, the slot reached through the waker). Gate: Miri clean on a suite reaching every site, and every misuse (foreign future, another vocabulary, two requests in flight, a dropped pump, a panic mid poll, a reply never read) ends in a deterministic panic, never in undefined behaviour.
2. **Robustness against a hostile peer.** The host buffers grow without bound, so a coroutine that never consumes is a memory exhaustion. Gate: a bounded `HostBuffers` contract, every io-smtp read path failing past its limit, and the fuzz targets plus a pump fuzzer (random read chunking, random replies) running clean.
3. **std and async hosts.** Gate: one coroutine set run unchanged by a blocking std host, a tokio current-thread host and a tokio multi-thread host spawning commands; the std host holding no `async` and no runtime dependency; the rustc `Send` failure on lowered requests reduced to a minimal reproduction and either worked around or measured as a documented limit.
4. **Concurrency.** One request is in flight at a time, so `join!` inside a coroutine fails. Gate: either a design for several tagged requests in flight, prototyped on two handles read in parallel, or the evidence that host-level parallelism (one pump per task) covers the family's real cases (neverest included).
5. **Composition across crates.** Gate: the shared core extracted to its own crate, a subset of io-imap (login, select, append) ported to it, one application sending over SMTP then appending to Sent over IMAP with one vocabulary and one `NetHost`; two versions of the core in one build failing with a readable error.
6. **Verbosity and developer experience.** Gate, measured against master and Himalaya: library coroutine lines, host lines per runtime, application lines per added backend, `#[cfg]` sites per backend, and the compiler error a missing vocabulary entry produces, kept readable.
7. **Cost.** Gate, measured against master with the bench workspace: time and allocations for the in-memory, 10 MiB and TCP scenarios, the size of the largest futures, binary size and build time of an application with two vocabularies, and a build of the core on a `no_std` target.

The server session (src/server/session.rs) keeps its hand-written state machine during the study; whether it moves is decided in report.md, not here.

## Not in scope

Tests, docs and spec of the crate itself, its release, and its consumers: all of them wait for the verdict.

## Verdict (2026-12-06)

Go, by owner ruling: io-free is the answer. The core this study extracted became the io-free crate, and the family moved onto it on its `coroutine-v2` branches, io-smtp first (cairn/log/2026-12-05 to 2026-12-06 of this repository, io-free cairn/changes/family-migration). The study's open questions did not stop the design and moved with it: soundness, Miri and the pump fuzzer to io-free; `NetHost` and its loopback suite to pimalaya-stream; the cross-crate application and the line counts to io-free's family-migration and Himalaya. No report.md was written: the verdict and where each open item went are in tasks.md and cairn/log/2026-12-06-flat-io-feasibility.md.

The study's experiment examples (examples/send-backends, examples/std_jmap_levels.rs, examples/rustc-send-bug) left the crate with the verdict: they tested the design, not io-smtp, and send-backends no longer built against pimalaya-stream's `coroutine-v2` head.
