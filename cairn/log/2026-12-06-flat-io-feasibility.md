---
cairn: log
change: flat-io-feasibility
landed: 2026-12-06
---

# Flat I/O coroutines: go, as io-free

The study opened on 2026-12-02 asked whether `async fn` coroutines driven without a runtime were safe, robust against a hostile peer, fit for std and async hosts, composable across crates, readable and cheap enough. Its verdict is go, by owner ruling of 2026-12-06: io-free is the answer. It changes no requirement of its own; the requirements moved with the port (cairn/log/2026-12-05 and 2026-12-06 entries of this repository).

What moved elsewhere: the core it extracted is the io-free crate (its vocabulary, pump, forwarding layers and soundness work, Miri included); `NetHost` lives in pimalaya-stream as `pimalaya_stream::net::NetHost`; the family's port, the two-protocol application and the measurements left open belong to io-free's cairn/changes/family-migration and to Himalaya. The lowering and its rustc `Send` reproduction were dropped on 2026-12-03 and are not reported upstream.

The experiment examples left the crate: examples/send-backends (a standalone crate no longer building against pimalaya-stream's `coroutine-v2` head), examples/std_jmap_levels.rs (a JMAP coroutine shelling out to curl) and examples/rustc-send-bug. The `std_jmap_levels` entry left Cargo.toml.

Capabilities moved: none. The tasks left open are listed in the change's tasks.md under "Closure" with where each went.
