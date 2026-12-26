---
cairn: change
id: hand-written-errors
status: landed
created: 2026-12-04
---

# Errors written by hand, naming each cause once

## Why

The Pimalaya guidelines now ask for hand-written errors (crate-008: no derive crate, each error with its own `core::fmt::Display` and `core::error::Error` impls, a `From` impl only where `?` needs it) and for messages describing their own level only (crate-009: a wrapped error is returned by `source()` and never printed in its parent's message). naming-012 asks every error message to start with a capital, which the owner confirmed on 2026-12-04; the core moved the same day.

Every error of the crate derived thiserror, and every variant wrapping another error also printed it. Finding 39 of the night audit of 2026-12-03 (angle app-himalaya) saw it on the four `Net` variants of the flat-io port: a refused connection read `SMTP session failed: network request failed`, then `network request failed`. The class was wider: every `Send` variant of the command coroutines and the `Challenge` and `Mechanism` variants of the six SASL coroutines interpolated their source too, so a read failing under `NOOP` named the network failure three times. `SmtpMessageSendError::RcptTo` printed its step's error and returned no source at all.

## What

- Every error type gets hand-written `Display` and `Error` impls, and a `From` impl wherever the crate's `?` or a trait bound needs one; thiserror leaves the crate and the fuzz crate's lockfile.
- A variant wrapping an error prints its own level only (`SMTP NOOP failed`) and returns the wrapped error from `source()`. A former `transparent` variant forwards both its message and its `source()` to the inner error, so it stays that error.
- `RcptTo` prints `Recipient <path>` and returns its step's error as its source.
- Variants printing a cause opaque to the caller keep it: a parser's message (`ParseResponse`), the JSON of an OAuth error challenge (`RejectedWithError`), a reply's text (`Rejected`), a parameter or URL string.
- `SmtpAuthCapabilityError` and the std hosts' unknown stream error start with a capital.

Consumers: an application printing the outermost message alone now shows the context without the cause; it walks `Error::source`, as anyhow and pimalaya-cli do. `From<NetError> for SmtpGreetingGetError` goes, nothing in the crate converting through it.
