---
cairn: change
id: connect-profiles
status: active
created: 2026-12-05
---

# The session connects with its network profile

## Why

io-free's `NetConnect` names a `NetProfile` beside its endpoint (io-free cairn/changes/archive/connect-profiles), so an application host serving several backends opens each connection with the TLS and proxy of its own configuration (io-pim cairn/changes/backends-with-their-own-network, ruled by the owner on 2026-12-05).

## What

- `SmtpSessionOpenOptions::profile`, `NetProfile(0)` by default; `smtp_session_connect` asks it with the endpoint, so the pim backend's configuration carries it through `session`.
- The std client answers the connect with its host's settings for that profile.

Breaking: `NetConnect` params and a field added to the options, for Himalaya.
