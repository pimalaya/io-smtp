---
cairn: log
change: connect-profiles
landed: 2026-12-06
status: landed
---

# The session connects with its network profile

`SmtpSessionOpenOptions::profile`, `NetProfile(0)` by default, rides with the endpoint in the `NetConnectTo` that `smtp_session_connect` asks (io-free's connect-profiles, landed 2026-12-05), so a host serving several backends opens each connection with the TLS and proxy of its own configuration; the pim backend carries it through its session options. The std client holding profile 0 only is family-alignment's `ProfileUnsupported`, already in the spec.

Folded second, after std-client-on-net-host. Capabilities moved: client ("The session connects with its network profile" added).

Verified by `session::tests::the_connect_names_the_profile_of_the_options`.
