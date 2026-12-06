---
cairn: change
id: family-alignment
status: landed
created: 2026-12-06
---

# One API shape across the socket crates

## Why

The owner ruled on io-free's change family-alignment (io-free cairn/changes/family-alignment/proposal.md, section "Owner rulings, 2026-12-06"): io-imap, io-smtp and io-managesieve take one shape, so an application implementing their trait pairs on its own host learns one rule. This change applies the rulings that reach io-smtp: 3, 3a, 4, 10, 11, 12 and 13.

## What

- Ruling 3: `SmtpClientStd::connect` refuses session options naming a network profile other than 0 with the new `SmtpClientError::ProfileUnsupported`, before any connection: its `NetHost` holds profile 0 only.
- Ruling 3a: the std client already gave its `NetHost` the read timeout with `set_read_timeout` (deadlines-and-lost-connection); it now answers the network requests with `NetHost::answer`. The `run` docs of both traits say the coroutines read with no deadline of their own and a host sets its own.
- Ruling 4: `Smtp` embeds `Net(group io_free::net_group)`: `SmtpYield::Net(NetYield)` and `SmtpOutput::Net(NetOutput)` replace the `Read`, `Write`, `Connect` and `TlsUpgrade` variants, and the vocabulary now holds `NetClose` too. `SmtpIo` and `SmtpSessionIo` keep naming the requests the coroutines ask. A vocabulary with a group entry has no generated `forward` method nor `Relay` impl: a layer forwards with `NetYield::forward`, from a vocabulary yielding the whole group.
- Ruling 10: the `client` module, its trait pair, `SmtpClientError`, `IO` and `HANDLE` compile under the `client` feature, without std; `SmtpClientStd`, its options, `connect` and `SMTP_READ_TIMEOUT` stay under `std`.
- Ruling 11: one `authenticate(Sasl, domain, opts)` trait method, over a new coroutine `rfc4954::authenticate::smtp_authenticate` running the mechanism the credentials name, replaces `auth_anonymous`, `auth_login`, `auth_plain`, `auth_oauthbearer`, `auth_xoauth2` and `auth_scram_sha256`. SMTP's mechanisms take the EHLO domain a refreshing EHLO sends, so the method takes it beside the options. The session runs its SASL step through the same coroutine.
- Ruling 12: `SmtpClientError` derives thiserror, every variant wrapping a command's error transparent as it was by hand, `SmtpGreeting` is named `Greeting`, the trait docs carry the paragraphs on `run` taking any future and not being dyn-compatible, and `io-free` is optional under `client`.
- Ruling 13: the scripted host of src/coroutine/script.rs takes the family's shape: `Step` with `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`, `script`, `run` (with the bytes left unread) and `Scripted`.

## Consumers

Himalaya's SMTP code and io-smtp's pim backend answer the vocabulary; the pim backend follows in this change, Himalaya in its own repository.

## Left to the active changes

std-client-on-net-host and deadlines-and-lost-connection, active and not folded, describe the std client answering "the four requests of `Smtp`" one by one; this change replaces that with `NetHost::answer` over the group, and their deltas read accordingly when they land.
