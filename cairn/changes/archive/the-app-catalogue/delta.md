---
cairn: delta
change: the-app-catalogue
---

# Delta

## ADDED Requirements

In cairn/spec/client.md: no host, no TLS provider; commands on any catalogue (`SmtpRun`, `SmtpRunAsync` by `run_traits!` over `NetIo`, `Send` async futures); opening a session (`smtp_session_open` returns an `SmtpSession`, closes the stream of a start failing, draws no nonce); a lost session refuses every command, a `NetOutOfStep` refusal losing it.

In cairn/spec/auth.md: an empty SCRAM client nonce never reaches the wire (`SmtpAuthScramSha256Error::NonceEmpty`).

In cairn/spec/testing.md: commands run on test catalogues over scripted net modules, refusing other network requests with a wildcard arm.

## MODIFIED Requirements

In cairn/spec/client.md: Features (`client` and `scram` by default, no feature pulling std); commands run on the handle of their session; the commands borrow their arguments; STARTTLS refuses bytes past its reply, the catalogue's buffer refusing a later upgrade; one vocabulary over io-free's network group.

In cairn/spec/errors.md: `SmtpClientError` loses `Transport`, `AlpnConflict` and `ProfileUnsupported`.

In cairn/spec/auth.md: `smtp_authenticate` is the SASL command; no feature pulls `rand`; the live OAuth tests run on a catalogue, minting their tokens through io-oauth's commands.

In cairn/spec/pim.md: `SmtpPimSasl::ScramSha256` exists under `scram`, no `std` feature left.

## REMOVED Requirements

In cairn/spec/client.md: the application picks the TLS provider on pimalaya-stream; end-to-end connect; the std client answers with pimalaya-stream's host; a write answered has reached the transport; a read asking a timeout times out at it; the std client waits a minute at most; the async client trait tells of a dropped run; only the async client trait asks Send; only the network profile the std client holds; the ALPN lists of the TLS options.
