---
cairn: delta
change: scram-nonce-drawn-by-the-coroutine
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: One coroutine per framed mechanism

An empty client nonce SHALL never reach the wire, and SHALL never be refused: `smtp_auth_scram_sha256` SHALL draw a nonce left empty before writing anything, 18 bytes asked of the host with io-free's `RandomBytes`, in standard base64, whoever runs it. A nonce given SHALL be sent untouched. A host failing to give the bytes SHALL fail the exchange with `SmtpAuthScramSha256Error::Random`, nothing written; the error SHALL NOT tell a lost connection. `coroutine::SmtpAuthenticateIo` SHALL bound `smtp_authenticate` and the SCRAM coroutine.

### Requirement: Commands on any catalogue

`SmtpRun` and `SmtpRunAsync` SHALL be bound by `client::SmtpRunIo` (`NetIo` and `RandomIo`).

### Requirement: Opening a session

SCRAM credentials with an empty client nonce SHALL open the session, the SCRAM coroutine drawing the nonce from the catalogue's random module; so SHALL `smtp_authenticate`.

### Requirement: One vocabulary over io-free's network group

`coroutine::Smtp` SHALL hold io-free's `RandomBytes` (`Random`) beside the network group.

### Requirement: Commands run on test catalogues

The test catalogues SHALL hold a random module (tests/scripted/random.rs), the live one io-free-hosts' random module.

## REMOVED Requirements
