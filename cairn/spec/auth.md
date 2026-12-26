---
cairn: spec
capability: auth
status: current
---

# Authentication

The `AUTH` extension (RFC 4954) and the SASL mechanisms io-smtp frames over it. Two surfaces: the mechanism coroutines a caller drives to authenticate, and the reading of the `AUTH` line a server advertises in its `EHLO` response.

## Requirement: One coroutine per framed mechanism

io-smtp SHALL frame ANONYMOUS (RFC 4505), LOGIN, PLAIN (RFC 4616), OAUTHBEARER (RFC 7628), XOAUTH2 and SCRAM-SHA-256 (RFC 7677), each as its own coroutine: ANONYMOUS, LOGIN, PLAIN and XOAUTH2 under the `sasl` module, OAUTHBEARER under `rfc7628`, SCRAM-SHA-256 under `rfc7677`. SCRAM-SHA-256 SHALL sit behind the `scram` feature, which is what pulls the hash crates; the rest SHALL be unconditional.

`rfc4954::authenticate::smtp_authenticate` SHALL run the coroutine of the mechanism the credentials (io-sasl's `Sasl`) name, with `SmtpAuthenticateOptions`, and SHALL be the only SASL command, `smtp_authenticate(session, sasl, domain, opts)`, and the SASL step of `smtp_session_open`.

The `scram` feature SHALL NOT pull `rand`, nor any feature: the coroutine asks its host the random bytes of a nonce, so the coroutine layer with `scram` builds without std. The io-pim binding leaves the nonce empty, so the coroutine draws it there too.

An empty client nonce SHALL never reach the wire, and SHALL never be refused: `smtp_auth_scram_sha256` SHALL draw a nonce left empty before writing anything, 18 bytes asked of the host with io-random's `RandomBytes`, in standard base64 (24 characters), whoever runs it (`smtp_authenticate`, the SASL step of a session, the commands, a host pumping it by hand). A nonce given SHALL be sent untouched. A host failing to give the bytes SHALL fail the exchange with `SmtpAuthScramSha256Error::Random`, nothing written; the error SHALL NOT tell a lost connection. `coroutine::SmtpAuthenticateIo` (`SmtpIo` and io-random's `RandomIo`, whatever the features) SHALL bound `smtp_authenticate` and the SCRAM coroutine, and `SmtpSessionIo` SHALL build on it.

### Scenario: SCRAM credentials without a nonce
- GIVEN SCRAM-SHA-256 credentials whose nonce is empty, and a host giving the random bytes 0, 1, 2 and so on
- WHEN a session opens with them
- THEN after EHLO the host was asked 18 random bytes, and the AUTH written carries `r=AAECAwQFBgcICQoLDA0ODxAR`

### Scenario: No random bytes
- GIVEN SCRAM-SHA-256 credentials whose nonce is empty, and a host failing every random request
- WHEN a session opens with them
- THEN it fails with `AuthScramSha256(Random)` after EHLO, no AUTH written, the connection kept

io-sasl computes more mechanisms than this crate frames. Credentials for one io-smtp has no coroutine for SHALL fail `smtp_authenticate` with `SmtpAuthenticateError::UnsupportedMechanism`, and a session with `SmtpSessionOpenError::UnsupportedMechanism`, naming the mechanism, before anything is written, rather than skipping the exchange silently: a caller learns which of its credentials this crate cannot use. A mechanism io-sasl gains under a feature this crate does not enable falls into that same arm, so a build combining the two cannot authenticate by accident.

### Scenario: Credentials for EXTERNAL
- GIVEN EXTERNAL credentials
- WHEN `smtp_authenticate` runs
- THEN it fails with `UnsupportedMechanism(External)`, nothing written

## Requirement: A session authenticates at most once, after any upgrade

`smtp_session_open` and `smtp_session_start` SHALL take an `Option<Sasl>` and, given `None`, SHALL stop after the `EHLO` exchange, sending no `AUTH` command at all. That is the unauthenticated relay, and it SHALL NOT be reported as an error.

Given credentials, the `AUTH` exchange SHALL follow the STARTTLS upgrade and the second `EHLO` it requires, never precede them, so a mechanism carrying a password or a token is never framed over cleartext on a connection that was going to be upgraded.

## Requirement: The advertised mechanisms are readable from the EHLO response

`SmtpAuthCapability::parse` SHALL read the raw `AUTH` capability line, rejecting a line whose first token is not `AUTH`, and SHALL expose the advertised mechanism names through `has` (case-insensitive) and `mechanisms`. Both SHALL borrow from the capability line rather than allocating names, the response outliving the read.

`available_mechanisms` SHALL additionally return the advertised names this crate frames, as `SaslMechanism` values, ordered most preferred first with LOGIN last, so a client offers what the server accepts without writing the mapping itself. A name this crate does not frame SHALL be dropped rather than returned, and SCRAM-SHA-256 SHALL appear only in a build carrying the `scram` feature: the reader answers what this build can authenticate with, not what the server said.

A server advertising no `AUTH` line SHALL yield an empty result. Unlike IMAP, where the `LOGIN` command is a last-resort mechanism available unless `LOGINDISABLED` is advertised, SMTP LOGIN is a SASL mechanism like any other, so there is no candidate to add when nothing is advertised.

`mechanisms` SHALL keep returning the wire names verbatim, including the ones this crate does not frame.

## Requirement: The OAuth mechanisms are verified live

OAUTHBEARER and XOAUTH2 SHALL each be exercised by an ignored live test against Gmail's submission service, authenticating as a Workspace test user with a token the test mints from a service account key, so the suite runs unattended. The tests SHALL go through the `smtp_session_open` command on an `app!` catalogue over io-net-std's blocking net module, one over implicit TLS and one over STARTTLS, so the session layer and the upgrade are verified against a real server too. XOAUTH2 SHALL also be exercised against Exchange Online's submission service, over STARTTLS, acting on a test mailbox with an app-only token the test mints through the client credentials grant; Exchange advertises no OAUTHBEARER. The tokens SHALL be minted through io-oauth's commands (`Oauth20Run`) on a catalogue of the same modules. Each test message SHALL go to the authenticated mailbox only.

## Requirement: A rejected token and a whole message are verified live

An ignored live test against Exchange Online SHALL connect with a token the server refuses and expect the failure at the XOAUTH2 step, refused outright with no error challenge. Another SHALL send one message through the `smtp_message_send` command, the one-call exchange a mail client uses, to the authenticated mailbox only.

## Requirement: The XOAUTH2 error challenge is verified live

An ignored live test against Gmail SHALL connect with a token the server refuses, for an address no account holds, and expect the failure to carry the JSON from the server's error challenge, so the challenge and the empty answer it wants are exercised against a real server. Exchange Online refuses without a challenge and cannot reach that branch.

## Requirement: AUTH payloads decode leniently

Challenges and continuation lines SHALL decode leniently, accepting a missing padding, non-zero trailing bits and blanks, and SHALL fail with the `Base64` variant of their error on any other byte outside the alphabet or on data after the padding.

The text of a SCRAM-SHA-256 success reply SHALL be read as the server-final-message only when, past its enhanced status code, it is one blank-free token decoding to a message starting with `v=` or `e=`. Any other text, such as `Authentication successful` or `Accepted`, is human text and leaves the mechanism to refuse the unverified exchange or to complete the verified one.

### Scenario: A one-word success text after a verified exchange
- GIVEN a SCRAM-SHA-256 exchange whose server-final-message came in a 334 challenge
- WHEN the server replies `235 2.7.0 Accepted`
- THEN the exchange completes `Ok`, the text never reaching the mechanism

## Requirement: An exchange the client gives up is cancelled

When a 334 challenge cannot be answered, its payload not being base64, the mechanism refusing it, or LOGIN being prompted a third time, every mechanism coroutine SHALL send the `*` line (RFC 4954 4), read one reply, and then fail with the error that made it give up, whatever that reply is and even when the connection ends under it. The server is so left expecting a command, not a response, and the caller may try another mechanism on the same connection.

No `*` SHALL be sent where the server is not waiting: after a rejection, after a transport failure, or after a success reply the mechanism refuses (a server signature that does not verify in a 235, a success before the expected challenge). In that last case the server holds the session authenticated while the client does not trust it: the connection is not fit for further use.

LOGIN prompted a third time is a refusal read whole, so when its `*` is not written or its reply not read whole the exchange SHALL fail with that failure (`SmtpAuthLoginError::Send`), telling the stream out of step, instead of the refusal.

### Scenario: A server-first message SCRAM refuses
- GIVEN a SCRAM-SHA-256 exchange and a server answering `334 Zm9v`
- WHEN the mechanism refuses the message
- THEN the client writes `*`, reads the reply, and fails with the mechanism's error

## Requirement: The SCRAM iteration count is bounded

The iteration count a server announces in its server-first-message SHALL be checked against a floor and a ceiling before any key is derived, the derivation running inside one poll for as long as the count says. The bounds SHALL default to those of io-sasl, 4096 and five million, and SHALL be reachable at every layer running the exchange: `SmtpAuthScramSha256Options::scram`, `SmtpSessionOpenOptions::scram_min_iterations` and `scram_max_iterations`, which the `smtp_session_open` command hands over with the rest of the session options, and the same two fields of `SmtpAuthenticateOptions`, the options argument of the `smtp_authenticate` command.

The two fields of the session and AUTH options SHALL exist in every build, so that a struct literal does not depend on the `scram` feature; without the feature nothing reads them.

A count outside the bounds arrives in a 334 challenge, so the exchange SHALL be cancelled and SHALL fail with the mechanism's `IterationCountTooLow` or `IterationCountTooHigh`.

### Scenario: A count above the ceiling
- GIVEN a SCRAM-SHA-256 exchange whose options set the ceiling to 100000
- WHEN the server-first-message announces `i=4294967295`
- THEN the client writes `*`, reads the reply, and fails with `IterationCountTooHigh`, no key derived

## Requirement: Credentials are prepared

PLAIN and SCRAM-SHA-256 SHALL prepare their credentials with SASLprep (RFC 4013) in every build, which io-sasl does before its first payload: what is sent, or derived from, is the prepared form, and a credential holding a prohibited code point SHALL fail the exchange before anything is written.

### Scenario: A password SASLprep alters
- GIVEN a PLAIN exchange whose password holds a soft hyphen (U+00AD)
- WHEN the `AUTH PLAIN` command is written
- THEN its initial response carries the password without that character
