---
cairn: delta
change: read-timeouts-applied
---

## ADDED Requirements

### Requirement: A read asking a timeout times out at it
The hosts of the crate over a pimalaya-stream `Stream` (`NetHost`, `SmtpClientStd::connect`) SHALL wait at most the timeout a read asks for a byte and then answer it `NetError::TimedOut`, and SHALL put the stream's own `Retry` and read deadline back after that read. A read asking no timeout SHALL wait as the stream's own `Retry` allows, its running out answered as `NetError::Failed`.

#### Scenario: A silent peer
- GIVEN a `NetHost` stream to a peer sending nothing
- WHEN a coroutine reads it with a timeout of 200 ms
- THEN the read answers `NetError::TimedOut` after at least 200 ms, and a later read asking no timeout waits past 200 ms for the peer

## MODIFIED Requirements

## REMOVED Requirements
