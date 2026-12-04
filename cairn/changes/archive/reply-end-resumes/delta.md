---
cairn: delta
change: reply-end-resumes
---

## ADDED Requirements

### Requirement: The end of a reply is searched once

The reply readers SHALL resume their search for the end of the first reply where the previous read left it, so that each byte of a reply is searched once, however many reads it arrives in, and SHALL find the same end a search from the start of the unread bytes finds.

#### Scenario: A long reply in small reads
- GIVEN a 64 KiB `EHLO` response arriving a few bytes per read
- WHEN the client reads it
- THEN the search for its end goes over each byte once, not over the whole unread reply again at each read

## MODIFIED Requirements

## REMOVED Requirements
