---
cairn: delta
change: bounded-message-buffer
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: Message data
DATA SHALL be dot-unstuffed and SHALL end only at `CRLF.CRLF`, found across any read boundary; a bare LF SHALL never end it. A message over the size cap SHALL be read to its end, then refused with 552 5.3.4 without reaching the caller. The buffer holding a message SHALL never grow past the size cap, whatever the lengths of the reads. A message SHALL reach the caller only with at least one accepted recipient; DATA with none SHALL get 554 5.5.1.

## REMOVED Requirements
