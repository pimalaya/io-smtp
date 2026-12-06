---
cairn: tasks
change: auth-failure-keeps-the-secret
---

- [x] Tests seen failing on the old code (the command ran twice, not once): tests/pim.rs `an_authentication_cut_by_the_end_of_the_stream_keeps_the_password`, `an_authentication_cut_by_a_timeout_keeps_the_password`
- [x] `smtp_pim_auth_refused` true for `Rejected` and `RejectedWithError` only, both matches exhaustive
- [x] The refusal still forgets: tests/pim.rs `a_session_failing_to_start_closes_its_handle_and_forgets_the_password` (535, the command ran twice), unchanged
- [x] SCRAM's `Mechanism(ServerError(..))` true for `invalid-proof` and `unknown-user` only: tests/pim.rs `a_scram_server_refusing_the_credentials_forgets_the_password` (seen failing with every `Mechanism` classed as kept: the command ran once) and `another_scram_server_error_keeps_the_password` (seen failing on the old code: the command ran twice)
- [x] Spec (pim), log, CHANGELOG
