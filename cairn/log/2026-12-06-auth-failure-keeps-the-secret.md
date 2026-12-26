---
cairn: log
change: auth-failure-keeps-the-secret
landed: 2026-12-06
status: landed
---

# A failed AUTH exchange forgets the secret only when the server refused it

`smtp_pim_auth_refused` (src/pim.rs) answered true for every `Auth*` variant of `SmtpSessionOpenError`, so `SmtpPimBackend` forgot a memoized secret after a read timing out, the end of the stream or a reply that did not parse in the middle of AUTH. It is now true only for `Rejected` and `RejectedWithError`, matched without a wildcard arm over the session error and over each AUTH error, and for a SCRAM server-final-message reporting `invalid-proof` or `unknown-user` (RFC 5802 section 7), which io-sasl gives as `SaslScramError::ServerError` with the value alone, no `e=`. Every other SCRAM server error (`no-resources`, `other-error` and the rest) keeps the secret. Found by the audit of coroutine-v2 of 2026-12-06.

Capabilities moved: pim ("An io-pim backend" says when the secret is forgotten and when it is kept, with three scenarios).

Left open, for the owner's ruling: an OAuth error JSON followed by a success reply (`SaslXoauth2Error::Rejected`, `SaslOauthbearerError::Rejected`) comes back as `Mechanism` and now keeps the token, where the old code forgot it; a `Rejected` carrying 421, 454 or 504 still forgets the secret.

Verified by tests/pim.rs `an_authentication_cut_by_the_end_of_the_stream_keeps_the_password` and `an_authentication_cut_by_a_timeout_keeps_the_password`, both seen failing on the old code (the password command ran twice), `a_session_failing_to_start_closes_its_handle_and_forgets_the_password`, `a_scram_server_refusing_the_credentials_forgets_the_password` and `another_scram_server_error_keeps_the_password`.
