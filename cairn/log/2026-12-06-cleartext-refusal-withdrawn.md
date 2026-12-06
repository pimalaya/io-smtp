---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Cleartext refusal withdrawn

The owner withdrew, the same day it landed, the refusal pre-merge-review added to the session: a user who writes `smtp://` without STARTTLS chose cleartext, and the library does what the configuration says, as on master. `smtp_session_start` writes AUTH with PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 over plain TCP again, whatever the options.

Removed: `SmtpSessionOpenError::CleartextAuth`, `SmtpSessionOpenOptions::allow_cleartext_auth`, the check in `smtp_session_start` with `discloses_credential` and `SmtpSessionTransport::is_protected`, the tests `session::tests::plain_over_cleartext_is_refused_and_allowed_on_demand`, `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` and `a_protected_transport_carries_plain_without_asking`, the opt-ins of tests/pim.rs, tests/server.rs and the session module example, `ALLOW_CLEARTEXT_AUTH` in examples/tokio_session.rs, and the CHANGELOG entry. Neither variant nor option reached a release.

Capabilities moved: auth ("Cleartext credentials" removed), errors ("A lost connection is told apart" no longer names `CleartextAuth`).

io-managesieve keeps its own refusal, which predates this migration and follows RFC 5804 section 5.
