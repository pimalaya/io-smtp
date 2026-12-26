---
cairn: tasks
change: family-alignment
---

- [x] `Smtp` embeds io-free's network group, gated on `client`; every doc example, test pump and example matches `SmtpYield::Net(NetYield::..)`, the hosts answering `Close`; the layer example of the coroutine module forwards `SmtpYield::Net(ask)`
- [x] `SmtpClientStd::pump` answers the group with `NetHost::answer`
- [x] `SmtpClientError::ProfileUnsupported`, refused in `connect` before the ALPN check and any socket; tests/hosts.rs `connect::a_profile_other_than_the_default_fails_the_connect_unopened`
- [x] tests/hosts.rs `connect::a_connected_client_closes_its_stream_through_run`
- [x] `rfc4954::authenticate::smtp_authenticate`, `SmtpAuthenticateOptions`, `SmtpAuthenticateError`; the session's SASL step on it; `rfc4954::authenticate::tests::plain_credentials_run_auth_plain`, `an_unsupported_mechanism_fails_unwritten`
- [x] `SmtpClient::authenticate` replacing the six `auth_*` methods, `SmtpClientError::Authenticate` the six `Auth*` variants; `client::tests::authenticate_runs_the_mechanism_of_the_credentials`; tests/error_chain.rs and tests/hosts.rs follow
- [x] `SmtpClientError` on thiserror, `Greeting`; the two trait doc paragraphs; `io-free` and `thiserror` optional under `client`
- [x] The `client` module under the `client` feature, the std items gated on `std`; the `run` docs on the read deadline
- [x] The scripted host: `Scripted`, `run` and `Run`; the STARTTLS tests read the bytes left unread through `run`
- [x] README, CONTRIBUTING, lib.rs and CHANGELOG
