---
cairn: spec
capability: server
status: current
---

# Server

The server side, behind the `server` feature: a command parser, a reply writer and one I/O-free session for SMTP submission and LMTP, a coroutine over io-free. The crate stays no_std; the host owns the socket, the TLS and the storage.

## Requirement: Command parser

`SmtpServerCommand::parse` SHALL read one command line without its CRLF: EHLO, HELO, LHLO, MAIL FROM (SIZE, BODY=7BIT|8BITMIME|BINARYMIME, SMTPUTF8, RET, ENVID, AUTH), RCPT TO (NOTIFY, ORCPT), DATA, RSET, NOOP, QUIT, VRFY, HELP, STARTTLS and AUTH. Verbs and parameter keywords SHALL be case-insensitive, `<>` SHALL be the null reverse path, a source route SHALL be accepted and dropped, the bare `<Postmaster>` recipient SHALL parse as `None`, addresses MAY hold UTF-8, and ENVID, ORCPT and AUTH= SHALL be xtext-decoded, a value decoding to a control character being invalid: it would start a line of its own where the host writes it. An unknown verb, a known but unimplemented one (EXPN, BDAT, TURN, ...), a syntax error, an invalid address, an unknown parameter and an invalid or repeated one SHALL be told apart.

## Requirement: Reply writer

`SmtpServerReply` SHALL write `code-text` lines then `code text`, prefixing every line with its enhanced status code when the session advertises ENHANCEDSTATUSCODES, and SHALL turn a CR or LF inside a text into a space so a text cannot inject a reply.

## Requirement: Session

`SmtpServerSession::new(mode, config)` SHALL take its mode (SMTP or LMTP) and a config (hostname, size cap, recipient cap, line cap, error cap, advertised extensions, AUTH mechanisms, whether AUTH is required, whether AUTH needs TLS, whether TLS is active). `SmtpServerSession::serve(io, handle)` SHALL be an `async fn` serving the whole connection over any vocabulary meeting `SmtpServerIo`: io-net's `NetRead`, `NetWrite` and `NetTlsUpgrade`, and one request per decision the host takes, `SmtpServerCredentialsVerify` (the credentials), `SmtpServerSenderAccept` (an `SmtpServerSender`), `SmtpServerRecipientAccept` (an `SmtpServerRecipient`) and `SmtpServerMessageDeliver` (an `SmtpServerMessage`, envelope and data), plus `SmtpServerClose` (below). `SmtpServer` SHALL be the vocabulary of exactly these requests, declared with io-free's `vocab!` in the session module. The first three decisions SHALL be answered with an `SmtpServerVerdict`, `Accept` or `Reply` (accepting when 2xx), the message with an `SmtpServerDelivery`, `Accept`, `Reply` or `Replies` (one per accepted recipient in LMTP, a missing one written as 451 4.3.0; exactly one in SMTP). The session SHALL complete `Ok` after QUIT or once the host ended it, `Err(Eof)` on EOF, `Err(TooManyErrors)` after writing 421 4.7.0, `Err(UnexpectedVerdict)` when an SMTP message gets no reply or several in `Replies`, writing nothing more, and `Err(Net)` when the host fails a read, a write or the TLS upgrade, the host's error as its source. A session SHALL serve once: serving it again SHALL fail with `Err(Closed)`, asking nothing. The `serve` future SHALL be `Send`, so a multi-threaded runtime moves it between threads.

### Scenario: A host answering decisions after a database lookup
- GIVEN an async host pumping `serve` over `SmtpServer`
- WHEN the session asks `SmtpServerRecipientAccept`
- THEN the host may await its own work before answering through the pump, the session suspended meanwhile

## Requirement: The host ends the session

A 421 given by the host SHALL end the session (RFC 5321 §3.8): as the reply to credentials, a sender, a recipient or a message, it SHALL be written with the replies before it, then `serve` completes `Ok`, no later command answered. In LMTP every reply of the message SHALL be written first. A read failed with `NetError::Interrupted` SHALL NOT end the session by itself: it SHALL ask `SmtpServerClose`, whose reply is written and ends the session, `None` reading on with the bytes already received kept, before a command, inside one, inside an AUTH exchange and inside DATA alike.

### Scenario: A client too long to sign in
- GIVEN a client that sent EHLO, then nothing
- WHEN the host interrupts the read and answers `SmtpServerClose` with `421 4.7.0`
- THEN the session writes it and `serve` completes `Ok`

## Requirement: Application catalogue

Every request only the host decides SHALL route (io-free's `Route`) to `SmtpServerHost`, the vocabulary of exactly these requests, the network requests keeping io-net's slot, so an `app!` or `app_async!` of a net module and of a module serving `SmtpServerHost` runs `serve`.

## Requirement: Bounded input

The session SHALL consume the bytes it reads from the host's buffer as it handles them: message data as it is appended, a command or AUTH line once complete, and a line reaching its cap without its end as it comes, refused once its end arrives. At each read it asks, the host's buffer SHALL hold less than the line cap of what is being read (at most `SMTP_SERVER_MAX_AUTH_LINE_LEN`), so a host's read buffer needs a limit of that cap plus one read, whatever the client sends.

## Requirement: Pipelining

The session SHALL process every complete line in the host's buffer before asking for a read, writing the replies in command order, and SHALL write its pending replies in one write before asking for a read or a TLS upgrade, and before completing. A decision SHALL be asked as its command comes, the pending replies not written first.

## Requirement: Message data

DATA SHALL be dot-unstuffed and SHALL end only at `CRLF.CRLF`, found across any read boundary; a bare LF SHALL never end it. A message over the size cap SHALL be read to its end, then refused with 552 5.3.4 without reaching the host. The buffer holding a message SHALL never grow past the size cap, whatever the lengths of the reads. A message SHALL reach the host only with at least one accepted recipient; DATA with none SHALL get 554 5.5.1.

## Requirement: Sequencing and limits

MAIL before a hello, a nested MAIL, RCPT or DATA without MAIL, and AUTH twice or inside a transaction SHALL get 503 5.5.1. MAIL without AUTH when AUTH is required SHALL get 530 5.7.0, and AUTH without TLS when it needs TLS 530 5.7.0, AUTH then being left out of the EHLO reply. A parameter of an unadvertised extension SHALL get 555 5.5.4, BINARYMIME 504 5.5.4, a declared SIZE over the cap 552 5.3.4, a UTF-8 address without SMTPUTF8 553 5.6.7, and a recipient over the cap 452 4.5.3. A command line over the line cap (AUTH lines being allowed 12288 bytes) SHALL get 500 5.5.2 once its end arrives. VRFY SHALL get 252. Failed commands SHALL be counted, refused credentials included, a MAIL or a RCPT the host refuses not, and reaching the error cap SHALL write 421 4.7.0 and close.

## Requirement: STARTTLS

STARTTLS SHALL be honoured only when advertised and TLS is not active. Answering it, the session SHALL drop any byte already buffered, write its 220 with the replies before it, ask for the server side of the handshake (`NetTlsAccept` with no ALPN protocol, the host bringing its own certificate; nothing being unread, io-net never refuses it with `TlsUpgradeUnread`), then forget the hello, the identity and the transaction (RFC 3207 4.2): an identity authenticated in plaintext SHALL NOT reach an envelope received over TLS, a MAIL under `auth_required` SHALL get 530 5.7.0 until the client authenticates again, and that AUTH SHALL be accepted.

## Requirement: AUTH

AUTH SHALL run through `io_sasl::server::sasl_server`: an initial response `=` is empty, challenges go out as `334` plus base64, `*` cancels with 501, invalid base64 gets 501 5.5.2, an unknown mechanism 504 5.5.4. The host verifies the credentials on `SmtpServerCredentialsVerify`; success writes 235 2.7.0, refusal the host's reply or 535 5.7.8.
