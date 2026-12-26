---
cairn: log
change: the-host-ends-a-server-session
landed: 2026-12-25
---

# The host ends a server session

Pimalaya Server moved its submission and LMTP onto the session, the first host on tokio. It had to drop the run and write its 421 by hand (time to sign in, access withdrawn, too many failed sign-ins, connection cap), losing the pipelined replies not written yet.

- A 421 is the wire's own way to end a session, so no new answer was needed: the verdicts keep their shape and the reply code decides, as a BYE does in io-imap.
- An interrupted read asks `SmtpServerClose`. SMTP has nothing to say unasked but a 421, so its reply always ends the session, where io-imap's `ImapServerPush` may go on.
- What the host decides has its slot, `SmtpServerHost`: no other crate could have added it.
- Left as it is: a decision is asked before the pending replies are written.

Capability touched: server.
