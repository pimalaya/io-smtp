//! How a client reads replies, whatever the server's bytes are cut
//! into.

#![cfg(feature = "std")]

mod scripted;

use io_smtp::client::SmtpClient;

use crate::scripted::Scripted;

/// Reads the greeting then sends NOOP, returning how each ended.
fn greeting_then_noop(chunks: Vec<&'static [u8]>) -> (Result<String, String>, Result<(), String>) {
    let mut client = Scripted::new(chunks);
    let greeting = client.greeting();
    let greeting = greeting.map(|greeting| greeting.domain.to_string());
    let noop = client.noop();
    (
        greeting.map_err(|e| e.to_string()),
        noop.map_err(|e| e.to_string()),
    )
}

/// The server sent the NOOP reply before NOOP was asked: both commands
/// end the same whether it came in the greeting's read or in its own.
#[test]
fn a_reply_ends_the_same_whatever_the_reads() {
    let whole = greeting_then_noop(vec![b"220 mx\r\n250 early\r\n"]);
    let split = greeting_then_noop(vec![b"220 mx\r\n", b"250 early\r\n"]);

    assert_eq!(whole, split);
    assert_eq!(whole, (Ok(String::from("mx")), Ok(())));
}
