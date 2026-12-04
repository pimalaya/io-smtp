//! The shared [`NetHost`] against a local peer on the loopback.

#![cfg(any(
    feature = "rustls-ring",
    feature = "rustls-aws",
    feature = "native-tls"
))]

use std::{
    io::{Read, Write},
    net::TcpListener,
    pin::pin,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use io_smtp::client::NetHost;
use pimalaya_coroutine::{
    buffer::ReadBuffers,
    io::Io,
    net::{Net, NetEndpoint, NetError},
    pump::Pump,
};

/// What the read with a timeout gave, how long it took, and what the read
/// without one gave after it.
type Seen = (Result<usize, NetError>, Duration, Result<Vec<u8>, NetError>);

/// Reads with `timeout` from a peer saying nothing, then tells the peer to
/// speak and reads without one.
///
/// The peer speaks twice the timeout late: the read without one must wait
/// for it under the stream's own budget, put back after the timed read.
async fn silence_then_hello(
    io: Io<Net>,
    port: u16,
    timeout: Duration,
    speak: mpsc::Sender<()>,
) -> Result<Seen, NetError> {
    let host = String::from("127.0.0.1");
    let handle = io.connect(NetEndpoint::Tcp { host, port }).await?;

    let start = Instant::now();
    let timed = io
        .read_timeout(handle, timeout, |view| view.data().len())
        .await;
    let elapsed = start.elapsed();

    speak.send(()).unwrap();

    let hello = io
        .read_until(handle, |mut view| {
            let hello = view.data().to_vec();
            view.consume(hello.len());
            hello.ends_with(b"\r\n").then_some(hello)
        })
        .await;

    io.close(handle).await?;
    Ok((timed, elapsed, hello))
}

#[test]
fn a_silent_peer_times_the_read_out_at_its_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (speak, spoken) = mpsc::channel();
    let timeout = Duration::from_millis(200);

    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        spoken.recv().unwrap();
        thread::sleep(2 * timeout);
        stream.write_all(b"hello\r\n").unwrap();
        let _ = stream.read(&mut [0; 1]);
    });

    let (done, seen) = mpsc::channel();

    thread::spawn(move || {
        let coroutine = pin!(silence_then_hello(Io::new(), port, timeout, speak));
        let mut pump = Pump::<Net, _, _>::new(coroutine, ReadBuffers::new(1024, 1024));
        let mut net = NetHost::default();

        while let Some((ask, answer)) = pump.resume() {
            net.answer(ask, answer);
        }

        done.send(pump.output()).unwrap();
    });

    let seen = seen.recv_timeout(Duration::from_secs(10));
    let (timed, elapsed, hello) = seen.expect("host answered within 10 s").unwrap();

    assert!(matches!(timed, Err(NetError::TimedOut)), "{timed:?}");
    assert!(elapsed >= timeout, "{elapsed:?}");
    assert_eq!(hello.unwrap(), b"hello\r\n");
    peer.join().unwrap();
}
