//! What the client holds on the heap, seen by a global allocator counting
//! per thread: a command is held whole in one buffer only, and a DATA body
//! is copied a bounded chunk at a time, whatever its lines.

#![cfg(feature = "client")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    future::Future,
    pin::pin,
};

use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    io::{Io, WRITE_CHUNK},
    net::{Handle, NetOutput, NetYield},
    pump::{Pump, PumpState},
};
use io_smtp::{
    coroutine::{Smtp, SmtpOutput, SmtpYield},
    rfc5321::{
        data::smtp_data,
        domain::SmtpDomain,
        ehlo::smtp_ehlo,
        ehlo_domain::SmtpEhloDomain,
        helo::smtp_helo,
        mail::smtp_mail,
        mailbox::SmtpMailbox,
        path::{SmtpForwardPath, SmtpReversePath},
        raw::smtp_raw,
        rcpt::smtp_rcpt,
    },
    sasl::{
        auth_login::{SmtpAuthLoginOptions, smtp_auth_login},
        auth_plain::{SmtpAuthPlainOptions, smtp_auth_plain},
    },
};
use secrecy::SecretString;

/// Counts the live and peak heap bytes of the current thread, and the
/// freed blocks holding its needle.
struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
    static NEEDLE: Cell<&'static [u8]> = const { Cell::new(b"") };
    static FOUND: Cell<usize> = const { Cell::new(0) };
}

fn grow(n: isize) {
    let _ = LIVE.try_with(|live| {
        live.set(live.get() + n);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
    });
}

/// Counts the block at `ptr` when it holds the needle.
///
/// # Safety
///
/// `ptr` must be valid for reads of `len` bytes.
unsafe fn scan(ptr: *mut u8, len: usize) {
    let needle = NEEDLE.try_with(Cell::get).unwrap_or_default();

    if needle.is_empty() || len < needle.len() {
        return;
    }

    // SAFETY: a live block of `len` bytes, per the caller.
    let block = unsafe { std::slice::from_raw_parts(ptr, len) };

    if block.windows(needle.len()).any(|w| w == needle) {
        let _ = FOUND.try_with(|found| found.set(found.get() + 1));
    }
}

// SAFETY: forwards to System, reads only the blocks it gets, never allocates.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grow(layout.size() as isize);
        // SAFETY: the caller's layout, forwarded as is.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        grow(-(layout.size() as isize));
        // SAFETY: the block being freed, of its layout's size.
        unsafe { scan(ptr, layout.size()) };
        // SAFETY: the caller's block and layout, forwarded as is.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        grow(size as isize - layout.size() as isize);
        // SAFETY: the block being moved, of its layout's size.
        unsafe { scan(ptr, layout.size()) };
        // SAFETY: the caller's block, layout and size, forwarded as is.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The peak heap bytes `f` held above what was live when it started.
fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let live = LIVE.get();
    PEAK.set(live);
    let out = f();
    (out, (PEAK.get() - live) as usize)
}

/// How many freed blocks held `needle` while `f` ran.
fn held<T>(needle: &'static [u8], f: impl FnOnce() -> T) -> (T, usize) {
    FOUND.set(0);
    NEEDLE.set(needle);
    let out = f();
    NEEDLE.set(b"");
    (out, FOUND.get())
}

const H: Handle = Handle(0);

/// Answers each write with the next of `replies`, dropping the written
/// bytes at once, and returns how many bytes were written.
fn host<F: Future>(coroutine: F, replies: &[&[u8]]) -> (F::Output, usize) {
    let mut buffer = ReadBuffer::new(4096, 128 * 1024);
    let _ = buffer.spare(H);

    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Smtp, _, _>::new(coroutine, &mut buffer);
    let mut replies = replies.iter();
    let mut reply: &[u8] = b"";
    let mut written = 0;

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => match ask {
                SmtpYield::Net(NetYield::Write((_, bytes))) => {
                    written += bytes.len();
                    drop(bytes);

                    if reply.is_empty() {
                        reply = replies.next().expect("a reply per command");
                    }

                    answer.reply(SmtpOutput::Net(NetOutput::Write(Ok(()))));
                }
                SmtpYield::Net(NetYield::Read((handle, _))) => {
                    let n = reply.len();
                    answer.spare(handle).unwrap()[..n].copy_from_slice(reply);
                    reply = b"";
                    answer.filled(handle, n);
                }
                _ => unreachable!("commands only read and write"),
            },
            PumpState::Complete(output) => break output,
        }
    };

    (output, written)
}

/// The bytes of a command reach the host in the buffer they were built
/// in, so the heap never holds them twice: credentials least of all.
#[test]
fn a_command_is_held_in_one_buffer() {
    let io = Io::<Smtp>::new();
    let ehlo = SmtpEhloDomain::try_from("localhost").unwrap();
    let helo = SmtpDomain::try_from("localhost").unwrap();
    let alice = SmtpMailbox::try_from("alice@localhost").unwrap();
    let from = SmtpReversePath::SmtpMailbox(alice);
    let to = SmtpForwardPath(SmtpMailbox::try_from("bob@localhost").unwrap());
    let password = SecretString::from("secret");
    let plain = SmtpAuthPlainOptions::default();
    let login = SmtpAuthLoginOptions::default();

    let (out, n) = held(b"EHLO localhost\r\n", || {
        host(smtp_ehlo(io, H, &ehlo), &[b"250 localhost\r\n"])
    });
    out.0.unwrap();
    assert_eq!(n, 1, "EHLO");

    let (out, n) = held(b"HELO localhost\r\n", || {
        host(smtp_helo(io, H, &helo), &[b"250 localhost\r\n"])
    });
    out.0.unwrap();
    assert_eq!(n, 1, "HELO");

    let (out, n) = held(b"MAIL FROM:<alice@localhost>\r\n", || {
        host(smtp_mail(io, H, &from, &[]), &[b"250 ok\r\n"])
    });
    out.0.unwrap();
    assert_eq!(n, 1, "MAIL");

    let (out, n) = held(b"RCPT TO:<bob@localhost>\r\n", || {
        host(smtp_rcpt(io, H, &to, &[]), &[b"250 ok\r\n"])
    });
    out.0.unwrap();
    assert_eq!(n, 1, "RCPT");

    let (out, n) = held(b"VRFY alice\r\n", || {
        host(smtp_raw(io, H, "VRFY alice"), &[b"252 maybe\r\n"])
    });
    out.0.unwrap();
    assert_eq!(n, 1, "raw");

    let (out, n) = held(b"AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n", || {
        let auth = smtp_auth_plain(io, H, None, "alice", &password, &ehlo, &plain);
        host(auth, &[b"235 ok\r\n"])
    });
    out.0.unwrap();
    assert_eq!(n, 1, "AUTH PLAIN");

    let (out, n) = held(b"c2VjcmV0\r\n", || {
        let replies: [&[u8]; 3] = [
            b"334 VXNlcm5hbWU6\r\n",
            b"334 UGFzc3dvcmQ6\r\n",
            b"235 ok\r\n",
        ];
        let auth = smtp_auth_login(io, H, "alice", &password, &ehlo, &login);
        host(auth, &replies)
    });
    out.0.unwrap();
    assert_eq!(n, 1, "AUTH LOGIN continuation");
}

/// A DATA body holds at most a couple of chunks on the heap (the host's
/// read buffer included), so a message of short lines needing CRLF or
/// dot-stuffing costs no more than plain text.
#[test]
fn data_holds_a_bounded_copy_whatever_the_lines() {
    let size = 1 << 20;
    let lorem = b"Lorem ipsum dolor sit amet.\r\n".repeat(size / 29);
    let messages: [(&str, Vec<u8>); 4] = [
        ("plain lines", lorem),
        ("dot lines", b".\r\n".repeat(size / 3)),
        ("bare LF", b"\n".repeat(size)),
        ("bare CR before dots", b"\r.".repeat(size / 2)),
    ];

    for (name, message) in messages {
        let io = Io::<Smtp>::new();
        let replies: [&[u8]; 2] = [b"354 go ahead\r\n", b"250 queued\r\n"];
        let ((out, written), peak) = peak(|| host(smtp_data(io, H, &message), &replies));
        out.unwrap();

        assert!(written > message.len(), "{name}");
        assert!(peak <= 2 * WRITE_CHUNK, "{name}: peak {peak} bytes");
    }
}
