//! Flat I/O coroutines: every coroutine of this crate is an `async fn`
//! yielding primitive requests (read, write, connect, upgrade) to a host,
//! through a [`Driver`] that needs no runtime.
//!
//! The slot carrying one request out and one reply in lives on the stack
//! of [`Driver::resume`], for that call only. The futures reach it through
//! the waker's data pointer, so they hold no reference to it: no lock, no
//! atomic, and they are `Send` whenever their own data is.
//!
//! Requests and replies borrow: a request borrows the coroutine's data
//! (the host sees it until its next `resume`), a reply borrows the host's
//! buffers (the coroutine sees it inside one closure). The host owns every
//! buffer.
//!
//! An application declares its vocabulary with [`vocab!`](crate::vocab):
//! each request is either yielded to its host, or lowered to a coroutine
//! answering it with other requests of the same vocabulary. A host drives
//! any coroutine with a [`Pump`].
//!
//! Everything but [`SmtpCoroutineState`] and the [`Smtp`] vocabulary is
//! meant to move to a crate shared by the family.

use core::{
    any::TypeId,
    future::Future,
    marker::PhantomData,
    mem::{self, ManuallyDrop},
    pin::Pin,
    ptr,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use alloc::{string::String, vec, vec::Vec};

#[doc(hidden)]
pub use alloc::boxed::Box;

/// State yielded by a coroutine step.
#[derive(Debug)]
pub enum SmtpCoroutineState<Y, R> {
    /// Intermediate yield; the caller reacts and resumes.
    Yielded(Y),
    /// Terminal yield; by convention `R = Result<Output, Error>`.
    Complete(R),
}

/// A request kind: what is asked, what comes back.
pub trait Request: 'static {
    /// What the coroutine asks, possibly borrowing its own data.
    type Ask<'a>;
    /// What comes back, possibly borrowing the host's buffers.
    type Reply<'a>;
}

/// An open stream, minted by the host.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Handle(pub u32);

/// The host's unread bytes for a stream, lent for one closure.
pub struct ReadView<'a> {
    data: &'a [u8],
    eof: bool,
    consumed: &'a mut usize,
}

impl<'a> ReadView<'a> {
    /// `data` is every byte the host holds unread, `eof` whether the
    /// stream ended; the host drops the first `consumed` bytes afterwards.
    pub fn new(data: &'a [u8], eof: bool, consumed: &'a mut usize) -> Self {
        *consumed = 0;

        Self {
            data,
            eof,
            consumed,
        }
    }

    /// Every byte the host holds unread.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Whether the stream ended.
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Marks the first `n` bytes as read.
    pub fn consume(&mut self, n: usize) {
        *self.consumed = (*self.consumed + n).min(self.data.len());
    }
}

/// Reads more bytes into the host's buffer; replies with all unread
/// bytes.
pub enum NetRead {}

impl Request for NetRead {
    type Ask<'a> = Handle;
    type Reply<'a> = ReadView<'a>;
}

/// Writes every piece, in order.
pub enum NetWrite {}

impl Request for NetWrite {
    type Ask<'a> = (Handle, &'a [&'a [u8]]);
    type Reply<'a> = ();
}

/// Where a stream connects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetEndpoint<'a> {
    /// Plain TCP.
    Tcp {
        /// The host name.
        host: &'a str,
        /// The port.
        port: u16,
    },
    /// TLS over TCP, `host` being the certificate name.
    Tls {
        /// The host name.
        host: &'a str,
        /// The port.
        port: u16,
    },
    /// A local unix socket.
    Unix(&'a str),
}

/// Opens a stream; replies with its handle.
pub enum NetConnect {}

impl Request for NetConnect {
    type Ask<'a> = NetEndpoint<'a>;
    type Reply<'a> = Handle;
}

/// Upgrades an open stream to TLS, its connect host being the
/// certificate name.
pub enum NetTlsUpgrade {}

impl Request for NetTlsUpgrade {
    type Ask<'a> = Handle;
    type Reply<'a> = ();
}

/// Closes a stream; its unread bytes go with it.
pub enum NetClose {}

impl Request for NetClose {
    type Ask<'a> = Handle;
    type Reply<'a> = ();
}

/// A program to run.
#[derive(Clone, Copy, Debug)]
pub struct ProcessCommand<'a> {
    /// The program then its arguments.
    pub argv: &'a [String],
    /// What the program reads on its standard input, piece by piece.
    pub stdin: &'a [&'a [u8]],
}

/// How a program ended.
#[derive(Clone, Debug, Default)]
pub struct ProcessOutput {
    /// The exit code, `None` when a signal ended the program or it could
    /// not start.
    pub status: Option<i32>,
    /// What the program wrote on its standard output.
    pub stdout: Vec<u8>,
    /// What the program wrote on its standard error, or why it could not
    /// start.
    pub stderr: Vec<u8>,
}

/// Runs a program to its end.
pub enum ProcessExec {}

impl Request for ProcessExec {
    type Ask<'a> = ProcessCommand<'a>;
    type Reply<'a> = ProcessOutput;
}

/// An application's whole vocabulary: the sums of the requests its host
/// answers and of their replies.
pub trait Vocab: Sized + 'static {
    /// The sum of every request yielded to the host.
    type Yield<'a>;
    /// The sum of every reply of the host.
    type Reply<'a>;
}

/// The host answers `Q` itself: it travels in the vocabulary's sums.
pub trait Yields<Q: Request>: Vocab {
    /// Puts a request in the sum.
    fn wrap<'a>(ask: Q::Ask<'a>) -> Self::Yield<'a>;
    /// Takes a reply out of the sum.
    fn unwrap<'a>(reply: Self::Reply<'a>) -> Option<Q::Reply<'a>>;
    /// Puts a reply in the sum.
    fn reply<'a>(reply: Q::Reply<'a>) -> Self::Reply<'a>;
}

/// The vocabulary answers `Q`: by yielding it to the host, or by running
/// the coroutine it is lowered to.
pub trait Handles<Q: Request>: Vocab {
    /// The future asking: [`Ask`] for a yielded request, the boxed
    /// lowering coroutine otherwise.
    type Asked<'a, F, T>: Future<Output = T> + 'a
    where
        F: for<'r> FnOnce(Q::Reply<'r>) -> T + Send + 'a,
        T: Send + 'a;

    /// Asks `ask`; `then` sees the reply and returns what outlives it.
    fn ask<'a, F, T>(io: Io<Self>, ask: Q::Ask<'a>, then: F) -> Self::Asked<'a, F, T>
    where
        F: for<'r> FnOnce(Q::Reply<'r>) -> T + Send + 'a,
        T: Send + 'a;
}

/// Every network request, as a host moving bytes answers it.
pub trait NetYields:
    Yields<NetRead> + Yields<NetWrite> + Yields<NetConnect> + Yields<NetTlsUpgrade> + Yields<NetClose>
{
}

impl<V> NetYields for V where
    V: Yields<NetRead>
        + Yields<NetWrite>
        + Yields<NetConnect>
        + Yields<NetTlsUpgrade>
        + Yields<NetClose>
{
}

/// Every network request, as a coroutine asks it: yielded or lowered.
pub trait NetIo:
    Handles<NetRead>
    + Handles<NetWrite>
    + Handles<NetConnect>
    + Handles<NetTlsUpgrade>
    + Handles<NetClose>
{
}

impl<V> NetIo for V where
    V: Handles<NetRead>
        + Handles<NetWrite>
        + Handles<NetConnect>
        + Handles<NetTlsUpgrade>
        + Handles<NetClose>
{
}

/// What every SMTP command consumes.
pub trait SmtpIo: Handles<NetRead> + Handles<NetWrite> {}

impl<V: Handles<NetRead> + Handles<NetWrite>> SmtpIo for V {}

/// What opening an SMTP session consumes.
pub trait SmtpSessionIo: SmtpIo + Handles<NetConnect> + Handles<NetTlsUpgrade> {}

impl<V: SmtpIo + Handles<NetConnect> + Handles<NetTlsUpgrade>> SmtpSessionIo for V {}

enum SlotState<V: Vocab> {
    Empty,
    Asked(V::Yield<'static>),
    Answered(V::Reply<'static>),
}

#[repr(C)]
struct Slot<V: Vocab> {
    vocab: TypeId,
    state: SlotState<V>,
}

/// Moves a value into the same type under another lifetime.
///
/// # Safety
///
/// `A` and `B` must be one type differing by lifetimes only, and the
/// value must not be used once the shorter of them ended.
unsafe fn relife<A, B>(value: A) -> B {
    debug_assert_eq!(mem::size_of::<A>(), mem::size_of::<B>());
    let value = ManuallyDrop::new(value);
    // SAFETY: same type up to lifetimes, per the caller; read once.
    unsafe { ptr::read(&*value as *const A as *const B) }
}

fn waker_clone(data: *const ()) -> RawWaker {
    RawWaker::new(data, &VTABLE)
}

fn waker_noop(_: *const ()) {}

static VTABLE: RawWakerVTable =
    RawWakerVTable::new(waker_clone, waker_noop, waker_noop, waker_noop);

fn slot_of<'c, V: Vocab>(cx: &'c mut Context<'_>) -> &'c mut Slot<V> {
    let waker = cx.waker();
    assert!(ptr::eq(waker.vtable(), &VTABLE), "polled outside a Driver");

    let data = waker.data() as *mut Slot<V>;
    // SAFETY: the vtable proves `Driver::resume` made this waker.
    let vocab = unsafe { ptr::read(data as *const TypeId) };
    assert!(vocab == TypeId::of::<V>(), "polled by another vocabulary");

    // SAFETY: that slot outlives the poll, nothing else touches it.
    unsafe { &mut *data }
}

/// A zero-sized token carrying the vocabulary, so callers infer it.
pub struct Io<V>(PhantomData<fn() -> V>);

impl<V> Clone for Io<V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V> Copy for Io<V> {}

impl<V: Vocab> Default for Io<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: Vocab> Io<V> {
    /// Creates the token.
    pub const fn new() -> Self {
        Self(PhantomData)
    }

    /// Asks `ask`; `then` sees the reply, which may borrow the host's
    /// buffers, and returns what outlives it.
    pub fn ask<'a, Q, F, T>(self, ask: Q::Ask<'a>, then: F) -> V::Asked<'a, F, T>
    where
        V: Handles<Q>,
        Q: Request,
        F: for<'r> FnOnce(Q::Reply<'r>) -> T + Send + 'a,
        T: Send + 'a,
    {
        V::ask(self, ask, then)
    }

    /// Asks for more bytes; `then` sees every unread byte and says how
    /// many it consumed.
    pub fn read<'a, F, T>(self, handle: Handle, then: F) -> V::Asked<'a, F, T>
    where
        V: Handles<NetRead>,
        F: for<'r> FnOnce(ReadView<'r>) -> T + Send + 'a,
        T: Send + 'a,
    {
        V::ask(self, handle, then)
    }

    /// Writes every piece, in order.
    pub fn write<'a>(self, handle: Handle, pieces: &'a [&'a [u8]]) -> V::Asked<'a, fn(()), ()>
    where
        V: Handles<NetWrite>,
    {
        V::ask(self, (handle, pieces), |()| ())
    }

    /// Opens a stream.
    pub fn connect<'a>(
        self,
        endpoint: NetEndpoint<'a>,
    ) -> V::Asked<'a, fn(Handle) -> Handle, Handle>
    where
        V: Handles<NetConnect>,
    {
        V::ask(self, endpoint, |handle| handle)
    }

    /// Upgrades an open stream to TLS.
    pub fn tls_upgrade(self, handle: Handle) -> V::Asked<'static, fn(()), ()>
    where
        V: Handles<NetTlsUpgrade>,
    {
        V::ask(self, handle, |()| ())
    }

    /// Closes a stream.
    pub fn close(self, handle: Handle) -> V::Asked<'static, fn(()), ()>
    where
        V: Handles<NetClose>,
    {
        V::ask(self, handle, |()| ())
    }

    /// Runs a program to its end.
    pub fn exec<'a>(
        self,
        command: ProcessCommand<'a>,
    ) -> V::Asked<'a, fn(ProcessOutput) -> ProcessOutput, ProcessOutput>
    where
        V: Handles<ProcessExec>,
    {
        V::ask(self, command, |output| output)
    }
}

/// The leaf future of a yielded request: first poll yields, second poll
/// hands the reply to the closure.
pub struct Ask<'a, V: Vocab, Q: Request, F> {
    ask: Option<Q::Ask<'a>>,
    then: Option<F>,
    vocab: PhantomData<fn() -> V>,
}

impl<'a, V: Vocab, Q: Request, F> Ask<'a, V, Q, F> {
    /// Prepares the request; `vocab!` is its only caller.
    #[doc(hidden)]
    pub fn new(ask: Q::Ask<'a>, then: F) -> Self {
        Self {
            ask: Some(ask),
            then: Some(then),
            vocab: PhantomData,
        }
    }
}

/// Nothing in it is pinned: the request and the closure are moved out,
/// never polled in place.
impl<V: Vocab, Q: Request, F> Unpin for Ask<'_, V, Q, F> {}

impl<'a, V, Q, F, T> Future for Ask<'a, V, Q, F>
where
    V: Yields<Q>,
    Q: Request,
    F: for<'r> FnOnce(Q::Reply<'r>) -> T,
{
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = Pin::get_mut(self);
        let slot = slot_of::<V>(cx);

        if let Some(ask) = this.ask.take() {
            assert!(
                matches!(slot.state, SlotState::Empty),
                "two requests in flight"
            );
            let ask = <V as Yields<Q>>::wrap(ask);
            // SAFETY: handed out by `resume` under its `&mut self` borrow.
            slot.state = SlotState::Asked(unsafe { relife(ask) });
            return Poll::Pending;
        }

        let SlotState::Answered(reply) = mem::replace(&mut slot.state, SlotState::Empty) else {
            panic!("resumed without a reply");
        };

        let reply = <V as Yields<Q>>::unwrap(reply).expect("reply of another kind");
        let then = this.then.take().expect("polled after completion");
        Poll::Ready(then(reply))
    }
}

/// Any future over a vocabulary seen as a classic coroutine. The caller
/// pins the future (`core::pin::pin!`), so nothing is allocated.
pub struct Driver<'f, V: Vocab, F: Future> {
    future: Pin<&'f mut F>,
    vocab: PhantomData<fn() -> V>,
}

impl<'f, V: Vocab, F: Future> Driver<'f, V, F> {
    /// Wraps a pinned future.
    pub fn new(future: Pin<&'f mut F>) -> Self {
        Self {
            future,
            vocab: PhantomData,
        }
    }

    /// Runs the future to its next request. The yield borrows the
    /// coroutine until the next call; the reply may borrow the host for
    /// this call only.
    pub fn resume<'d, 'r>(
        &'d mut self,
        reply: Option<V::Reply<'r>>,
    ) -> SmtpCoroutineState<V::Yield<'d>, F::Output> {
        let state = match reply {
            None => SlotState::Empty,
            // SAFETY: consumed during the poll below, or dropped after it.
            Some(reply) => SlotState::Answered(unsafe { relife(reply) }),
        };

        let mut slot = Slot::<V> {
            vocab: TypeId::of::<V>(),
            state,
        };

        let data = &raw mut slot as *const ();
        // SAFETY: the vtable functions are no-ops; only `slot_of` reads.
        let waker = unsafe { Waker::new(data, &VTABLE) };
        let mut cx = Context::from_waker(&waker);
        let poll = self.future.as_mut().poll(&mut cx);

        match (poll, slot.state) {
            (Poll::Ready(output), SlotState::Empty) => SmtpCoroutineState::Complete(output),
            (Poll::Pending, SlotState::Asked(ask)) => {
                // SAFETY: it borrows the pinned future, frozen during 'd.
                SmtpCoroutineState::Yielded(unsafe { relife(ask) })
            }
            (Poll::Pending, SlotState::Empty) => {
                panic!("pending without a request: a foreign future")
            }
            (_, SlotState::Answered(_)) => panic!("a reply was never read"),
            (Poll::Ready(_), SlotState::Asked(_)) => panic!("completed with a request in flight"),
        }
    }
}

/// The read buffers of a host, one per stream, lent to the coroutine
/// through [`ReadView`].
pub trait HostBuffers {
    /// The free space to read `handle`'s bytes into.
    fn spare(&mut self, handle: Handle) -> &mut [u8];
    /// Records `n` bytes read into [`Self::spare`], zero meaning EOF.
    fn filled(&mut self, handle: Handle, n: usize);
    /// Lends `handle`'s unread bytes for one resume.
    fn view(&mut self, handle: Handle) -> ReadView<'_>;
    /// Drops what the last view of `handle` consumed.
    fn consume(&mut self, handle: Handle);
    /// Forgets a closed stream and its unread bytes.
    fn remove(&mut self, handle: Handle);
}

impl<B: HostBuffers + ?Sized> HostBuffers for &mut B {
    fn spare(&mut self, handle: Handle) -> &mut [u8] {
        (**self).spare(handle)
    }

    fn filled(&mut self, handle: Handle, n: usize) {
        (**self).filled(handle, n)
    }

    fn view(&mut self, handle: Handle) -> ReadView<'_> {
        (**self).view(handle)
    }

    fn consume(&mut self, handle: Handle) {
        (**self).consume(handle)
    }

    fn remove(&mut self, handle: Handle) {
        (**self).remove(handle)
    }
}

/// A growable read buffer for one stream.
#[derive(Debug)]
pub struct ReadBuffer {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    eof: bool,
    consumed: usize,
}

impl ReadBuffer {
    /// Creates a buffer of `capacity` bytes; it doubles when a reply
    /// does not fit.
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity.max(1)],
            start: 0,
            end: 0,
            eof: false,
            consumed: 0,
        }
    }

    /// Whether every byte read was consumed.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

/// One stream only: the handle is not looked at.
impl HostBuffers for ReadBuffer {
    fn spare(&mut self, _: Handle) -> &mut [u8] {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.end == self.buf.len() {
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            } else {
                self.buf.resize(self.buf.len() * 2, 0);
            }
        }

        &mut self.buf[self.end..]
    }

    fn filled(&mut self, _: Handle, n: usize) {
        self.end += n;
        self.eof = n == 0;
    }

    fn view(&mut self, _: Handle) -> ReadView<'_> {
        ReadView::new(
            &self.buf[self.start..self.end],
            self.eof,
            &mut self.consumed,
        )
    }

    fn consume(&mut self, _: Handle) {
        self.start += mem::take(&mut self.consumed);
    }

    fn remove(&mut self, _: Handle) {
        self.start = 0;
        self.end = 0;
        self.eof = false;
        self.consumed = 0;
    }
}

/// One [`ReadBuffer`] per stream, created on first use.
#[derive(Debug)]
pub struct ReadBuffers {
    capacity: usize,
    buffers: Vec<(Handle, ReadBuffer)>,
}

impl ReadBuffers {
    /// Creates the set; each buffer starts at `capacity` bytes.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            buffers: Vec::new(),
        }
    }

    fn get(&mut self, handle: Handle) -> &mut ReadBuffer {
        let i = match self.buffers.iter().position(|(h, _)| *h == handle) {
            Some(i) => i,
            None => {
                self.buffers.push((handle, ReadBuffer::new(self.capacity)));
                self.buffers.len() - 1
            }
        };

        &mut self.buffers[i].1
    }
}

impl HostBuffers for ReadBuffers {
    fn spare(&mut self, handle: Handle) -> &mut [u8] {
        self.get(handle).spare(handle)
    }

    fn filled(&mut self, handle: Handle, n: usize) {
        self.get(handle).filled(handle, n)
    }

    fn view(&mut self, handle: Handle) -> ReadView<'_> {
        self.get(handle).view(handle)
    }

    fn consume(&mut self, handle: Handle) {
        self.get(handle).consume(handle)
    }

    fn remove(&mut self, handle: Handle) {
        self.buffers.retain(|(h, _)| *h != handle);
    }
}

/// Puts a view in the vocabulary's reply sum.
type ReadReply<V> = for<'b> fn(ReadView<'b>) -> <V as Vocab>::Reply<'b>;

fn read_reply<'b, V: Yields<NetRead>>(view: ReadView<'b>) -> V::Reply<'b> {
    V::reply(view)
}

enum Pending<V: Vocab> {
    Nothing,
    Reply(V::Reply<'static>),
    Read(Handle, ReadReply<V>),
}

/// A [`Driver`] plus the host's read buffers and the reply in waiting:
/// the host only reads into [`Pump::spare`] or answers.
///
/// [`Pump::resume`] returns `None` once the coroutine completed, its
/// output then waiting in [`Pump::output`]. A yield holding no owned data,
/// the host may call the pump again as soon as it stopped using it.
pub struct Pump<'f, V: Vocab, F: Future, B: HostBuffers> {
    driver: Driver<'f, V, F>,
    buffers: B,
    pending: Pending<V>,
    output: Option<F::Output>,
}

impl<'f, V, F, B> Pump<'f, V, F, B>
where
    V: Vocab,
    F: Future,
    B: HostBuffers,
{
    /// Wraps a pinned future and the buffers its reads go to.
    pub fn new(future: Pin<&'f mut F>, buffers: B) -> Self {
        Self {
            driver: Driver::new(future),
            buffers,
            pending: Pending::Nothing,
            output: None,
        }
    }

    /// Hands the reply in waiting over, runs the coroutine to its next
    /// request; `None` once it completed.
    pub fn resume(&mut self) -> Option<V::Yield<'_>> {
        self.step().map(|(ask, _)| ask)
    }

    /// Like [`Self::resume`], the request coming with the means to
    /// answer it, so both can go to one function.
    pub fn step(&mut self) -> Option<(V::Yield<'_>, Answer<'_, V, B>)> {
        let Self {
            driver,
            buffers,
            pending,
            output,
        } = self;

        let state = match mem::replace(pending, Pending::Nothing) {
            Pending::Nothing => driver.resume(None),
            Pending::Reply(reply) => driver.resume(Some(reply)),
            Pending::Read(handle, reply) => {
                let state = driver.resume(Some(reply(buffers.view(handle))));
                buffers.consume(handle);
                state
            }
        };

        match state {
            SmtpCoroutineState::Yielded(ask) => Some((ask, Answer { buffers, pending })),
            SmtpCoroutineState::Complete(done) => {
                *output = Some(done);
                None
            }
        }
    }

    /// The free space to read `handle`'s bytes into.
    pub fn spare(&mut self, handle: Handle) -> &mut [u8] {
        self.buffers.spare(handle)
    }

    /// Records `n` bytes read, the answer to `handle`'s read.
    pub fn filled(&mut self, handle: Handle, n: usize)
    where
        V: Yields<NetRead>,
    {
        self.buffers.filled(handle, n);
        self.pending = Pending::Read(handle, read_reply::<V>);
    }

    /// Records the answer to the last request.
    pub fn answer(&mut self, reply: V::Reply<'static>) {
        self.pending = Pending::Reply(reply);
    }

    /// The output, once [`Self::resume`] returned `None`.
    pub fn output(&mut self) -> F::Output {
        self.output.take().expect("coroutine still running")
    }

    /// The read buffers.
    pub fn buffers(&mut self) -> &mut B {
        &mut self.buffers
    }
}

/// The means to answer the request [`Pump::step`] returned with it:
/// read into [`Self::spare`] then [`Self::filled`], or [`Self::reply`].
pub struct Answer<'p, V: Vocab, B> {
    buffers: &'p mut B,
    pending: &'p mut Pending<V>,
}

impl<V: Vocab, B: HostBuffers> Answer<'_, V, B> {
    /// The free space to read `handle`'s bytes into.
    pub fn spare(&mut self, handle: Handle) -> &mut [u8] {
        self.buffers.spare(handle)
    }

    /// Records `n` bytes read, the answer to `handle`'s read.
    pub fn filled(self, handle: Handle, n: usize)
    where
        V: Yields<NetRead>,
    {
        self.buffers.filled(handle, n);
        *self.pending = Pending::Read(handle, read_reply::<V>);
    }

    /// Records the answer.
    pub fn reply(self, reply: V::Reply<'static>) {
        *self.pending = Pending::Reply(reply);
    }

    /// The read buffers.
    pub fn buffers(&mut self) -> &mut B {
        self.buffers
    }
}

/// Generates an application's vocabulary.
///
/// Each entry names a request kind. A bare entry is yielded to the host,
/// which answers it in its match. An entry followed by `=> path` is
/// lowered: asking it runs the coroutine at `path` (called with the
/// vocabulary token and the request), whose own requests go through the
/// same vocabulary; the host never sees it. An entry written
/// `Name(group path)` embeds a whole group of yielded requests, `path`
/// being the group's macro (such as [`net_group!`](crate::net_group)):
/// the host receives the group's own sum in one variant, and can hand it
/// to a host shared by every application.
///
/// Entries take attributes, `#[cfg]` included. With every entry gated
/// out the vocabulary is empty, and so is the host's match.
///
/// ```rust,ignore
/// vocab! {
///     App, AppYield, AppReply {
///         #[cfg(feature = "smtp")]
///         Net(group io_smtp::net_group),
///         Exec(ProcessExec),
///         Http(HttpSend) => http_send_over_net,
///     }
/// }
/// ```
#[macro_export]
macro_rules! vocab {
    ($name:ident, $y:ident, $r:ident { $($body:tt)* }) => {
        $crate::vocab!(@munch $name, $y, $r, [], [], [], $($body)*);
    };
    (@munch $name:ident, $y:ident, $r:ident, [$($yd:tt)*], [$($ld:tt)*], [$($gd:tt)*],
        $(#[$m:meta])* $v:ident(group $($g:ident)::+) $(, $($rest:tt)*)?) => {
        $crate::vocab!(@munch $name, $y, $r, [$($yd)*], [$($ld)*],
            [$($gd)* ([$(#[$m])*] $v [$($g)::+])], $($($rest)*)?);
    };
    (@munch $name:ident, $y:ident, $r:ident, [$($yd:tt)*], [$($ld:tt)*], [$($gd:tt)*],
        $(#[$m:meta])* $v:ident($q:ty) => $f:path $(, $($rest:tt)*)?) => {
        $crate::vocab!(@munch $name, $y, $r, [$($yd)*],
            [$($ld)* ([$(#[$m])*] $v ($q) $f)], [$($gd)*], $($($rest)*)?);
    };
    (@munch $name:ident, $y:ident, $r:ident, [$($yd:tt)*], [$($ld:tt)*], [$($gd:tt)*],
        $(#[$m:meta])* $v:ident($q:ty) $(, $($rest:tt)*)?) => {
        $crate::vocab!(@munch $name, $y, $r, [$($yd)* ([$(#[$m])*] $v ($q))],
            [$($ld)*], [$($gd)*], $($($rest)*)?);
    };
    (@munch $name:ident, $y:ident, $r:ident,
        [$(([$(#[$ym:meta])*] $yv:ident ($yq:ty)))*],
        [$(([$(#[$lm:meta])*] $lv:ident ($lq:ty) $lf:path))*],
        [$(([$(#[$gm:meta])*] $gv:ident [$($g:ident)::+]))*], ) => {
        /// A vocabulary generated by `vocab!`.
        pub struct $name;

        /// Every request the host answers.
        #[allow(missing_docs)]
        pub enum $y<'a> {
            $($(#[$ym])* $yv(<$yq as $crate::coroutine::Request>::Ask<'a>),)*
            $($(#[$gm])* $gv($($g)::+!(@yield 'a)),)*
            #[doc(hidden)]
            __Never(::core::convert::Infallible, ::core::marker::PhantomData<&'a ()>),
        }

        /// Every reply of the host.
        #[allow(missing_docs)]
        pub enum $r<'a> {
            $($(#[$ym])* $yv(<$yq as $crate::coroutine::Request>::Reply<'a>),)*
            $($(#[$gm])* $gv($($g)::+!(@reply 'a)),)*
            #[doc(hidden)]
            __Never(::core::convert::Infallible, ::core::marker::PhantomData<&'a ()>),
        }

        impl $crate::coroutine::Vocab for $name {
            type Yield<'a> = $y<'a>;
            type Reply<'a> = $r<'a>;
        }

        $(
            $(#[$ym])*
            impl $crate::coroutine::Yields<$yq> for $name {
                fn wrap<'a>(
                    ask: <$yq as $crate::coroutine::Request>::Ask<'a>,
                ) -> <$name as $crate::coroutine::Vocab>::Yield<'a> {
                    $y::$yv(ask)
                }

                #[allow(unreachable_patterns)]
                fn unwrap<'a>(
                    reply: <$name as $crate::coroutine::Vocab>::Reply<'a>,
                ) -> Option<<$yq as $crate::coroutine::Request>::Reply<'a>> {
                    match reply {
                        $r::$yv(reply) => Some(reply),
                        _ => None,
                    }
                }

                fn reply<'a>(
                    reply: <$yq as $crate::coroutine::Request>::Reply<'a>,
                ) -> <$name as $crate::coroutine::Vocab>::Reply<'a> {
                    $r::$yv(reply)
                }
            }

            $crate::vocab!(@handles [$(#[$ym])*] $name, $yq);
        )*

        $(
            $(#[$lm])*
            impl $crate::coroutine::Handles<$lq> for $name {
                type Asked<'a, F, T> = ::core::pin::Pin<
                    $crate::coroutine::Box<dyn ::core::future::Future<Output = T> + Send + 'a>,
                >
                where
                    F: for<'r> FnOnce(<$lq as $crate::coroutine::Request>::Reply<'r>) -> T
                        + Send
                        + 'a,
                    T: Send + 'a;

                fn ask<'a, F, T>(
                    io: $crate::coroutine::Io<Self>,
                    ask: <$lq as $crate::coroutine::Request>::Ask<'a>,
                    then: F,
                ) -> Self::Asked<'a, F, T>
                where
                    F: for<'r> FnOnce(<$lq as $crate::coroutine::Request>::Reply<'r>) -> T
                        + Send
                        + 'a,
                    T: Send + 'a,
                {
                    $crate::coroutine::Box::pin(async move { then($lf(io, ask).await) })
                }
            }
        )*

        $(
            $($g)::+!(@embed [$(#[$gm])*] $name, $y, $r, $gv);
        )*
    };
    (@handles [$(#[$m:meta])*] $name:ident, $q:ty) => {
        $(#[$m])*
        impl $crate::coroutine::Handles<$q> for $name {
            type Asked<'a, F, T> = $crate::coroutine::Ask<'a, Self, $q, F>
            where
                F: for<'r> FnOnce(<$q as $crate::coroutine::Request>::Reply<'r>) -> T + Send + 'a,
                T: Send + 'a;

            fn ask<'a, F, T>(
                _: $crate::coroutine::Io<Self>,
                ask: <$q as $crate::coroutine::Request>::Ask<'a>,
                then: F,
            ) -> Self::Asked<'a, F, T>
            where
                F: for<'r> FnOnce(<$q as $crate::coroutine::Request>::Reply<'r>) -> T + Send + 'a,
                T: Send + 'a,
            {
                $crate::coroutine::Ask::new(ask, then)
            }
        }
    };
    (@embed $group:ty, [$($q:ty),* $(,)?], $attrs:tt $name:ident, $y:ident, $r:ident, $v:ident) => {
        $(
            $crate::vocab!(@embed_one $group, $q, $attrs $name, $y, $r, $v);
        )*
    };
    (@embed_one $group:ty, $q:ty, [$(#[$m:meta])*] $name:ident, $y:ident, $r:ident, $v:ident) => {
        $(#[$m])*
        impl $crate::coroutine::Yields<$q> for $name {
            fn wrap<'a>(
                ask: <$q as $crate::coroutine::Request>::Ask<'a>,
            ) -> <$name as $crate::coroutine::Vocab>::Yield<'a> {
                $y::$v(<$group as $crate::coroutine::Yields<$q>>::wrap(ask))
            }

            #[allow(unreachable_patterns)]
            fn unwrap<'a>(
                reply: <$name as $crate::coroutine::Vocab>::Reply<'a>,
            ) -> Option<<$q as $crate::coroutine::Request>::Reply<'a>> {
                match reply {
                    $r::$v(reply) => <$group as $crate::coroutine::Yields<$q>>::unwrap(reply),
                    _ => None,
                }
            }

            fn reply<'a>(
                reply: <$q as $crate::coroutine::Request>::Reply<'a>,
            ) -> <$name as $crate::coroutine::Vocab>::Reply<'a> {
                $r::$v(<$group as $crate::coroutine::Yields<$q>>::reply(reply))
            }
        }

        $crate::vocab!(@handles [$(#[$m])*] $name, $q);
    };
}

/// Declares a capability trait gated by `cfg`: with the cfg on, the
/// trait requires its bounds and every type meeting them has it; with
/// the cfg off, every type has it. A coroutine whose requests depend on
/// cargo features bounds its vocabulary by such traits, a `#[cfg]` on a
/// `where` predicate being unstable.
///
/// ```rust,ignore
/// capability! {
///     #[cfg(feature = "smtp")]
///     trait SmtpSendIo: SmtpSessionIo + Yields<ProcessExec>
/// }
/// ```
#[macro_export]
macro_rules! capability {
    ($(#[doc = $doc:expr])* #[cfg($c:meta)] $vis:vis trait $name:ident: $($bound:tt)+) => {
        $(#[doc = $doc])*
        #[cfg($c)]
        $vis trait $name: $($bound)+ {}

        #[cfg($c)]
        impl<V: $($bound)+> $name for V {}

        $(#[doc = $doc])*
        #[cfg(not($c))]
        $vis trait $name {}

        #[cfg(not($c))]
        impl<V> $name for V {}
    };
}

vocab! {
    Net, NetYield, NetReply {
        Read(NetRead),
        Write(NetWrite),
        Connect(NetConnect),
        TlsUpgrade(NetTlsUpgrade),
        Close(NetClose),
    }
}

/// The [`Net`] group, embedded in a vocabulary by an entry written
/// `Net(group io_smtp::net_group)`.
#[macro_export]
macro_rules! net_group {
    (@yield $a:lifetime) => { $crate::coroutine::NetYield<$a> };
    (@reply $a:lifetime) => { $crate::coroutine::NetReply<$a> };
    (@embed $($args:tt)*) => {
        $crate::vocab!(@embed $crate::coroutine::Net, [
            $crate::coroutine::NetRead,
            $crate::coroutine::NetWrite,
            $crate::coroutine::NetConnect,
            $crate::coroutine::NetTlsUpgrade,
            $crate::coroutine::NetClose,
        ], $($args)*);
    };
}

vocab! {
    Smtp, SmtpYield, SmtpReply {
        Read(NetRead),
        Write(NetWrite),
        Connect(NetConnect),
        TlsUpgrade(NetTlsUpgrade),
    }
}
