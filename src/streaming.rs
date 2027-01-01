//! Streaming sign and verify APIs over [`std::io::Read`] / [`std::io::Write`].
//!
//! The low-level [`Input::from_reader`] / [`Output::to_writer`] plumbing in
//! [`crate::ops`] accepts arbitrary readers and writers. This module layers
//! the operation- level streaming surface on top of it:
//!
//! - [`StreamConfig`] — typed builder for buffering and progress hooks.
//! - [`StreamVerifier`] — builder for streaming inline and detached
//!   verification, including typed [`VerifyFlags`] configuration.
//! - [`crate::Signer::from_reader`] / [`crate::Signer::build_to_writer`] — streaming
//!   signing with the existing [`Signer`](crate::Signer) options.
//! - [`StreamOutcome`] and [`StreamStats`] — the operation result, the
//!   caller's reclaimed writer, byte counters, and librnp's discard request.
//!
//! ## Buffering
//!
//! By default no extra buffering is added: librnp calls the reader and writer
//! directly with its own stream chunk sizes. [`StreamConfig::buffer_size`]
//! wraps the reader in a [`std::io::BufReader`] and the writer in a
//! [`std::io::BufWriter`] with the requested capacity, which reduces syscalls
//! for unbuffered sinks such as files. A buffered writer is flushed by
//! librnp's closer on success; when an operation fails and requests discard,
//! buffered bytes are dropped without being flushed. A buffered reader may
//! read ahead, so [`StreamStats::bytes_read`] then reflects bytes pulled from
//! the underlying reader rather than bytes consumed by the parser.
//!
//! ## Errors
//!
//! A failing reader, writer, flush, or progress callback aborts the
//! operation. When the failure is an [`std::io::Error`], the outcome's
//! [`StreamOutcome::result`] is `Err(Error::Io { .. })` carrying the original
//! error. The caller's writer is always returned in
//! [`StreamOutcome::writer`], even on failure, and
//! [`StreamOutcome::discarded`] records whether librnp asked for the written
//! bytes to be discarded (generic writers cannot delete data themselves).
//! Panics in a reader, writer, or progress callback are re-raised on the
//! Rust side once the stream is reclaimed, matching the policy documented in
//! `ops::io::stream`.
//!
//! ## Progress
//!
//! [`StreamConfig::progress`] installs a callback invoked after every
//! successful read chunk (non-zero bytes) and every successful write chunk,
//! with cumulative counters. Counter updates are monotonic; the callback runs
//! on the thread driving the operation (the current Tokio blocking-region
//! thread when an async wrapper is used). The final counters are also
//! returned in [`StreamOutcome::stats`].
//!
//! Progress is reported for the operation's metered streams: readers passed
//! to [`Signer::from_reader`](crate::Signer::from_reader),
//! [`StreamVerifier::inline`] / [`StreamVerifier::detached`], and the async
//! streaming entry points, plus the output writer. A message supplied to
//! [`Signer::new`](crate::Signer::new) as an in-memory slice or as a
//! caller-built [`Input`] is not wrapped by the streaming layer, so
//! `bytes_read` remains zero for it (its bytes are copied into librnp
//! directly); in detached verification the small signature blob is likewise
//! copied rather than metered.

use crate::context::Context;
use crate::error::{Error, Result};
use crate::ops::io::stream::downcast_any_write;
use crate::ops::{Input, MessageSource, Output};
use crate::verify::{VerifyFlags, VerifyOp, VerifyResult};
use std::cell::RefCell;
use std::fmt;
use std::io::{BufReader, BufWriter, Read, Write};
use std::rc::Rc;

/// Cumulative byte counters for a streaming sign or verify operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamStats {
    /// Bytes pulled from the operation's input reader(s).
    ///
    /// With buffering enabled this counts bytes read from the underlying
    /// reader, which may run ahead of the bytes consumed by the parser.
    pub bytes_read: u64,
    /// Bytes accepted by the operation's output writer.
    ///
    /// With buffering enabled this counts bytes accepted into the writer
    /// buffer; the buffer is flushed when the operation succeeds.
    pub bytes_written: u64,
}

/// Typed configuration for a streaming sign or verify operation.
///
/// Built with [`StreamConfig::new`] and chained setters. The default adds no
/// buffering and no progress callback.
///
/// ```
/// # use rnp::StreamConfig;
/// let config = StreamConfig::new()
///     .buffer_size(64 * 1024)
///     .progress(|stats| {
///         let _ = (stats.bytes_read, stats.bytes_written);
///     });
/// ```
#[derive(Default)]
pub struct StreamConfig {
    buffer_size: Option<usize>,
    progress: Option<Box<dyn FnMut(StreamStats)>>,
}

impl StreamConfig {
    /// Create a configuration with no extra buffering and no progress
    /// callback.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wrap the reader and writer in [`BufReader`] / [`BufWriter`] with this
    /// capacity in bytes. `0` disables buffering, matching the default.
    ///
    /// Buffering is useful for unbuffered sinks such as files; it does not
    /// change the operation's error or discard semantics.
    pub fn buffer_size(mut self, bytes: usize) -> Self {
        self.buffer_size = (bytes > 0).then_some(bytes);
        self
    }

    /// Install a progress callback called after every successful non-empty
    /// read chunk and write chunk with the cumulative [`StreamStats`].
    ///
    /// The callback runs synchronously on the thread driving the operation;
    /// it must not call back into the same operation or panic, and it must
    /// own or share (`'static`) the state it mutates, for example via an
    /// `Arc<AtomicU64>` or channel. Installing it again replaces the
    /// previous callback.
    pub fn progress(mut self, callback: impl FnMut(StreamStats) + 'static) -> Self {
        self.progress = Some(Box::new(callback));
        self
    }
}

impl fmt::Debug for StreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamConfig")
            .field("buffer_size", &self.buffer_size)
            .field("progress", &self.progress.is_some())
            .finish()
    }
}

/// Outcome of a streaming sign or verify operation.
///
/// The caller's writer is returned even when the operation fails so the sink
/// can be reused or its partial contents discarded.
pub struct StreamOutcome<T, W> {
    /// The operation result. A failed reader, writer, or flush surfaces as
    /// `Err(Error::Io { .. })` carrying the original [`std::io::Error`].
    pub result: Result<T>,
    /// The writer passed to the operation, closed and flushed on success or
    /// left unflushed when discarded.
    pub writer: W,
    /// Cumulative byte counters at completion.
    pub stats: StreamStats,
    /// `true` when librnp closed the output with a discard request, i.e. the
    /// operation failed and the written bytes should not be kept.
    pub discarded: bool,
}

impl<T, W> StreamOutcome<T, W> {
    pub(crate) fn new(result: Result<T>, writer: W, stats: StreamStats, discarded: bool) -> Self {
        StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        }
    }
}

impl<T, W> fmt::Debug for StreamOutcome<T, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let result = match &self.result {
            Ok(_) => "Ok(..)".to_string(),
            Err(err) => format!("Err({err:?})"),
        };
        f.debug_struct("StreamOutcome")
            .field("result", &result)
            .field("writer", &"<writer>")
            .field("stats", &self.stats)
            .field("discarded", &self.discarded)
            .finish()
    }
}

/// Builder for streaming verification.
///
/// Construct with [`StreamVerifier::inline`] (reader in, plaintext writer
/// out) or [`StreamVerifier::detached`] (message reader plus detached
/// signature bytes). Optionally configure [`VerifyFlags`] with
/// [`StreamVerifier::flags`], then call [`StreamVerifier::execute`].
///
/// ```
/// # use std::io::Cursor;
/// # use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, Signer, StreamConfig, StreamVerifier, VerifyFlags};
/// # let ctx = Context::new().unwrap();
/// # let key = KeyBuilder::new(Algorithm::Rsa).bits(2048)
/// #     .userid("alice <a@example.com>").hash(Hash::Sha256)
/// #     .add_usage(KeyUsage::Sign).build(&ctx).unwrap();
/// # let signed = Signer::new(&ctx, b"hello", Mode::Inline)
/// #     .add_signer(&key).build_to_memory().unwrap();
/// let outcome = StreamVerifier::inline(
///     &ctx,
///     Cursor::new(signed),
///     Cursor::new(Vec::new()),
///     StreamConfig::new().buffer_size(64 * 1024),
/// )?
/// .flags(VerifyFlags::REQUIRE_ALL_SIGS)
/// .execute();
///
/// let result = outcome.result?;
/// assert!(result.any_valid()?);
/// assert_eq!(outcome.writer.into_inner(), b"hello");
/// # Ok::<(), rnp::Error>(())
/// ```
pub struct StreamVerifier<'ctx, W: 'static> {
    op: VerifyOp<'ctx>,
    session: StreamSession,
    flags: Option<VerifyFlags>,
    recover: fn(Option<Output>) -> (W, Reclaimed),
}

impl<'ctx, W: Write + 'static> StreamVerifier<'ctx, W> {
    /// Begin inline verification over `reader`, writing the embedded
    /// plaintext to `writer`.
    ///
    /// The reader is consumed lazily while the operation executes; the
    /// writer is closed and returned in the [`StreamOutcome`] by
    /// [`StreamVerifier::execute`].
    pub fn inline<R: Read + 'static>(
        ctx: &'ctx Context,
        reader: R,
        writer: W,
        config: StreamConfig,
    ) -> Result<Self> {
        Self::inline_recover(ctx, reader, writer, config).map_err(|(err, _)| err)
    }

    pub(crate) fn inline_recover<R: Read + 'static>(
        ctx: &'ctx Context,
        reader: R,
        writer: W,
        config: StreamConfig,
    ) -> std::result::Result<Self, (Error, W)> {
        let session = StreamSession::new(config);
        let input = match session.input(reader) {
            Ok(input) => input,
            Err(err) => return Err((err, writer)),
        };
        let output = session.output(writer)?;
        let op = match VerifyOp::create_inline_recover(ctx, input, output) {
            Ok(op) => op,
            Err((err, _input, output)) => {
                let (writer, _) = reclaim_writer::<W>(output);
                return Err((err, writer));
            }
        };
        Ok(StreamVerifier {
            op,
            session,
            flags: None,
            recover: recover_writer::<W>,
        })
    }
}

impl<'ctx> StreamVerifier<'ctx, ()> {
    /// Begin detached verification. `message` is read lazily from `reader`;
    /// `signature` is anything [`MessageSource`] accepts (typically a
    /// `&[u8]` detached signature, or an [`Input`]).
    ///
    /// Detached verification produces no plaintext output, so the outcome's
    /// writer is `()`. Message bytes flow through the metered reader;
    /// signature bytes are copied into librnp memory and are not counted in
    /// [`StreamStats::bytes_read`].
    pub fn detached<'s, R, S>(
        ctx: &'ctx Context,
        message: R,
        signature: S,
        config: StreamConfig,
    ) -> Result<Self>
    where
        R: Read + 'static,
        S: Into<MessageSource<'s>>,
    {
        let session = StreamSession::new(config);
        let input = session.input(message)?;
        let op = VerifyOp::detached(ctx, input, signature)?;
        Ok(StreamVerifier {
            op,
            session,
            flags: None,
            recover: recover_none,
        })
    }
}

impl<'ctx, W: 'static> StreamVerifier<'ctx, W> {
    /// Set verification flags on the operation.
    ///
    /// Flags are applied when [`StreamVerifier::execute`] runs. Invalid flags
    /// produce an error in [`StreamOutcome::result`] while still returning
    /// the caller's writer.
    pub fn flags(mut self, flags: VerifyFlags) -> Self {
        self.flags = Some(flags);
        self
    }

    /// Execute the verification, returning the result, the reclaimed writer,
    /// and the stream counters/discard status.
    ///
    /// The writer is flushed when verification succeeds. On failure it is
    /// returned unflushed with [`StreamOutcome::discarded`] reflecting
    /// librnp's discard request, and stream I/O errors surface as
    /// `Error::Io` carrying the original [`std::io::Error`].
    pub fn execute(self) -> StreamOutcome<VerifyResult<'ctx>, W> {
        let StreamVerifier {
            mut op,
            session,
            flags,
            recover,
        } = self;

        let (result, output) = match flags {
            Some(flags) => match op.set_flags(flags) {
                Ok(()) => op.execute_keep_output(),
                Err(err) => {
                    let output = op.take_output();
                    drop(op);
                    (Err(err), output)
                }
            },
            None => op.execute_keep_output(),
        };
        let (result, output) = match result {
            Ok(mut result) => {
                let output = result.take_output();
                (Ok(result), output)
            }
            Err(err) => (Err(err), output),
        };

        let (writer, reclaimed) = recover(output);
        let stats = session.stats();
        let Reclaimed {
            discarded,
            io_error,
        } = reclaimed;
        let result = match result {
            Ok(value) => match io_error {
                Some(io) => Err(Error::from(io)),
                None => Ok(value),
            },
            Err(err) => {
                if matches!(err, Error::Io { .. }) {
                    Err(err)
                } else {
                    match io_error {
                        Some(io) => Err(Error::from(io)),
                        None => Err(err),
                    }
                }
            }
        };
        StreamOutcome::new(result, writer, stats, discarded)
    }
}

/// Deferred stream outcomes of a reclaimed writer.
pub(crate) struct Reclaimed {
    pub(crate) discarded: bool,
    pub(crate) io_error: Option<std::io::Error>,
}

/// Per-operation stream plumbing shared by the sync and async surfaces:
/// progress counters plus optional buffering, applied when the operation's
/// `Input` / `Output` handles are created.
pub(crate) struct StreamSession {
    meter: ProgressMeter,
    buffer_size: Option<usize>,
}

impl StreamSession {
    pub(crate) fn new(config: StreamConfig) -> Self {
        let StreamConfig {
            buffer_size,
            progress,
        } = config;
        StreamSession {
            meter: ProgressMeter::new(progress),
            buffer_size,
        }
    }

    /// Wrap `reader` in a metered (and optionally buffered) [`Input`].
    pub(crate) fn input<R: Read + 'static>(&self, reader: R) -> Result<Input> {
        match self.buffer_size {
            Some(size) => Input::from_reader(MeteredReader {
                inner: BufReader::with_capacity(size, reader),
                meter: self.meter.clone(),
            }),
            None => Input::from_reader(MeteredReader {
                inner: reader,
                meter: self.meter.clone(),
            }),
        }
    }

    /// Wrap `writer` in a metered (and optionally buffered) [`Output`].
    /// Returns the writer back if the output handle cannot be created.
    pub(crate) fn output<W: Write + 'static>(
        &self,
        writer: W,
    ) -> std::result::Result<Output, (Error, W)> {
        let metered = MeteredWriter {
            inner: BufferingWriter::new(writer, self.buffer_size),
            meter: self.meter.clone(),
        };
        match Output::to_any_writer(Box::new(metered)) {
            Ok(output) => Ok(output),
            Err((err, boxed)) => match downcast_any_write::<MeteredWriter<W>>(boxed) {
                Ok(metered) => Err((err, metered.into_inner())),
                Err(_) => unreachable!("output stores the metered writer created above"),
            },
        }
    }

    pub(crate) fn stats(&self) -> StreamStats {
        self.meter.stats()
    }
}

/// Reclaim a streaming writer from its [`Output`], returning the original
/// concrete writer plus the deferred discard/error outcomes.
pub(crate) fn reclaim_writer<W: Write + 'static>(output: Output) -> (W, Reclaimed) {
    let recovered = output
        .into_typed_writer::<MeteredWriter<W>>()
        .expect("streaming output is writer-backed")
        .expect("streaming output stores the metered writer wrapper");
    let writer = recovered.writer.into_inner();
    (
        writer,
        Reclaimed {
            discarded: recovered.discarded,
            io_error: recovered.io_error,
        },
    )
}

fn recover_writer<W: Write + 'static>(output: Option<Output>) -> (W, Reclaimed) {
    let output = output.expect("streaming verification owns its output stream");
    reclaim_writer(output)
}

fn recover_none(output: Option<Output>) -> ((), Reclaimed) {
    // Detached verification uses a null output; dropping it closes nothing.
    drop(output);
    (
        (),
        Reclaimed {
            discarded: false,
            io_error: None,
        },
    )
}

/// Shared progress counters and callback.
#[derive(Clone)]
struct ProgressMeter(Rc<RefCell<MeterState>>);

struct MeterState {
    stats: StreamStats,
    progress: Option<Box<dyn FnMut(StreamStats)>>,
}

impl ProgressMeter {
    fn new(progress: Option<Box<dyn FnMut(StreamStats)>>) -> Self {
        ProgressMeter(Rc::new(RefCell::new(MeterState {
            stats: StreamStats::default(),
            progress,
        })))
    }

    fn add_read(&self, bytes: usize) {
        self.record(|stats| stats.bytes_read += bytes as u64);
    }

    fn add_written(&self, bytes: usize) {
        self.record(|stats| stats.bytes_written += bytes as u64);
    }

    fn record(&self, update: impl FnOnce(&mut StreamStats)) {
        let mut state = self.0.borrow_mut();
        update(&mut state.stats);
        let snapshot = state.stats;
        if let Some(progress) = state.progress.as_mut() {
            progress(snapshot);
        }
    }

    fn stats(&self) -> StreamStats {
        self.0.borrow().stats
    }
}

struct MeteredReader<R: Read> {
    inner: R,
    meter: ProgressMeter,
}

impl<R: Read> Read for MeteredReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.meter.add_read(n);
        }
        Ok(n)
    }
}

enum BufferingWriter<W: Write> {
    Direct(W),
    Buffered(BufWriter<W>),
}

impl<W: Write> BufferingWriter<W> {
    fn new(writer: W, buffer_size: Option<usize>) -> Self {
        match buffer_size {
            Some(size) => BufferingWriter::Buffered(BufWriter::with_capacity(size, writer)),
            None => BufferingWriter::Direct(writer),
        }
    }

    fn into_inner(self) -> W {
        match self {
            BufferingWriter::Direct(writer) => writer,
            BufferingWriter::Buffered(writer) => {
                // The closer flushed on success; on failure/discard the buffered
                // bytes are intentionally dropped without touching the sink.
                let (inner, _buffered) = writer.into_parts();
                inner
            }
        }
    }
}

impl<W: Write> Write for BufferingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            BufferingWriter::Direct(writer) => writer.write(buf),
            BufferingWriter::Buffered(writer) => writer.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            BufferingWriter::Direct(writer) => writer.flush(),
            BufferingWriter::Buffered(writer) => writer.flush(),
        }
    }
}

struct MeteredWriter<W: Write> {
    inner: BufferingWriter<W>,
    meter: ProgressMeter,
}

impl<W: Write> Write for MeteredWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.meter.add_written(n);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Write> MeteredWriter<W> {
    fn into_inner(self) -> W {
        self.inner.into_inner()
    }
}
