//! Tokio async wrappers for sign, verify, and streaming operations.
//!
//! Every helper here is feature-gated on `tokio` and wraps a real librnp
//! operation; none of the synchronous work is simulated. librnp handles are
//! thread-affine (`!Send` / `!Sync`), and all wrappers borrow [`Context`] /
//! [`Key`], so the returned futures are `!Send` and cannot be passed to
//! [`tokio::spawn`]. They are meant to be awaited by the task
//! that owns the context.
//!
//! ## Runtime behaviour
//!
//! - On a **multi-thread** Tokio runtime, each wrapper runs the synchronous
//!   librnp call inside [`tokio::task::block_in_place`].
//!   Other worker threads continue to make progress while librnp reads,
//!   writes, signs, or verifies.
//! - On a **current-thread** runtime (or outside a Tokio runtime), the
//!   buffer-based wrappers run librnp inline and therefore block that thread
//!   until the operation finishes.
//! - The async streaming wrappers ([`sign_stream`], [`verify_stream`],
//!   [`verify_detached_stream`], and the `AsyncRead`/`AsyncWrite`-backed
//!   builder methods) bridge [`AsyncRead`] / [`AsyncWrite`] into librnp's
//!   synchronous callbacks by polling them from the blocking region. They
//!   require the multi-thread runtime and return an `Error::Io` whose kind is
//!   [`std::io::ErrorKind::Unsupported`] when called from a current-thread
//!   runtime or outside Tokio.
//!
//! ## Buffering, errors, and progress
//!
//! The streaming wrappers share [`StreamConfig`], [`StreamOutcome`], and
//! [`StreamStats`] with the synchronous streaming API: the caller's writer is
//! always returned, stream I/O failures surface as `Error::Io` with the
//! original [`std::io::Error`], and progress callbacks run on the blocking
//! region's thread with cumulative counters.
//!
//! ## Example
//!
//! ```no_run
//! # use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage};
//! # async fn demo() -> Result<(), rnp::Error> {
//! let ctx = Context::new()?;
//! let key = KeyBuilder::new(Algorithm::Rsa)
//!     .bits(2048)
//!     .userid("alice <alice@example.com>")
//!     .hash(Hash::Sha256)
//!     .add_usage(KeyUsage::Sign)
//!     .build(&ctx)?;
//!
//! let signed = rnp::tokio::sign(&ctx, b"hello", &key).await?;
//! let result = rnp::tokio::verify(&ctx, &signed).await?;
//! assert!(result.any_valid()?);
//! # Ok(())
//! # }
//! ```
//!
//! Streaming over async readers and writers:
//!
//! ```no_run
//! # use std::io::Cursor;
//! # use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, StreamConfig, VerifyFlags};
//! # async fn demo() -> Result<(), rnp::Error> {
//! # let ctx = Context::new()?;
//! # let key = KeyBuilder::new(Algorithm::Rsa)
//! #     .bits(2048)
//! #     .userid("alice <alice@example.com>")
//! #     .hash(Hash::Sha256)
//! #     .add_usage(KeyUsage::Sign)
//! #     .build(&ctx)?;
//! let outcome = rnp::tokio::sign_stream(
//!     &ctx,
//!     &key,
//!     Cursor::new(b"hello".to_vec()),
//!     Vec::new(),
//!     Mode::Inline,
//!     StreamConfig::new().buffer_size(64 * 1024),
//! )
//! .await;
//! outcome.result?;
//!
//! let verified = rnp::tokio::verify_stream(
//!     &ctx,
//!     Cursor::new(outcome.writer),
//!     Vec::new(),
//!     VerifyFlags::default(),
//!     StreamConfig::new(),
//! )
//! .await;
//! let result = verified.result?;
//! assert!(result.any_valid()?);
//! assert_eq!(verified.writer, b"hello");
//! # Ok(())
//! # }
//! ```

use ::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use ::tokio::runtime::{Handle, RuntimeFlavor};
use std::io::{self, Read, Write};

use crate::context::Context;
use crate::error::{Error, Result};
use crate::key::Key;
use crate::ops::Output;
use crate::signature::{Mode, Signer};
use crate::streaming::{StreamConfig, StreamOutcome, StreamSession, StreamStats, StreamVerifier};
use crate::verify::{VerifyFlags, VerifyOp, VerifyResult};

// ---------------------------------------------------------------------------
// Synchronous/async bridging
// ---------------------------------------------------------------------------

/// Run a synchronous librnp call from an async context. Multi-thread runtimes
/// hand the worker's core to another thread first; other contexts run inline.
fn run_blocking<T>(f: impl FnOnce() -> T) -> T {
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            ::tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

fn unsupported_async_stream() -> Error {
    Error::Io {
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "async streaming requires the Tokio multi-thread runtime",
        ),
    }
}

fn multi_thread_handle() -> Result<Handle> {
    let handle = Handle::try_current().map_err(|_| unsupported_async_stream())?;
    if handle.runtime_flavor() != RuntimeFlavor::MultiThread {
        return Err(unsupported_async_stream());
    }
    Ok(handle)
}

/// Adapts a [`tokio::io::AsyncRead`] to [`std::io::Read`] for librnp's
/// callback source. Each read is driven to completion on the captured runtime
/// handle; this is only valid from inside a `block_in_place` region (or a
/// blocking pool thread) where re-entering the runtime is allowed.
struct AsyncReadBridge<R> {
    inner: R,
    handle: Handle,
}

impl<R> AsyncReadBridge<R> {
    fn new(inner: R, handle: Handle) -> Self {
        AsyncReadBridge { inner, handle }
    }
}

impl<R: AsyncRead + Unpin> Read for AsyncReadBridge<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Self { inner, handle } = self;
        handle.block_on(inner.read(buf))
    }
}

/// Adapts a [`tokio::io::AsyncWrite`] to [`std::io::Write`]. See
/// [`AsyncReadBridge`] for the execution-context requirement.
struct AsyncWriteBridge<W> {
    inner: W,
    handle: Handle,
}

impl<W> AsyncWriteBridge<W> {
    fn new(inner: W, handle: Handle) -> Self {
        AsyncWriteBridge { inner, handle }
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: AsyncWrite + Unpin> Write for AsyncWriteBridge<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Self { inner, handle } = self;
        handle.block_on(inner.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        let Self { inner, handle } = self;
        handle.block_on(inner.flush())
    }
}

// ---------------------------------------------------------------------------
// Free-function async wrappers
// ---------------------------------------------------------------------------

/// Async counterpart of [`crate::sign`]: sign `message` inline with
/// `signing_key`.
///
/// See the [module docs](self) for runtime behaviour. The future borrows
/// `ctx` and `signing_key` and is not `Send`.
pub async fn sign(ctx: &Context, message: &[u8], signing_key: &Key<'_>) -> Result<Vec<u8>> {
    run_blocking(|| crate::sign(ctx, message, signing_key))
}

/// Async counterpart of [`crate::sign_detached`].
pub async fn sign_detached(
    ctx: &Context,
    message: &[u8],
    signing_key: &Key<'_>,
) -> Result<Vec<u8>> {
    run_blocking(|| crate::sign_detached(ctx, message, signing_key))
}

/// Async counterpart of [`crate::sign_cleartext`].
pub async fn sign_cleartext(
    ctx: &Context,
    message: &[u8],
    signing_key: &Key<'_>,
) -> Result<Vec<u8>> {
    run_blocking(|| crate::sign_cleartext(ctx, message, signing_key))
}

/// Async counterpart of [`crate::verify()`]: verify an inline-signed message.
pub async fn verify<'ctx>(ctx: &'ctx Context, signed_message: &[u8]) -> Result<VerifyResult<'ctx>> {
    run_blocking(|| crate::verify(ctx, signed_message))
}

/// Async counterpart of [`crate::verify_detached()`]: verify a detached
/// signature against a message.
pub async fn verify_detached<'ctx>(
    ctx: &'ctx Context,
    message: &[u8],
    signature: &[u8],
) -> Result<VerifyResult<'ctx>> {
    run_blocking(|| crate::verify_detached(ctx, message, signature))
}

// ---------------------------------------------------------------------------
// Builder wrappers
// ---------------------------------------------------------------------------

impl<'a, 'ctx> Signer<'a, 'ctx> {
    /// Begin signing over any [`tokio::io::AsyncRead`].
    ///
    /// Requires the multi-thread Tokio runtime at construction; the signer
    /// must then be executed through one of the async terminal methods
    /// ([`Signer::build_async`], [`Signer::build_to_memory_async`],
    /// [`Signer::build_to_writer_async`], or [`Signer::build_to_async_writer`])
    /// so the reader's async I/O is polled from a blocking region.
    pub fn from_async_reader<R>(ctx: &'ctx Context, reader: R, mode: Mode) -> Result<Self>
    where
        R: AsyncRead + Unpin + 'static,
    {
        let handle = multi_thread_handle()?;
        Signer::from_reader(ctx, AsyncReadBridge::new(reader, handle), mode)
    }

    /// Execute the signing operation, writing to an existing [`Output`].
    ///
    /// Runs inside `block_in_place` on a multi-thread runtime; on a
    /// current-thread runtime or outside Tokio it runs inline.
    pub async fn build_async(self, output: &mut Output) -> Result<()> {
        run_blocking(move || self.build(output))
    }

    /// Execute the signing operation and return the signed bytes.
    ///
    /// Useful with [`Signer::from_async_reader`] and with
    /// [`Signer::build_to_async_writer`]'s streaming counterparts; see
    /// [`Signer::build_to_memory`] for the synchronous form.
    pub async fn build_to_memory_async(self) -> Result<Vec<u8>> {
        run_blocking(move || self.build_to_memory())
    }

    /// Execute the signing operation into a synchronous [`std::io::Write`]
    /// under `config`.
    ///
    /// Runs inside `block_in_place` on a multi-thread runtime; on a
    /// current-thread runtime or outside Tokio it runs inline. The writer is
    /// always returned in the [`StreamOutcome`].
    pub async fn build_to_writer_async<W: Write + 'static>(
        self,
        writer: W,
        config: StreamConfig,
    ) -> StreamOutcome<(), W> {
        run_blocking(move || self.build_to_writer(writer, config))
    }

    /// Execute the signing operation into a [`tokio::io::AsyncWrite`] under
    /// `config`.
    ///
    /// Requires the multi-thread Tokio runtime; otherwise the returned
    /// outcome carries an `Error::Io` of kind
    /// [`std::io::ErrorKind::Unsupported`] and hands `writer` back
    /// untouched. On success or failure the outcome's writer is the original
    /// async writer.
    pub async fn build_to_async_writer<W>(
        self,
        writer: W,
        config: StreamConfig,
    ) -> StreamOutcome<(), W>
    where
        W: AsyncWrite + Unpin + 'static,
    {
        let handle = match multi_thread_handle() {
            Ok(handle) => handle,
            Err(err) => {
                return StreamOutcome::new(Err(err), writer, StreamStats::default(), false);
            }
        };
        ::tokio::task::block_in_place(move || {
            let bridge = AsyncWriteBridge::new(writer, handle);
            let outcome = self.build_to_writer(bridge, config);
            let StreamOutcome {
                result,
                writer,
                stats,
                discarded,
            } = outcome;
            StreamOutcome::new(result, writer.into_inner(), stats, discarded)
        })
    }
}

impl<'ctx> VerifyOp<'ctx> {
    /// Execute the verification asynchronously.
    ///
    /// Runs inside `block_in_place` on a multi-thread runtime; on a
    /// current-thread runtime or outside Tokio it runs inline.
    pub async fn execute_async(self) -> Result<VerifyResult<'ctx>> {
        run_blocking(move || self.execute())
    }
}

impl<'ctx, W: 'static> StreamVerifier<'ctx, W> {
    /// Execute a streaming verification asynchronously, returning the same
    /// [`StreamOutcome`] as the synchronous [`StreamVerifier::execute`].
    ///
    /// The verifier must have been constructed over synchronous
    /// [`std::io::Read`] / [`std::io::Write`] streams. Runs inside
    /// `block_in_place` on a multi-thread runtime; on a current-thread runtime
    /// or outside Tokio it runs inline.
    pub async fn execute_async(self) -> StreamOutcome<VerifyResult<'ctx>, W> {
        run_blocking(move || self.execute())
    }
}

// ---------------------------------------------------------------------------
// Async streaming entry points
// ---------------------------------------------------------------------------

/// Stream-sign an async reader into an async writer.
///
/// Equivalent to the synchronous
/// `Signer::from_reader(ctx, reader, mode)?.add_signer(&key).build_to_writer(writer, config)`,
/// with both streams bridged from [`AsyncRead`] / [`AsyncWrite`]. The
/// returned outcome always contains the original writer. Requires the
/// multi-thread Tokio runtime; otherwise the result is an `Error::Io` of
/// kind [`std::io::ErrorKind::Unsupported`] and the writer is returned
/// untouched.
///
/// For multiple signers or additional [`Signer`] options, use
/// [`Signer::from_async_reader`] plus [`Signer::build_to_async_writer`].
///
/// ```no_run
/// # use std::io::Cursor;
/// # use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, StreamConfig};
/// # async fn demo() -> Result<(), rnp::Error> {
/// # let ctx = Context::new()?;
/// # let key = KeyBuilder::new(Algorithm::Rsa).bits(2048).userid("alice")
/// #     .hash(Hash::Sha256).add_usage(KeyUsage::Sign).build(&ctx)?;
/// let outcome = rnp::tokio::sign_stream(
///     &ctx,
///     &key,
///     Cursor::new(b"payload".to_vec()),
///     Vec::new(),
///     Mode::Detached,
///     StreamConfig::new(),
/// )
/// .await;
/// outcome.result?;
/// let signature: Vec<u8> = outcome.writer;
/// # assert!(!signature.is_empty());
/// # Ok(())
/// # }
/// ```
pub async fn sign_stream<R, W>(
    ctx: &Context,
    signing_key: &Key<'_>,
    reader: R,
    writer: W,
    mode: Mode,
    config: StreamConfig,
) -> StreamOutcome<(), W>
where
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
{
    let handle = match multi_thread_handle() {
        Ok(handle) => handle,
        Err(err) => return StreamOutcome::new(Err(err), writer, StreamStats::default(), false),
    };
    let session = StreamSession::new(config);
    ::tokio::task::block_in_place(move || {
        let input = match session.input(AsyncReadBridge::new(reader, handle.clone())) {
            Ok(input) => input,
            Err(err) => {
                return StreamOutcome::new(Err(err), writer, StreamStats::default(), false);
            }
        };
        let writer_bridge = AsyncWriteBridge::new(writer, handle);
        let outcome = Signer::new(ctx, input, mode)
            .add_signer(signing_key)
            .build_to_writer_with_session(writer_bridge, session);
        let StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        StreamOutcome::new(result, writer.into_inner(), stats, discarded)
    })
}

/// Stream-verify an inline-signed async reader, writing plaintext to an async
/// writer.
///
/// `flags` configures librnp verification flags (use [`VerifyFlags::default`]
/// for the library defaults); the returned outcome always contains the
/// original writer. Requires the multi-thread Tokio runtime; otherwise the
/// result is an `Error::Io` of kind [`std::io::ErrorKind::Unsupported`] and
/// the writer is returned untouched.
///
/// ```no_run
/// # use std::io::Cursor;
/// # use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, StreamConfig, VerifyFlags};
/// # async fn demo() -> Result<(), rnp::Error> {
/// # let ctx = Context::new()?;
/// # let key = KeyBuilder::new(Algorithm::Rsa).bits(2048).userid("alice")
/// #     .hash(Hash::Sha256).add_usage(KeyUsage::Sign).build(&ctx)?;
/// # let signed = rnp::tokio::sign(&ctx, b"payload", &key).await?;
/// let outcome = rnp::tokio::verify_stream(
///     &ctx,
///     Cursor::new(signed),
///     Vec::new(),
///     VerifyFlags::default(),
///     StreamConfig::new(),
/// )
/// .await;
/// let result = outcome.result?;
/// assert!(result.any_valid()?);
/// assert_eq!(outcome.writer, b"payload");
/// # Ok(())
/// # }
/// ```
pub async fn verify_stream<'ctx, R, W>(
    ctx: &'ctx Context,
    reader: R,
    writer: W,
    flags: VerifyFlags,
    config: StreamConfig,
) -> StreamOutcome<VerifyResult<'ctx>, W>
where
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
{
    let handle = match multi_thread_handle() {
        Ok(handle) => handle,
        Err(err) => return StreamOutcome::new(Err(err), writer, StreamStats::default(), false),
    };
    ::tokio::task::block_in_place(move || {
        let reader_bridge = AsyncReadBridge::new(reader, handle.clone());
        let writer_bridge = AsyncWriteBridge::new(writer, handle);
        let verifier =
            match StreamVerifier::inline_recover(ctx, reader_bridge, writer_bridge, config) {
                Ok(verifier) => verifier,
                Err((err, writer_bridge)) => {
                    return StreamOutcome::new(
                        Err(err),
                        writer_bridge.into_inner(),
                        StreamStats::default(),
                        false,
                    );
                }
            };
        let outcome = verifier.flags(flags).execute();
        let StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        StreamOutcome::new(result, writer.into_inner(), stats, discarded)
    })
}

/// Stream-verify a detached signature, reading the message from an async
/// reader.
///
/// `signature` is the detached signature bytes; `flags` configures librnp
/// verification flags. Detached verification produces no plaintext, so the
/// outcome's writer is `()`. Requires the multi-thread Tokio runtime;
/// otherwise the result is an `Error::Io` of kind
/// [`std::io::ErrorKind::Unsupported`].
///
/// ```no_run
/// # use std::io::Cursor;
/// # use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, StreamConfig, VerifyFlags};
/// # async fn demo() -> Result<(), rnp::Error> {
/// # let ctx = Context::new()?;
/// # let key = KeyBuilder::new(Algorithm::Rsa).bits(2048).userid("alice")
/// #     .hash(Hash::Sha256).add_usage(KeyUsage::Sign).build(&ctx)?;
/// # let signature = rnp::tokio::sign_detached(&ctx, b"payload", &key).await?;
/// let outcome = rnp::tokio::verify_detached_stream(
///     &ctx,
///     Cursor::new(b"payload".to_vec()),
///     &signature,
///     VerifyFlags::default(),
///     StreamConfig::new(),
/// )
/// .await;
/// assert!(outcome.result?.any_valid()?);
/// # Ok(())
/// # }
/// ```
pub async fn verify_detached_stream<'ctx, R>(
    ctx: &'ctx Context,
    reader: R,
    signature: &[u8],
    flags: VerifyFlags,
    config: StreamConfig,
) -> StreamOutcome<VerifyResult<'ctx>, ()>
where
    R: AsyncRead + Unpin + 'static,
{
    let handle = match multi_thread_handle() {
        Ok(handle) => handle,
        Err(err) => return StreamOutcome::new(Err(err), (), StreamStats::default(), false),
    };
    ::tokio::task::block_in_place(move || {
        let reader_bridge = AsyncReadBridge::new(reader, handle);
        let verifier = match StreamVerifier::detached(ctx, reader_bridge, signature, config) {
            Ok(verifier) => verifier,
            Err(err) => return StreamOutcome::new(Err(err), (), StreamStats::default(), false),
        };
        verifier.flags(flags).execute()
    })
}
