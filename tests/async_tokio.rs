//! Feature-gated Tokio async wrappers (`--features tokio`): free functions,
//! builder async methods, and `AsyncRead`/`AsyncWrite` streaming against real
//! librnp operations.

#![cfg(feature = "tokio")]

mod common;
use common::signing_key;

use std::future::Future;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use rnp::{
    Context, Error, Hash, Mode, Output, Signer, StreamConfig, StreamStats, StreamVerifier,
    VerifyFlags,
};

fn block_on_multi<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .expect("multi-thread runtime")
        .block_on(future)
}

fn block_on_current<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread runtime")
        .block_on(future)
}

fn assert_io_error(err: &Error, kind: io::ErrorKind) {
    match err {
        Error::Io { source } => assert_eq!(source.kind(), kind, "wrong io error: {source}"),
        other => panic!("expected Error::Io, got: {other:?}"),
    }
}

fn expect_err<T>(result: rnp::Result<T>, context: &str) -> Error {
    match result {
        Ok(_) => panic!("{context}: expected an error"),
        Err(err) => err,
    }
}

fn assert_monotonic(progress: &[StreamStats]) {
    assert!(!progress.is_empty(), "progress callback should have fired");
    for pair in progress.windows(2) {
        assert!(pair[0].bytes_read <= pair[1].bytes_read);
        assert!(pair[0].bytes_written <= pair[1].bytes_written);
    }
}

/// Yields at most `chunk` bytes per poll, counting polls to prove
/// incremental async reads.
struct ChunkedAsyncReader {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
    polls: Arc<AtomicUsize>,
}

impl ChunkedAsyncReader {
    fn new(data: Vec<u8>, chunk: usize, polls: Arc<AtomicUsize>) -> Self {
        ChunkedAsyncReader {
            data,
            pos: 0,
            chunk,
            polls,
        }
    }
}

impl AsyncRead for ChunkedAsyncReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        let remaining = &self.data[self.pos..];
        let n = self.chunk.min(remaining.len()).min(buf.remaining());
        buf.put_slice(&remaining[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

/// Yields `prefix` and then fails every poll with PermissionDenied.
struct FailingAsyncReader {
    prefix: Vec<u8>,
    pos: usize,
}

impl AsyncRead for FailingAsyncReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.prefix.len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "async read denied",
            )));
        }
        let n = buf.remaining().min(self.prefix.len() - self.pos);
        let start = self.pos;
        let end = start + n;
        // Split borrow: copy through a temporary slice of the owned prefix.
        let chunk = self.prefix[start..end].to_vec();
        self.pos = end;
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

/// Accepts up to `limit` bytes and then fails writes with BrokenPipe.
struct FailingAsyncWriter {
    bytes: Vec<u8>,
    limit: usize,
    flushes: usize,
}

impl FailingAsyncWriter {
    fn new(limit: usize) -> Self {
        FailingAsyncWriter {
            bytes: Vec::new(),
            limit,
            flushes: 0,
        }
    }
}

impl AsyncWrite for FailingAsyncWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.bytes.len() >= self.limit {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "async writer failed",
            )));
        }
        let n = (self.limit - self.bytes.len()).min(buf.len());
        self.bytes.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn async_free_functions_roundtrip() {
    block_on_multi(async {
        let ctx = Context::new().expect("ctx");
        let key = signing_key(&ctx, "async-free <af@example.com>");
        let message = b"async free-function payload";

        let signed = rnp::tokio::sign(&ctx, message, &key).await.expect("sign");
        let result = rnp::tokio::verify(&ctx, &signed).await.expect("verify");
        assert!(result.any_valid().expect("any_valid"));

        let sig = rnp::tokio::sign_detached(&ctx, message, &key)
            .await
            .expect("sign detached");
        let result = rnp::tokio::verify_detached(&ctx, message, &sig)
            .await
            .expect("verify detached");
        assert!(result.any_valid().expect("any_valid"));

        let clear = rnp::tokio::sign_cleartext(&ctx, message, &key)
            .await
            .expect("sign cleartext");
        let text = String::from_utf8_lossy(&clear);
        assert!(text.contains("-----BEGIN PGP SIGNED MESSAGE-----"));
        let result = rnp::tokio::verify(&ctx, &clear)
            .await
            .expect("verify cleartext");
        assert!(result.any_valid().expect("any_valid"));
    });
}

#[test]
fn async_builder_methods_roundtrip() {
    block_on_multi(async {
        let ctx = Context::new().expect("ctx");
        let key = signing_key(&ctx, "async-builder <ab@example.com>");
        let message = b"async builder payload";

        let signed = Signer::new(&ctx, message, Mode::Inline)
            .add_signer(&key)
            .hash(Hash::Sha384)
            .build_to_memory_async()
            .await
            .expect("build_to_memory_async");
        let result = rnp::tokio::verify(&ctx, &signed).await.expect("verify");
        assert!(result.any_valid().expect("any_valid"));
        let sig = result.signature_at(0).expect("sig at 0").expect("sig");
        assert_eq!(sig.hash().expect("hash"), "SHA384");

        let mut output = Output::to_memory().expect("memory output");
        Signer::new(&ctx, message, Mode::Inline)
            .add_signer(&key)
            .build_async(&mut output)
            .await
            .expect("build_async");
        let signed_again = output.into_bytes().expect("bytes");
        let result = rnp::tokio::verify(&ctx, &signed_again)
            .await
            .expect("verify build_async output");
        assert!(result.any_valid().expect("any_valid"));

        let outcome = Signer::new(&ctx, message, Mode::Detached)
            .add_signer(&key)
            .build_to_writer_async(Cursor::new(Vec::new()), StreamConfig::new())
            .await;
        let signature = {
            let rnp::StreamOutcome {
                result,
                writer,
                stats,
                discarded,
            } = outcome;
            result.expect("build_to_writer_async");
            assert!(!discarded);
            assert_eq!(stats.bytes_written, writer.get_ref().len() as u64);
            writer.into_inner()
        };

        let result = rnp::VerifyOp::detached(&ctx, message, &signature)
            .expect("detached op")
            .flags(VerifyFlags::REQUIRE_ALL_SIGS)
            .expect("flags")
            .execute_async()
            .await
            .expect("execute_async");
        assert!(result.any_valid().expect("any_valid"));

        let outcome = StreamVerifier::inline(
            &ctx,
            Cursor::new(signed),
            Cursor::new(Vec::new()),
            StreamConfig::new(),
        )
        .expect("stream verifier")
        .flags(VerifyFlags::REQUIRE_ALL_SIGS)
        .execute_async()
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        assert!(
            result
                .expect("execute_async verify")
                .any_valid()
                .expect("valid")
        );
        assert_eq!(writer.into_inner(), message);
        assert!(!discarded);
        assert_eq!(stats.bytes_written, message.len() as u64);
    });
}

#[test]
fn async_stream_sign_verify_roundtrip() {
    block_on_multi(async {
        let ctx = Context::new().expect("ctx");
        let key = signing_key(&ctx, "async-stream <as@example.com>");
        let message: Vec<u8> = (0..=255u8).cycle().take(400_000).collect();

        let progress = Arc::new(Mutex::new(Vec::<StreamStats>::new()));
        let config = StreamConfig::new().buffer_size(8192).progress({
            let progress = progress.clone();
            move |stats| progress.lock().expect("progress lock").push(stats)
        });
        let outcome = rnp::tokio::sign_stream(
            &ctx,
            &key,
            Cursor::new(message.clone()),
            Vec::new(),
            Mode::Inline,
            config,
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        result.expect("async stream sign");
        assert!(!discarded);
        let signed = writer;
        assert_eq!(stats.bytes_read, message.len() as u64);
        assert_eq!(stats.bytes_written, signed.len() as u64);
        assert_monotonic(&progress.lock().expect("progress lock"));
        assert_eq!(
            *progress
                .lock()
                .expect("progress lock")
                .last()
                .expect("events"),
            stats
        );

        let verify_progress = Arc::new(Mutex::new(Vec::<StreamStats>::new()));
        let verify_config = StreamConfig::new().progress({
            let verify_progress = verify_progress.clone();
            move |stats| verify_progress.lock().expect("progress lock").push(stats)
        });
        let outcome = rnp::tokio::verify_stream(
            &ctx,
            Cursor::new(signed.clone()),
            Vec::new(),
            VerifyFlags::REQUIRE_ALL_SIGS,
            verify_config,
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let result = result.expect("async stream verify");
        assert!(result.any_valid().expect("any_valid"));
        assert!(!discarded);
        assert_eq!(writer, message);
        assert_eq!(stats.bytes_read, signed.len() as u64);
        assert_eq!(stats.bytes_written, message.len() as u64);
        assert_monotonic(&verify_progress.lock().expect("progress lock"));

        // Detached async stream sign + verify.
        let outcome = rnp::tokio::sign_stream(
            &ctx,
            &key,
            Cursor::new(message.clone()),
            Vec::new(),
            Mode::Detached,
            StreamConfig::new(),
        )
        .await;
        let signature = {
            let rnp::StreamOutcome { result, writer, .. } = outcome;
            result.expect("async stream detached sign");
            writer
        };
        assert!(!signature.is_empty());

        let outcome = rnp::tokio::verify_detached_stream(
            &ctx,
            Cursor::new(message.clone()),
            &signature,
            VerifyFlags::REQUIRE_ALL_SIGS,
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        assert!(
            result
                .expect("async stream detached verify")
                .any_valid()
                .expect("valid")
        );
        assert_eq!(writer, ());
        assert!(!discarded);
        assert_eq!(stats.bytes_read, message.len() as u64);
        assert_eq!(stats.bytes_written, 0);
    });
}

#[test]
fn async_reader_and_writer_builder_roundtrip() {
    block_on_multi(async {
        let ctx = Context::new().expect("ctx");
        let key = signing_key(&ctx, "async-rw <arw@example.com>");
        let message: Vec<u8> = (0..=255u8).cycle().take(120_000).collect();

        let polls = Arc::new(AtomicUsize::new(0));
        let outcome = Signer::from_async_reader(
            &ctx,
            ChunkedAsyncReader::new(message.clone(), 4096, polls.clone()),
            Mode::Detached,
        )
        .expect("from_async_reader")
        .add_signer(&key)
        .build_to_async_writer(Vec::new(), StreamConfig::new().buffer_size(4096))
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        result.expect("build_to_async_writer");
        let signature = writer;
        assert!(!signature.is_empty());
        assert!(!discarded);
        assert_eq!(stats.bytes_read, message.len() as u64);
        assert_eq!(stats.bytes_written, signature.len() as u64);
        assert!(
            polls.load(Ordering::SeqCst) > 1,
            "async reader must be polled incrementally"
        );

        let verify = rnp::verify_detached(&ctx, &message, &signature).expect("verify");
        assert!(verify.any_valid().expect("any_valid"));

        let polls = Arc::new(AtomicUsize::new(0));
        let signed = Signer::from_async_reader(
            &ctx,
            ChunkedAsyncReader::new(message.clone(), 8192, polls.clone()),
            Mode::Inline,
        )
        .expect("from_async_reader")
        .add_signer(&key)
        .build_to_memory_async()
        .await
        .expect("build_to_memory_async async reader");
        assert!(polls.load(Ordering::SeqCst) > 1);
        let result = rnp::verify(&ctx, &signed).expect("verify inline");
        assert!(result.any_valid().expect("any_valid"));
    });
}

#[test]
fn async_stream_error_paths_return_writers_and_io_errors() {
    block_on_multi(async {
        let ctx = Context::new().expect("ctx");
        let key = signing_key(&ctx, "async-err <ae@example.com>");

        // Async reader failure during sign_stream: writer returned, io error
        // surfaced, discard requested.
        let outcome = rnp::tokio::sign_stream(
            &ctx,
            &key,
            FailingAsyncReader {
                prefix: b"partial".to_vec(),
                pos: 0,
            },
            Vec::new(),
            Mode::Inline,
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let err = result.expect_err("failing async reader must fail sign_stream");
        assert_io_error(&err, io::ErrorKind::PermissionDenied);
        assert_eq!(stats.bytes_read, b"partial".len() as u64);
        assert!(discarded);
        // The writer is returned; partial bytes may already have been
        // accepted before the reader failed, so callers must discard them.
        let _ = writer;

        // Async reader failure during detached verification.
        let signature = rnp::sign_detached(&ctx, b"detached payload", &key).expect("sign");
        let outcome = rnp::tokio::verify_detached_stream(
            &ctx,
            FailingAsyncReader {
                prefix: b"partial".to_vec(),
                pos: 0,
            },
            &signature,
            VerifyFlags::default(),
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome { result, stats, .. } = outcome;
        let err = expect_err(result, "failing async reader must fail verify");
        assert_io_error(&err, io::ErrorKind::PermissionDenied);
        assert_eq!(stats.bytes_read, b"partial".len() as u64);

        // Async writer failure during sign_stream on a large message: writer
        // returned with the bytes accepted before the failure.
        let message = vec![0x41u8; 100_000];
        let outcome = rnp::tokio::sign_stream(
            &ctx,
            &key,
            Cursor::new(message),
            FailingAsyncWriter::new(10),
            Mode::Inline,
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let err = result.expect_err("failing async writer must fail sign_stream");
        assert_io_error(&err, io::ErrorKind::BrokenPipe);
        assert_eq!(writer.bytes.len(), 10);
        assert_eq!(stats.bytes_written, 10);
        assert_eq!(writer.flushes, 0);
        assert!(discarded);

        // Async writer failure via the builder method.
        let outcome =
            Signer::from_async_reader(&ctx, Cursor::new(b"payload".to_vec()), Mode::Detached)
                .expect("from_async_reader")
                .add_signer(&key)
                .build_to_async_writer(FailingAsyncWriter::new(0), StreamConfig::new())
                .await;
        let rnp::StreamOutcome { result, writer, .. } = outcome;
        let err = result.expect_err("failing async writer must fail builder sign");
        assert_io_error(&err, io::ErrorKind::BrokenPipe);
        assert!(writer.bytes.is_empty());
    });
}

#[test]
fn async_stream_unsupported_on_current_thread() {
    block_on_current(async {
        let ctx = Context::new().expect("ctx");
        let key = signing_key(&ctx, "async-current <ac@example.com>");

        // Buffer-based wrappers still work: they run inline on the single
        // thread.
        let signed = rnp::tokio::sign(&ctx, b"hello", &key)
            .await
            .expect("sign on current_thread");
        let result = rnp::tokio::verify(&ctx, &signed)
            .await
            .expect("verify on current_thread");
        assert!(result.any_valid().expect("any_valid"));

        let built = Signer::new(&ctx, b"hello", Mode::Inline)
            .add_signer(&key)
            .build_to_memory_async()
            .await
            .expect("build_to_memory_async on current_thread");
        assert_eq!(built, signed);

        // Async streaming requires the multi-thread runtime and reports
        // Unsupported while handing the writer back untouched.
        let outcome = rnp::tokio::sign_stream(
            &ctx,
            &key,
            Cursor::new(b"hello".to_vec()),
            vec![1, 2, 3],
            Mode::Inline,
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let err = result.expect_err("sign_stream needs multi-thread runtime");
        assert_io_error(&err, io::ErrorKind::Unsupported);
        assert_eq!(writer, vec![1, 2, 3]);
        assert_eq!(stats, StreamStats::default());
        assert!(!discarded);

        let outcome = rnp::tokio::verify_stream(
            &ctx,
            Cursor::new(signed.clone()),
            vec![9, 8],
            VerifyFlags::default(),
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let err = expect_err(result, "verify_stream needs multi-thread runtime");
        assert_io_error(&err, io::ErrorKind::Unsupported);
        assert_eq!(writer, vec![9, 8]);
        assert_eq!(stats, StreamStats::default());
        assert!(!discarded);

        let signature = rnp::sign_detached(&ctx, b"hello", &key).expect("detached sign");
        let outcome = rnp::tokio::verify_detached_stream(
            &ctx,
            Cursor::new(b"hello".to_vec()),
            &signature,
            VerifyFlags::default(),
            StreamConfig::new(),
        )
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let err = expect_err(result, "verify_detached_stream needs multi-thread runtime");
        assert_io_error(&err, io::ErrorKind::Unsupported);
        assert_eq!(writer, ());
        assert_eq!(stats, StreamStats::default());
        assert!(!discarded);

        let err = Signer::from_async_reader(&ctx, Cursor::new(b"hello".to_vec()), Mode::Inline)
            .err()
            .expect("from_async_reader needs multi-thread runtime");
        assert_io_error(&err, io::ErrorKind::Unsupported);

        let outcome = Signer::new(&ctx, b"hello", Mode::Inline)
            .add_signer(&key)
            .build_to_async_writer(Cursor::new(vec![7]), StreamConfig::new())
            .await;
        let rnp::StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = outcome;
        let err = result.expect_err("build_to_async_writer needs multi-thread runtime");
        assert_io_error(&err, io::ErrorKind::Unsupported);
        assert_eq!(writer.into_inner(), vec![7]);
        assert_eq!(stats, StreamStats::default());
        assert!(!discarded);

        // Synchronous-reader streaming verification still runs inline.
        let outcome = StreamVerifier::inline(
            &ctx,
            Cursor::new(signed),
            Cursor::new(Vec::new()),
            StreamConfig::new(),
        )
        .expect("stream verifier")
        .execute_async()
        .await;
        let rnp::StreamOutcome {
            result,
            writer,
            discarded,
            ..
        } = outcome;
        assert!(result.expect("inline verify").any_valid().expect("valid"));
        assert_eq!(writer.into_inner(), b"hello");
        assert!(!discarded);
    });
}
