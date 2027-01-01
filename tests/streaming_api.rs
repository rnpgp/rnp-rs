//! Streaming sign and verify APIs over `std::io::Read` / `std::io::Write`:
//! incremental reads, buffering, progress callbacks, error/discard semantics,
//! and the typed [`StreamVerifier`] builder.

mod common;
use common::signing_key;

use std::io::{self, Cursor, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rnp::{
    Algorithm, Context, Error, ErrorKind, Hash, KeyBuilder, KeyUsage, Mode, Signer, StreamConfig,
    StreamOutcome, StreamStats, StreamVerifier, VerifyFlags,
};

/// A reader that hands out at most `chunk` bytes per `read` call and counts
/// read attempts, proving the operation consumes the input incrementally.
struct ChunkedReader {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
    reads: Arc<AtomicUsize>,
}

impl ChunkedReader {
    fn new(data: Vec<u8>, chunk: usize, reads: Arc<AtomicUsize>) -> Self {
        ChunkedReader {
            data,
            pos: 0,
            chunk,
            reads,
        }
    }
}

impl Read for ChunkedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = self.chunk.min(buf.len()).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// A reader that yields `prefix` and then fails with a caller-chosen error.
struct FailingReader {
    prefix: Vec<u8>,
    pos: usize,
    error: io::Error,
}

impl FailingReader {
    fn new(prefix: Vec<u8>, error: io::Error) -> Self {
        FailingReader {
            prefix,
            pos: 0,
            error,
        }
    }
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.prefix.len() {
            return Err(io::Error::new(self.error.kind(), self.error.to_string()));
        }
        let n = buf.len().min(self.prefix.len() - self.pos);
        buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// A writer that records bytes, flush calls, and optional write/flush faults.
struct FaultWriter {
    bytes: Vec<u8>,
    fail_write_after: Option<usize>,
    fail_flush: bool,
    flushes: usize,
}

impl FaultWriter {
    fn new() -> Self {
        FaultWriter {
            bytes: Vec::new(),
            fail_write_after: None,
            fail_flush: false,
            flushes: 0,
        }
    }

    fn failing_after(limit: usize) -> Self {
        FaultWriter {
            fail_write_after: Some(limit),
            ..Self::new()
        }
    }

    fn failing_flush() -> Self {
        FaultWriter {
            fail_flush: true,
            ..Self::new()
        }
    }
}

impl Write for FaultWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(limit) = self.fail_write_after {
            if self.bytes.len() >= limit {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "writer failed"));
            }
            let n = (limit - self.bytes.len()).min(buf.len());
            self.bytes.extend_from_slice(&buf[..n]);
            return Ok(n);
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.fail_flush {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"));
        }
        Ok(())
    }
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
        assert!(
            pair[0].bytes_read <= pair[1].bytes_read,
            "bytes_read went backwards: {:?}",
            pair
        );
        assert!(
            pair[0].bytes_written <= pair[1].bytes_written,
            "bytes_written went backwards: {:?}",
            pair
        );
    }
}

#[test]
fn sign_stream_detached_incremental_roundtrip() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "stream-detached <sd@example.com>");
    let message: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();

    let reads = Arc::new(AtomicUsize::new(0));
    let progress = Arc::new(Mutex::new(Vec::<StreamStats>::new()));
    let config = StreamConfig::new().progress({
        let progress = progress.clone();
        move |stats| progress.lock().expect("progress lock").push(stats)
    });

    let outcome = Signer::from_reader(
        &ctx,
        ChunkedReader::new(message.clone(), 4096, reads.clone()),
        Mode::Detached,
    )
    .expect("reader signer")
    .add_signer(&key)
    .build_to_writer(Cursor::new(Vec::new()), config);

    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    result.expect("streamed sign");
    let signature = writer.into_inner();

    assert!(!signature.is_empty());
    assert!(!discarded, "successful sign must not discard");
    assert_eq!(stats.bytes_read, message.len() as u64);
    assert_eq!(stats.bytes_written, signature.len() as u64);
    assert!(
        reads.load(Ordering::SeqCst) > 1,
        "large input must be read incrementally"
    );

    let events = progress.lock().expect("progress lock");
    assert_monotonic(&events);
    assert_eq!(*events.last().expect("progress events"), stats);

    let verify = rnp::verify_detached(&ctx, &message, &signature).expect("verify detached");
    assert!(verify.any_valid().expect("any_valid"));
}

#[test]
fn sign_stream_inline_and_verify_stream_roundtrip() {
    let ctx = Context::new().expect("ctx");
    let key1 = signing_key(&ctx, "stream-inline1 <si1@example.com>");
    let key2 = KeyBuilder::new(Algorithm::Rsa)
        .bits(2048)
        .userid("stream-inline2 <si2@example.com>")
        .hash(Hash::Sha256)
        .add_usage(KeyUsage::Sign)
        .add_usage(KeyUsage::Certify)
        .build(&ctx)
        .expect("second key");
    let message: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();

    let reads = Arc::new(AtomicUsize::new(0));
    let sign_outcome = Signer::from_reader(
        &ctx,
        ChunkedReader::new(message.clone(), 8192, reads.clone()),
        Mode::Inline,
    )
    .expect("reader signer")
    .add_signer(&key1)
    .add_signer_with_hash(&key2, Hash::Sha384)
    .build_to_writer(Cursor::new(Vec::new()), StreamConfig::new());
    let signed = {
        let StreamOutcome {
            result,
            writer,
            stats,
            discarded,
        } = sign_outcome;
        result.expect("streamed inline sign");
        assert!(!discarded);
        assert_eq!(stats.bytes_read, message.len() as u64);
        assert!(reads.load(Ordering::SeqCst) > 1);
        writer.into_inner()
    };
    let probe = rnp::verify(&ctx, &signed).expect("probe verify");
    assert!(
        probe.signature_count().expect("signature count") >= 2,
        "two signers should produce two signatures"
    );

    let verify_reads = Arc::new(AtomicUsize::new(0));
    let progress = Arc::new(Mutex::new(Vec::<StreamStats>::new()));
    let config = StreamConfig::new().buffer_size(4096).progress({
        let progress = progress.clone();
        move |stats| progress.lock().expect("progress lock").push(stats)
    });
    let outcome = StreamVerifier::inline(
        &ctx,
        ChunkedReader::new(signed.clone(), 4096, verify_reads.clone()),
        Cursor::new(Vec::new()),
        config,
    )
    .expect("stream verifier")
    .flags(VerifyFlags::REQUIRE_ALL_SIGS)
    .execute();

    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let result = result.expect("streamed verify");
    assert!(result.any_valid().expect("any_valid"));
    assert_eq!(result.signature_count().expect("count"), 2);
    assert!(!discarded, "successful verify must not discard");
    assert_eq!(writer.into_inner(), message);
    assert!(
        verify_reads.load(Ordering::SeqCst) > 1,
        "signed message must be read incrementally"
    );
    assert_eq!(stats.bytes_read, signed.len() as u64);
    assert_eq!(stats.bytes_written, message.len() as u64);
    assert_monotonic(&progress.lock().expect("progress lock"));
}

#[test]
fn stream_buffering_flushes_and_counts() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "stream-buffer <sb@example.com>");
    let message: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();

    let progress = Arc::new(Mutex::new(Vec::<StreamStats>::new()));
    let config = StreamConfig::new().buffer_size(4096).progress({
        let progress = progress.clone();
        move |stats| progress.lock().expect("progress lock").push(stats)
    });
    let outcome = Signer::from_reader(&ctx, Cursor::new(message.clone()), Mode::Detached)
        .expect("reader signer")
        .add_signer(&key)
        .build_to_writer(FaultWriter::new(), config);
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    result.expect("buffered sign");
    assert!(!discarded);
    assert!(
        writer.flushes >= 1,
        "successful buffered writer must be flushed"
    );
    assert!(!writer.bytes.is_empty());
    assert_eq!(stats.bytes_written, writer.bytes.len() as u64);
    assert!(stats.bytes_read >= message.len() as u64);
    assert_monotonic(&progress.lock().expect("progress lock"));

    // A zero buffer size is the same as no buffering.
    let unbuffered = Signer::from_reader(&ctx, Cursor::new(message.clone()), Mode::Detached)
        .expect("reader signer")
        .add_signer(&key)
        .build_to_writer(Cursor::new(Vec::new()), StreamConfig::new().buffer_size(0));
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = unbuffered;
    result.expect("unbuffered sign");
    assert!(!discarded);
    assert_eq!(stats.bytes_read, message.len() as u64);
    assert!(!writer.into_inner().is_empty());
}

#[test]
fn stream_reader_error_returns_writer_and_original_io_error() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "stream-rerr <sre@example.com>");

    let outcome = Signer::from_reader(
        &ctx,
        FailingReader::new(
            b"partial".to_vec(),
            io::Error::new(io::ErrorKind::PermissionDenied, "read denied"),
        ),
        Mode::Detached,
    )
    .expect("reader signer")
    .add_signer(&key)
    .build_to_writer(Cursor::new(Vec::new()), StreamConfig::new());
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = result.expect_err("reader failure must fail the sign");
    assert_io_error(&err, io::ErrorKind::PermissionDenied);
    assert_eq!(stats.bytes_read, b"partial".len() as u64);
    assert!(discarded, "failed sign should request discard");
    assert!(writer.into_inner().is_empty());

    // Inline verification with a reader that fails mid-stream: the original
    // io error wins over librnp's parse error, and the writer is returned.
    let signed = rnp::sign(&ctx, b"inline payload", &key).expect("sign");
    let outcome = StreamVerifier::inline(
        &ctx,
        FailingReader::new(
            signed[..8].to_vec(),
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated"),
        ),
        Cursor::new(Vec::new()),
        StreamConfig::new(),
    )
    .expect("stream verifier")
    .execute();
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = expect_err(result, "truncated signed stream must fail");
    assert_io_error(&err, io::ErrorKind::UnexpectedEof);
    assert_eq!(stats.bytes_read, 8);
    assert!(discarded);
    assert!(writer.into_inner().is_empty());

    // Detached verification with a failing message reader.
    let sig = rnp::sign_detached(&ctx, b"detached payload", &key).expect("sign detached");
    let outcome = StreamVerifier::detached(
        &ctx,
        FailingReader::new(
            b"partial".to_vec(),
            io::Error::new(io::ErrorKind::ConnectionReset, "reset"),
        ),
        &sig,
        StreamConfig::new(),
    )
    .expect("detached verifier")
    .execute();
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = expect_err(result, "failing reader must fail verify");
    assert_io_error(&err, io::ErrorKind::ConnectionReset);
    assert_eq!(stats.bytes_read, b"partial".len() as u64);
    assert_eq!(writer, ());
    assert!(!discarded);
}

#[test]
fn stream_writer_errors_return_writer_with_discard_semantics() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "stream-werr <swe@example.com>");

    let large = vec![0x41u8; 100_000];

    // Immediate write failure: nothing written, discard requested, no flush.
    let outcome = Signer::from_reader(&ctx, Cursor::new(large.clone()), Mode::Inline)
        .expect("reader signer")
        .add_signer(&key)
        .build_to_writer(FaultWriter::failing_after(0), StreamConfig::new());
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = result.expect_err("write failure must fail the sign");
    assert_io_error(&err, io::ErrorKind::BrokenPipe);
    assert_eq!(stats.bytes_written, 0);
    assert!(discarded, "failed writer should request discard");
    assert_eq!(writer.flushes, 0, "discarded writer must not be flushed");

    // Partial write failure: the bytes accepted before the error are counted
    // and the writer is handed back.
    let outcome = Signer::from_reader(&ctx, Cursor::new(large), Mode::Inline)
        .expect("reader signer")
        .add_signer(&key)
        .build_to_writer(FaultWriter::failing_after(10), StreamConfig::new());
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = result.expect_err("partial writer failure must fail the sign");
    assert_io_error(&err, io::ErrorKind::BrokenPipe);
    assert_eq!(writer.bytes.len(), 10);
    assert_eq!(stats.bytes_written, 10);
    assert!(discarded);
    assert_eq!(writer.flushes, 0);

    // Flush failure after a successful signing pass: the flush error surfaces
    // as the outcome error and the writer is returned for inspection.
    let outcome = Signer::from_reader(&ctx, Cursor::new(b"payload".to_vec()), Mode::Detached)
        .expect("reader signer")
        .add_signer(&key)
        .build_to_writer(
            FaultWriter::failing_flush(),
            StreamConfig::new().buffer_size(64 * 1024),
        );
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = result.expect_err("flush failure must surface as the outcome error");
    assert_io_error(&err, io::ErrorKind::BrokenPipe);
    assert_eq!(writer.flushes, 1, "closer flushed exactly once");
    assert!(
        !discarded,
        "signing itself succeeded; only the flush failed"
    );
    assert!(stats.bytes_written >= 1);
}

#[test]
fn stream_verifier_detached_and_flags_builder() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "stream-vdet <svd@example.com>");
    let message: Vec<u8> = (0..=255u8).cycle().take(150_000).collect();
    let signature = rnp::sign_detached(&ctx, &message, &key).expect("detached sign");

    let reads = Arc::new(AtomicUsize::new(0));
    let outcome = StreamVerifier::detached(
        &ctx,
        ChunkedReader::new(message.clone(), 8192, reads.clone()),
        &signature,
        StreamConfig::new(),
    )
    .expect("detached verifier")
    .flags(VerifyFlags::REQUIRE_ALL_SIGS)
    .execute();
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let result = result.expect("detached stream verify");
    assert!(result.any_valid().expect("any_valid"));
    assert_eq!(writer, ());
    assert!(!discarded);
    assert_eq!(stats.bytes_read, message.len() as u64);
    assert_eq!(stats.bytes_written, 0);
    assert!(reads.load(Ordering::SeqCst) > 1);

    // Tampered message must not verify (either an error or invalid status).
    let mut tampered = message.clone();
    tampered[0] ^= 0xff;
    let outcome =
        StreamVerifier::detached(&ctx, Cursor::new(tampered), &signature, StreamConfig::new())
            .expect("detached verifier")
            .execute();
    let valid = outcome
        .result
        .map(|r| r.any_valid().unwrap_or(false))
        .unwrap_or(false);
    assert!(!valid, "tampered message must not verify");
}

#[test]
fn stream_signer_requires_signer_and_preserves_writer() {
    let ctx = Context::new().expect("ctx");
    let outcome = Signer::from_reader(&ctx, Cursor::new(b"x".to_vec()), Mode::Inline)
        .expect("reader signer")
        .build_to_writer(Cursor::new(b"keep".to_vec()), StreamConfig::new());
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    assert!(matches!(result, Err(Error::NullPointer)));
    assert_eq!(writer.into_inner(), b"keep");
    assert_eq!(stats, StreamStats::default());
    assert!(!discarded);
}

#[test]
fn stream_verifier_invalid_flags_preserves_writer() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "stream-badflags <sbf@example.com>");
    let signed = rnp::sign(&ctx, b"payload", &key).expect("sign");

    let outcome = StreamVerifier::inline(
        &ctx,
        Cursor::new(signed),
        Cursor::new(Vec::new()),
        StreamConfig::new(),
    )
    .expect("stream verifier")
    .flags(VerifyFlags(u32::MAX))
    .execute();
    let StreamOutcome {
        result,
        writer,
        stats,
        discarded,
    } = outcome;
    let err = expect_err(result, "unknown verify flags must fail");
    assert_eq!(err.kind(), ErrorKind::BadParameters);
    assert!(writer.into_inner().is_empty());
    assert_eq!(stats, StreamStats::default());
    assert!(
        discarded,
        "an output that never succeeded is closed with discard"
    );
}
