//! End-to-end example: stream-sign a message from a reader into a writer
//! and stream-verify it back, with buffering and progress reporting.
//!
//! Run with: `cargo run --example streaming_sign_verify`

use std::io::{self, Cursor, Read, Write};

use rnp::{
    Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, Signer, StreamConfig, StreamStats,
    StreamVerifier, VerifyFlags,
};

/// A reader that yields the payload in small chunks, simulating a pipe or
/// network stream that never materializes in librnp memory at once.
struct ChunkedReader {
    data: Vec<u8>,
    pos: usize,
}

impl Read for ChunkedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = 4096.min(buf.len()).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// A writer that prints a running progress line and keeps the output.
struct ProgressWriter {
    bytes: Vec<u8>,
}

impl Write for ProgressWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = Context::new()?;
    println!("librnp version: {}", rnp::version_string());

    let key = KeyBuilder::new(Algorithm::Rsa)
        .bits(2048)
        .userid("alice <alice@example.com>")
        .hash(Hash::Sha256)
        .add_usage(KeyUsage::Sign)
        .add_usage(KeyUsage::Certify)
        .build(&ctx)?;

    let message: Vec<u8> = (0..=255u8).cycle().take(512 * 1024).collect();
    let progress = |stats: StreamStats| {
        if stats.bytes_read > 0 {
            println!(
                "  progress: {} bytes read, {} bytes written",
                stats.bytes_read, stats.bytes_written
            );
        }
    };

    let outcome = Signer::from_reader(
        &ctx,
        ChunkedReader {
            data: message.clone(),
            pos: 0,
        },
        Mode::Inline,
    )?
    .add_signer(&key)
    .build_to_writer(
        ProgressWriter { bytes: Vec::new() },
        StreamConfig::new()
            .buffer_size(64 * 1024)
            .progress(progress),
    );
    outcome.result?;
    let signed = outcome.writer.bytes;
    println!(
        "stream-signed {} bytes -> {} bytes (discarded: {})",
        outcome.stats.bytes_read, outcome.stats.bytes_written, outcome.discarded
    );

    let outcome = StreamVerifier::inline(
        &ctx,
        ChunkedReader {
            data: signed,
            pos: 0,
        },
        ProgressWriter { bytes: Vec::new() },
        StreamConfig::new()
            .buffer_size(64 * 1024)
            .progress(progress),
    )?
    .flags(VerifyFlags::REQUIRE_ALL_SIGS)
    .execute();
    let result = outcome.result?;
    let valid = result.any_valid()?;
    println!(
        "stream-verified: valid={valid}, {} bytes plaintext (discarded: {})",
        outcome.writer.bytes.len(),
        outcome.discarded
    );
    assert!(valid);
    assert_eq!(outcome.writer.bytes, message);

    // Detached streaming verification takes the message reader and the
    // signature bytes separately.
    let signature = Signer::from_reader(&ctx, Cursor::new(message.clone()), Mode::Detached)?
        .add_signer(&key)
        .build_to_writer(ProgressWriter { bytes: Vec::new() }, StreamConfig::new());
    signature.result?;
    let outcome = StreamVerifier::detached(
        &ctx,
        ChunkedReader {
            data: message.clone(),
            pos: 0,
        },
        &signature.writer.bytes,
        StreamConfig::new(),
    )?
    .execute();
    println!(
        "detached stream verify: valid={}, {} bytes checked",
        outcome.result?.any_valid()?,
        outcome.stats.bytes_read
    );

    Ok(())
}
