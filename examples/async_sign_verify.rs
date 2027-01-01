//! End-to-end async example: Tokio wrappers for sign, verify, and streaming.
//!
//! Run with: `cargo run --example async_sign_verify --features tokio`

use std::io::Cursor;

use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage, Mode, StreamConfig, VerifyFlags};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = Context::new()?;
    println!("librnp version: {}", rnp::version_string());

    let key = KeyBuilder::new(Algorithm::Rsa)
        .bits(2048)
        .userid("alice <alice@example.com>")
        .hash(Hash::Sha256)
        .add_usage(KeyUsage::Sign)
        .add_usage(KeyUsage::Certify)
        .build(&ctx)?;

    let message = b"async payload";
    let signed = rnp::tokio::sign(&ctx, message, &key).await?;
    let result = rnp::tokio::verify(&ctx, &signed).await?;
    println!("async inline verify: {}", result.any_valid()?);

    let outcome = rnp::tokio::sign_stream(
        &ctx,
        &key,
        Cursor::new(message.to_vec()),
        Vec::new(),
        Mode::Detached,
        StreamConfig::new().buffer_size(64 * 1024),
    )
    .await;
    outcome.result?;
    let signature = outcome.writer;
    println!(
        "async stream sign: {} bytes read -> {} signature bytes",
        outcome.stats.bytes_read, outcome.stats.bytes_written
    );

    let outcome = rnp::tokio::verify_detached_stream(
        &ctx,
        Cursor::new(message.to_vec()),
        &signature,
        VerifyFlags::REQUIRE_ALL_SIGS,
        StreamConfig::new(),
    )
    .await;
    let result = outcome.result?;
    println!(
        "async detached stream verify: valid={}, {} bytes checked",
        result.any_valid()?,
        outcome.stats.bytes_read
    );

    Ok(())
}
