//! Shared helpers for integration tests.
//!
//! Each test file declares `mod common;` (Rust's convention finds
//! `tests/common/mod.rs` automatically) and uses `common::signing_key`
//! / `common::encryption_key` instead of the deprecated
//! `generate_test_key` shim.

#![allow(dead_code)]

use rnp::{Algorithm, Context, Hash, KeyBuilder, KeyUsage};

/// Build an RSA-2048 key with SHA-256, Sign + Certify usages, and the given
/// userid. Replaces the deprecated `generate_test_key` shim.
pub fn signing_key<'a>(ctx: &'a Context, uid: &str) -> rnp::Key<'a> {
    KeyBuilder::new(Algorithm::Rsa)
        .bits(2048)
        .userid(uid)
        .hash(Hash::Sha256)
        .add_usage(KeyUsage::Sign)
        .add_usage(KeyUsage::Certify)
        .build(ctx)
        .expect("signing key")
}

/// Build an RSA-2048 key with SHA-256, Sign + Certify usages, and the given
/// userid — v6 under crypto-refresh (the produced literal packet's version
/// follows the key's version, and v6 omits the filename per RFC 9580's
/// SHOULD NOT); the default version (v4) otherwise.
pub fn signing_key_v6<'a>(ctx: &'a Context, uid: &str) -> rnp::Key<'a> {
    let b = KeyBuilder::new(Algorithm::Rsa)
        .bits(2048)
        .userid(uid)
        .hash(Hash::Sha256)
        .add_usage(KeyUsage::Sign)
        .add_usage(KeyUsage::Certify);
    // Shadow, not rebind: without crypto-refresh there is no v6() call,
    // and a `mut` binding would trip -D warnings on the plain legs.
    #[cfg(feature = "crypto-refresh")]
    let b = b.v6();
    b.build(ctx).expect("signing key (v6)")
}

/// Allow legacy RSA PKCS#1 v1.5 public-key encryption on `ctx`.
///
/// librnp 0.19.0-rc.2 marks legacy RSA PKESK encryption insecure by default.
/// Tests that deliberately exercise RSA encryption add the same action-scoped
/// override rule that librnp's own `allow_legacy_encryption` test helper uses.
pub fn allow_rsa_encryption(ctx: &Context) {
    let rule = rnp::SecurityRule::new(
        rnp::SecurityLevel::Default,
        rnp::SecurityFlags::OVERRIDE | rnp::SecurityFlags::ENCRYPT,
        rnp::FeatureType::PublicKeyAlgorithm,
        "RSA",
    );
    ctx.add_security_rule(&rule)
        .expect("allow legacy RSA encryption");
}

/// Build an RSA-2048 encryption key with the given userid.
pub fn encryption_key<'a>(ctx: &'a Context, uid: &str) -> rnp::Key<'a> {
    allow_rsa_encryption(ctx);
    KeyBuilder::new(Algorithm::Rsa)
        .bits(2048)
        .userid(uid)
        .hash(Hash::Sha256)
        .add_usage(KeyUsage::EncryptComms)
        .build(ctx)
        .expect("encryption key")
}
