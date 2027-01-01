//! Tests for the librnp 0.19.0 parity wrappers: backup archives,
//! human-readable entropy, extended key protection, verify output limits,
//! and photo UIDs.

mod common;

use common::{encryption_key, signing_key};
use rnp::{
    BackupArchiveParams, Cipher, Compression, Context, EntropyEncodingParams, ErrorKind,
    ExportFlags, Hash, KeyIdentifier, KeyringFormat, LoadSaveFlags, Mode, Output, PhotoFormat,
    ProtectExOptions, S2kType, Signer, UidType, VerifyOp, create_backup_archive,
    decode_human_readable, encode_human_readable, load_backup_archive, validate_human_readable,
};

const PHOTO_KEY_ASC: &str = include_str!("data/ecc-25519-photo-pub.asc");

// --- rnp_uid_get_photo ------------------------------------------------------

#[test]
fn uid_photo_extracts_image_bytes() {
    let ctx = Context::new().expect("ctx");
    ctx.load_keys(
        KeyringFormat::Gpg,
        PHOTO_KEY_ASC.as_bytes(),
        LoadSaveFlags::PUBLIC,
    )
    .expect("load photo key");
    let key = ctx
        .find_key(KeyIdentifier::Keyid("cc786278981b0728"))
        .expect("find_key")
        .expect("photo key present");
    assert_eq!(key.uid_count().expect("uid count"), 2);

    let uids = key.uids().expect("uids");
    assert_eq!(uids[0].uid_type().expect("uid type"), UidType::UserId);
    assert_eq!(uids[1].uid_type().expect("uid type"), UidType::UserAttr);

    let photo = uids[1].photo().expect("photo");
    assert_eq!(photo.format, PhotoFormat::Jpeg);
    assert!(photo.data.len() > 3, "expected non-empty JPEG bytes");
    assert_eq!(&photo.data[..3], &[0xFF, 0xD8, 0xFF]);

    // A textual UID is not a User Attribute packet.
    let err = uids[0].photo().expect_err("text UID has no photo");
    assert_eq!(err.kind(), ErrorKind::BadParameters);
}

// --- rnp_op_verify_set_output_limit -----------------------------------------

#[test]
fn verify_output_limit_enforced() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "limit <limit@example.com>");
    let payload = vec![b'x'; 2 * 1024 * 1024];
    let signed = Signer::new(&ctx, payload.as_slice(), Mode::Inline)
        .add_signer(&key)
        .compression(Compression::Zip, 6)
        .build_to_memory()
        .expect("sign compressed message");

    // A limit below the decompressed size must fail processing.
    let mut op = VerifyOp::inline(
        &ctx,
        signed.as_slice(),
        Output::to_null().expect("null output"),
    )
    .expect("verify op");
    op.set_output_limit(1024 * 1024).expect("set limit");
    let err = match op.execute() {
        Ok(_) => panic!("limit must be enforced"),
        Err(err) => err,
    };
    assert_ne!(err.kind(), ErrorKind::Success);

    // Zero disables the limit and the message verifies.
    let mut op = VerifyOp::inline(
        &ctx,
        signed.as_slice(),
        Output::to_null().expect("null output"),
    )
    .expect("verify op");
    op.set_output_limit(0).expect("disable limit");
    let result = op.execute().expect("unlimited verification");
    assert!(result.any_valid().expect("valid check"));
}

// --- rnp_key_protect_ex -----------------------------------------------------

#[test]
fn key_protect_ex_roundtrip() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "protectex <pe@example.com>");
    assert!(!key.is_protected().unwrap());

    key.protect_ex(
        &ProtectExOptions::new()
            .password("secret-pass")
            .cipher(Cipher::Aes256)
            .hash(Hash::Sha256)
            .s2k_type(S2kType::IteratedAndSalted),
    )
    .expect("protect_ex");

    assert!(key.is_protected().unwrap());
    assert!(key.is_locked().unwrap());
    assert!(key.unlock(Some("wrong password")).is_err());
    key.unlock(Some("secret-pass")).expect("unlock");
    assert!(!key.is_locked().unwrap());
}

#[test]
fn key_protect_ex_rejects_invalid_mode() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "protectex-bad <peb@example.com>");
    let err = key
        .protect_ex(
            &ProtectExOptions::new()
                .password("secret-pass")
                .mode("NOT-A-CIPHER-MODE"),
        )
        .expect_err("invalid cipher mode must fail");
    assert_eq!(err.kind(), ErrorKind::BadParameters);
}

#[cfg(feature = "crypto-refresh")]
#[test]
fn key_protect_ex_argon2_aead_roundtrip() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "argon2 <argon2@example.com>");
    key.protect_ex(
        &ProtectExOptions::new()
            .password("argon-pass")
            .cipher(Cipher::Aes256)
            .aead(rnp::AeadType::Ocb)
            .s2k_type(S2kType::Argon2)
            .argon2(1, 1, 8192),
    )
    .expect("protect_ex with Argon2 + AEAD");
    assert!(key.is_protected().unwrap());
    assert!(key.unlock(Some("wrong password")).is_err());
    key.unlock(Some("argon-pass")).expect("unlock");
}

#[cfg(not(feature = "crypto-refresh"))]
#[test]
fn key_protect_ex_argon2_requires_crypto_refresh() {
    let ctx = Context::new().expect("ctx");
    let key = signing_key(&ctx, "argon2-off <argon2-off@example.com>");
    let err = key
        .protect_ex(
            &ProtectExOptions::new()
                .password("argon-pass")
                .cipher(Cipher::Aes256)
                .s2k_type(S2kType::Argon2),
        )
        .expect_err("Argon2 requires a crypto-refresh build");
    assert_eq!(err.kind(), ErrorKind::NotSupported);
}

// --- rnp_entropy_* ----------------------------------------------------------

#[test]
fn entropy_human_readable_roundtrip() {
    let ctx = Context::new().expect("ctx");
    let params = EntropyEncodingParams::new();
    let encoded = encode_human_readable(&ctx, &params).expect("encode");

    // 256 bits at 4 bits per hex character.
    assert_eq!(encoded.flat.len(), 64);
    assert!(encoded.flat.chars().all(|c| c.is_ascii_hexdigit()));

    let decoded = decode_human_readable(&encoded.structured, &params).expect("decode");
    assert_eq!(decoded, encoded.flat);
    validate_human_readable(&encoded.structured, &params).expect("validate");

    // Flip a payload character; the checksum must reject the form.
    let mut tampered = encoded.structured.clone().into_bytes();
    for byte in tampered.iter_mut().rev() {
        if byte.is_ascii_hexdigit() {
            *byte = if *byte == b'0' { b'1' } else { b'0' };
            break;
        }
    }
    let tampered = String::from_utf8(tampered).expect("utf8");
    let err = validate_human_readable(&tampered, &params).expect_err("checksum must fail");
    assert_eq!(err.kind(), ErrorKind::SignatureInvalid);
    let err = decode_human_readable(&tampered, &params).expect_err("checksum must fail");
    assert_eq!(err.kind(), ErrorKind::SignatureInvalid);
}

#[test]
fn entropy_custom_alphabet_and_reordered_groups() {
    let ctx = Context::new().expect("ctx");
    let params = EntropyEncodingParams::new()
        .alphabet("0123456789HKNPWX")
        .entropy_bits(256)
        .group_size(4);
    let encoded = encode_human_readable(&ctx, &params).expect("encode");
    assert!(encoded.flat.chars().all(|c| "0123456789HKNPWX".contains(c)));
    assert_eq!(
        decode_human_readable(&encoded.structured, &params).expect("decode"),
        encoded.flat
    );

    // Groups are identified, so re-entering them out of order decodes the
    // same flat form.
    let mut groups: Vec<&str> = encoded.structured.split(' ').collect();
    assert!(groups.len() >= 3, "expected checksum + data groups");
    groups.swap(1, 2);
    let reordered = groups.join(" ");
    assert_eq!(
        decode_human_readable(&reordered, &params).expect("decode reordered"),
        encoded.flat
    );
}

#[test]
fn entropy_invalid_params_map_to_bad_parameters() {
    let ctx = Context::new().expect("ctx");
    let bad = EntropyEncodingParams::new()
        .alphabet("ABC")
        .entropy_bits(256)
        .group_size(4);
    let err = encode_human_readable(&ctx, &bad).expect_err("invalid alphabet");
    assert_eq!(err.kind(), ErrorKind::BadParameters);
    let err = validate_human_readable("!0000 00000", &bad).expect_err("invalid params");
    assert_eq!(err.kind(), ErrorKind::BadParameters);
}

// --- rnp_backup_archive_* ---------------------------------------------------

#[test]
fn backup_archive_roundtrip() {
    let src = Context::new().expect("src ctx");
    let backup_key = signing_key(&src, "backed-up <bu@example.com>");
    let signing = signing_key(&src, "signer <signer@example.com>");
    let encryption = encryption_key(&src, "encryptor <enc@example.com>");

    let params = BackupArchiveParams::new()
        .cipher(Cipher::Aes256)
        .hash(Hash::Sha256);
    let archive = create_backup_archive(&src, &[&backup_key], &signing, &encryption, &params)
        .expect("create archive");
    assert!(!archive.is_empty());

    // Export the envelope keys for a fresh context (simulating device loss).
    let enc_secret = encryption
        .export(ExportFlags::SECRET | ExportFlags::SUBKEYS | ExportFlags::ARMORED)
        .expect("export encryption secret key");
    let sign_public = signing
        .export(ExportFlags::PUBLIC | ExportFlags::SUBKEYS | ExportFlags::ARMORED)
        .expect("export signing public key");

    let dst = Context::new().expect("dst ctx");
    dst.import_keys(&enc_secret, LoadSaveFlags::SECRET)
        .expect("import encryption secret");
    dst.import_keys(&sign_public, LoadSaveFlags::PUBLIC)
        .expect("import signing public");

    let decryption_key = dst
        .find_key(KeyIdentifier::Userid("encryptor <enc@example.com>"))
        .expect("find decryption key")
        .expect("decryption key present");
    let signing_pub_key = dst
        .find_key(KeyIdentifier::Userid("signer <signer@example.com>"))
        .expect("find signing public key")
        .expect("signing public key present");

    load_backup_archive(&dst, &archive, &decryption_key, &signing_pub_key).expect("load archive");

    let recovered = dst
        .find_key(KeyIdentifier::Userid("backed-up <bu@example.com>"))
        .expect("find recovered key")
        .expect("recovered key imported");
    assert!(recovered.have_secret().expect("secret status"));
    assert_eq!(
        recovered.fingerprint().expect("fingerprint"),
        backup_key.fingerprint().expect("fingerprint")
    );
}

#[test]
fn backup_archive_requires_at_least_one_key() {
    let ctx = Context::new().expect("ctx");
    let signing = signing_key(&ctx, "signer <signer@example.com>");
    let encryption = encryption_key(&ctx, "encryptor <enc@example.com>");
    let err = create_backup_archive(
        &ctx,
        &[],
        &signing,
        &encryption,
        &BackupArchiveParams::new(),
    )
    .expect_err("empty key list must fail");
    assert_eq!(err.kind(), ErrorKind::BadParameters);
}
