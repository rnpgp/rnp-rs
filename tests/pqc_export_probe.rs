//! Probe: composite-carrying key export round-trips (tebako#1187
//! upstream evidence).
//!
//! Variants A/B/D reproduce **rnpgp/rnp#2613**: a key carrying a
//! composite ML-DSA-65+ED25519 subkey exports bytes its own loader
//! refuses (`Bad format`), on the previous HEAD pin (470695b9) and on
//! main (4c705548). They are `#[ignore]`d — unignore when the upstream
//! fix lands. Variant C is the classical-only control and stays active;
//! it must never fail (a failure there is a genuine regression).

#![cfg(all(feature = "pqc", feature = "crypto-refresh"))]

use rnp::{Context, ExportFlags, KeyIdentifier, KeyringFormat, LoadSaveFlags, librnp_supports_pqc};

const MSG: &[u8] = b"composite export probe payload";

fn export_public_and_secret(ctx: &Context, fp: &str) -> (Vec<u8>, Vec<u8>) {
    let primary = ctx
        .find_key(KeyIdentifier::Fingerprint(fp))
        .expect("find")
        .expect("primary");
    let public_key = primary
        .export(ExportFlags::ARMORED | ExportFlags::PUBLIC | ExportFlags::SUBKEYS)
        .expect("public export");
    let secret_key = primary
        .export(ExportFlags::ARMORED | ExportFlags::SECRET | ExportFlags::SUBKEYS)
        .expect("secret export");
    (public_key, secret_key)
}

fn mint_primary_with_composite_sub(ctx: &Context, userid: &str) -> String {
    let json = format!(
        r#"{{
            "primary": {{"type": "EDDSA", "userid": "{userid}", "usage": ["certify"]}},
            "sub": {{"type": "ML-DSA-65+ED25519", "usage": ["sign"]}}
        }}"#
    );
    rnp::generate_key_json(ctx, &json).expect("json mint");
    let primary = ctx
        .find_key(KeyIdentifier::Userid(userid))
        .expect("find")
        .expect("primary");
    primary.fingerprint().expect("fp")
}

#[test]
fn variant_c_classical_only_control() {
    if !librnp_supports_pqc() {
        eprintln!("skipped: librnp lacks ENABLE_PQC");
        return;
    }
    let ctx = Context::new().expect("ctx");
    let json = r#"{
        "primary": {"type": "EDDSA", "userid": "variant-c <c@example.com>", "usage": ["certify"]},
        "sub": {"type": "EDDSA", "usage": ["sign"]}
    }"#;
    rnp::generate_key_json(&ctx, json).expect("json mint");
    let primary = ctx
        .find_key(KeyIdentifier::Userid("variant-c <c@example.com>"))
        .expect("find")
        .expect("primary");
    let fp = primary.fingerprint().expect("fp");
    let (public_key, secret_key) = export_public_and_secret(&ctx, &fp);
    let pub_ctx = Context::new().expect("pub ctx");
    pub_ctx
        .load_keys(KeyringFormat::Gpg, &public_key, LoadSaveFlags::PUBLIC)
        .expect("variant C public reload");
    let sec_ctx = Context::new().expect("sec ctx");
    sec_ctx
        .load_keys(
            KeyringFormat::Gpg,
            &secret_key,
            LoadSaveFlags::PUBLIC | LoadSaveFlags::SECRET,
        )
        .expect("variant C secret reload");
}

#[test]
#[ignore = "rnpgp/rnp#2613: composite-carrying key exports do not round-trip (Bad format on reload); unignore when the upstream fix lands"]
fn variant_a_pure_json_mint() {
    if !librnp_supports_pqc() {
        eprintln!("skipped: librnp lacks ENABLE_PQC");
        return;
    }
    let ctx = Context::new().expect("ctx");
    let fp = mint_primary_with_composite_sub(&ctx, "variant-a <a@example.com>");
    let primary = ctx
        .find_key(KeyIdentifier::Fingerprint(&fp))
        .expect("find")
        .expect("primary");
    let pqc_sub = primary
        .subkeys()
        .expect("subkeys")
        .into_iter()
        .find(|s| s.alg().map(|a| a == "ML-DSA-65+ED25519").unwrap_or(false))
        .expect("composite sub");
    let pqc_fp = pqc_sub.fingerprint().expect("pqc fp");

    let (public_key, secret_key) = export_public_and_secret(&ctx, &fp);
    let pub_ctx = Context::new().expect("pub ctx");
    pub_ctx
        .load_keys(KeyringFormat::Gpg, &public_key, LoadSaveFlags::PUBLIC)
        .expect("variant A public reload");
    let sec_ctx = Context::new().expect("sec ctx");
    sec_ctx
        .load_keys(
            KeyringFormat::Gpg,
            &secret_key,
            LoadSaveFlags::PUBLIC | LoadSaveFlags::SECRET,
        )
        .expect("variant A secret reload");

    let key = sec_ctx
        .find_key(KeyIdentifier::Fingerprint(&pqc_fp))
        .expect("find pqc")
        .expect("pqc key");
    let sig = rnp::sign_detached(&sec_ctx, MSG, &key).expect("pqc sign");
    rnp::verify_detached(&pub_ctx, MSG, &sig).expect("pqc verify");
}

#[test]
#[ignore = "rnpgp/rnp#2613: composite-carrying key exports do not round-trip (Bad format on reload); unignore when the upstream fix lands"]
fn variant_b_json_mint_plus_classical_attach() {
    if !librnp_supports_pqc() {
        eprintln!("skipped: librnp lacks ENABLE_PQC");
        return;
    }
    let ctx = Context::new().expect("ctx");
    let fp = mint_primary_with_composite_sub(&ctx, "variant-b <b@example.com>");

    // The classical arm via the sub-only JSON attach on the same primary
    // (the op_generate path rejects JSON-minted primaries; this JSON
    // form is the supported route).
    let attach = format!(
        r#"{{"sub": {{"type": "EDDSA", "usage": ["sign"], "primary": {{"fingerprint": "{fp}"}}}}}}"#
    );
    rnp::generate_key_json(&ctx, &attach).expect("classical attach");

    let primary = ctx
        .find_key(KeyIdentifier::Fingerprint(&fp))
        .expect("find")
        .expect("primary");
    let subs = primary.subkeys().expect("subkeys");
    let classical_sub = subs
        .iter()
        .find(|s| s.alg().map(|a| a == "EDDSA").unwrap_or(false))
        .expect("classical sub");
    let classical_fp = classical_sub.fingerprint().expect("classical fp");
    let pqc_fp = subs
        .iter()
        .find(|s| s.alg().map(|a| a == "ML-DSA-65+ED25519").unwrap_or(false))
        .expect("composite sub")
        .fingerprint()
        .expect("pqc fp");

    let (public_key, secret_key) = export_public_and_secret(&ctx, &fp);
    let pub_ctx = Context::new().expect("pub ctx");
    pub_ctx
        .load_keys(KeyringFormat::Gpg, &public_key, LoadSaveFlags::PUBLIC)
        .expect("variant B public reload");
    let sec_ctx = Context::new().expect("sec ctx");
    sec_ctx
        .load_keys(
            KeyringFormat::Gpg,
            &secret_key,
            LoadSaveFlags::PUBLIC | LoadSaveFlags::SECRET,
        )
        .expect("variant B secret reload");

    for (fp_s, label) in [(classical_fp, "classical"), (pqc_fp, "pqc")] {
        let key = sec_ctx
            .find_key(KeyIdentifier::Fingerprint(&fp_s))
            .expect("find")
            .expect("key");
        let sig = rnp::sign_detached(&sec_ctx, MSG, &key).expect("sign");
        rnp::verify_detached(&pub_ctx, MSG, &sig).expect("verify");
        eprintln!("variant B: {label} arm sign/verify OK");
    }
}

#[test]
#[ignore = "rnpgp/rnp#2613: composite-carrying key exports do not round-trip (Bad format on reload); unignore when the upstream fix lands"]
fn variant_d_binary_export_and_packet_dump() {
    if !librnp_supports_pqc() {
        eprintln!("skipped: librnp lacks ENABLE_PQC");
        return;
    }
    let ctx = Context::new().expect("ctx");
    let fp = mint_primary_with_composite_sub(&ctx, "variant-d <d@example.com>");
    let primary = ctx
        .find_key(KeyIdentifier::Fingerprint(&fp))
        .expect("find")
        .expect("primary");
    let public_bin = primary
        .export(ExportFlags::PUBLIC | ExportFlags::SUBKEYS)
        .expect("public binary export");
    // The packet dump parses the same bytes fine — the loader's deeper
    // validation rejects them, not the serializer's structure.
    rnp::dump_packets_bytes_to_json(&public_bin, Default::default())
        .expect("packet dump parses");
    let pub_ctx = Context::new().expect("pub ctx");
    pub_ctx
        .load_keys(KeyringFormat::Gpg, &public_bin, LoadSaveFlags::PUBLIC)
        .expect("variant D public binary reload");
}
