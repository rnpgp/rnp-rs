//! Cross-binding OpenPGP conformance corpus runner (`rnpgp/rnp#2984`).
//!
//! Loads `conformance/v1/manifest.json` next to this crate and executes every
//! case whose operation and required capability tags are supported by this
//! binding. Cases that require a feature the linked librnp does not provide
//! are skipped with a visible message; every executed case must match all of
//! its expected values.

use std::fs;
use std::path::{Path, PathBuf};

use rnp::{
    AeadType, Context, Encryptor, FeatureType, Key, KeyIdentifier, KeyUsage, KeyringFormat,
    LoadSaveFlags, Output, SecurityFlags, SecurityLevel, SecurityRule,
};

const CORPUS_VERSION: &str = "v1";

const SUPPORTED_OPERATIONS: &[&str] = &[
    "parse_certificate",
    "verify_detached",
    "sign_detached_roundtrip",
    "encrypt_decrypt_roundtrip",
    "decrypt",
    "verify_receipt",
    "policy_override",
];

type CaseResult<T = ()> = Result<T, String>;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn manifest_version_is_1() {
    let manifest = Manifest::load();
    for case in manifest.cases() {
        let operation = case
            .str_field("operation")
            .unwrap_or_else(|| panic!("manifest case has no operation: {case:?}"));
        assert!(
            SUPPORTED_OPERATIONS.contains(&operation),
            "manifest case {:?} has unsupported operation {operation:?}",
            case.str_field("id").unwrap_or("<unnamed>")
        );
    }
}

#[test]
fn parse_certificate_corpus() {
    run_operation("parse_certificate", parse_certificate_case);
}

#[test]
fn verify_detached_corpus() {
    run_operation("verify_detached", verify_detached_case);
}

#[test]
fn sign_detached_roundtrip_corpus() {
    run_operation("sign_detached_roundtrip", sign_detached_roundtrip_case);
}

#[test]
fn encrypt_decrypt_roundtrip_corpus() {
    run_operation("encrypt_decrypt_roundtrip", encrypt_decrypt_roundtrip_case);
}

#[test]
fn decrypt_corpus() {
    run_operation("decrypt", decrypt_case);
}

#[test]
fn verify_receipt_corpus() {
    run_operation("verify_receipt", verify_receipt_case);
}

#[test]
fn policy_override_corpus() {
    run_operation("policy_override", policy_override_case);
}

// ---------------------------------------------------------------------------
// Manifest, cases and capability probing
// ---------------------------------------------------------------------------

struct Manifest {
    corpus_dir: PathBuf,
    json: json::Value,
}

impl Manifest {
    fn load() -> Self {
        let corpus_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("conformance")
            .join(CORPUS_VERSION);
        let manifest_path = corpus_dir.join("manifest.json");
        let text = fs::read_to_string(&manifest_path).unwrap_or_else(|error| {
            panic!(
                "cannot read conformance manifest {}: {error}",
                manifest_path.display()
            )
        });
        let json = json::parse(&text).unwrap_or_else(|error| {
            panic!(
                "cannot parse conformance manifest {}: {error}",
                manifest_path.display()
            )
        });
        let version = json
            .get("version")
            .and_then(json::Value::as_u64)
            .unwrap_or_else(|| panic!("conformance manifest has no integer version field"));
        assert_eq!(
            version, 1,
            "unsupported conformance manifest version {version}; expected 1"
        );
        Self { corpus_dir, json }
    }

    fn cases(&self) -> &[json::Value] {
        self.json
            .get("cases")
            .and_then(json::Value::as_array)
            .unwrap_or_else(|| panic!("conformance manifest has no cases array"))
    }
}

struct Case<'a> {
    json: &'a json::Value,
    corpus_dir: &'a Path,
}

impl Case<'_> {
    fn id(&self) -> &str {
        self.json.str_field("id").unwrap_or("<case without id>")
    }

    fn required_capabilities(&self) -> Vec<&str> {
        self.json
            .get("capabilities")
            .and_then(json::Value::as_array)
            .map(|items| items.iter().filter_map(json::Value::as_str).collect())
            .unwrap_or_default()
    }

    fn has_capability(&self, tag: &str) -> bool {
        self.required_capabilities().contains(&tag)
    }

    fn expect(&self) -> CaseResult<&json::Value> {
        self.json
            .get("expect")
            .ok_or_else(|| "case has no expect object".to_string())
    }

    fn expect_error(&self) -> bool {
        self.json.bool_field("expect_error").unwrap_or(false)
    }

    fn read(&self, field: &str) -> CaseResult<Vec<u8>> {
        let relative = self
            .json
            .str_field(field)
            .ok_or_else(|| format!("case is missing the {field:?} path"))?;
        let path = self.corpus_dir.join(relative);
        fs::read(&path)
            .map_err(|error| format!("cannot read {field} file {}: {error}", path.display()))
    }
}

fn run_operation(operation: &str, handler: fn(&Case<'_>) -> CaseResult) {
    let manifest = Manifest::load();
    let capabilities = Capabilities::detect();
    let mut passed = 0usize;
    let mut skipped = 0usize;
    let mut failures = Vec::new();

    for case_json in manifest.cases() {
        let case_operation = case_json.str_field("operation").unwrap_or_default();
        if case_operation != operation {
            continue;
        }
        let case = Case {
            json: case_json,
            corpus_dir: manifest.corpus_dir.as_path(),
        };
        let missing: Vec<&str> = case
            .required_capabilities()
            .into_iter()
            .filter(|tag| !capabilities.supports(tag))
            .collect();
        if !missing.is_empty() {
            eprintln!(
                "SKIP conformance case {}: unsupported capability tag(s): {}",
                case.id(),
                missing.join(", ")
            );
            skipped += 1;
            continue;
        }
        match handler(&case) {
            Ok(()) => passed += 1,
            Err(error) => failures.push(format!("{}: {error}", case.id())),
        }
    }

    eprintln!(
        "conformance {operation}: {passed} passed, {skipped} skipped, {} failed",
        failures.len()
    );
    if !failures.is_empty() {
        panic!(
            "conformance {operation} failures ({} case(s)):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}

/// Features the binding is built with and the linked librnp exposes at
/// runtime. A Cargo feature only widens the Rust API surface; the C library
/// must also have been built with the matching CMake switch.
struct Capabilities {
    crypto_refresh: bool,
    pqc: bool,
    aead: bool,
    security_rules: bool,
}

impl Capabilities {
    fn detect() -> Self {
        let crypto_refresh = cfg!(feature = "crypto-refresh")
            && supports_public_key_algorithm("ED448")
            && supports_public_key_algorithm("X448");
        let pqc = cfg!(feature = "pqc")
            && supports_public_key_algorithm("ML-DSA-65+ED25519")
            && supports_public_key_algorithm("ML-KEM-768+X25519");
        let aead = rnp::supports_feature(FeatureType::AeadAlgorithm, "OCB").unwrap_or(false);
        Self {
            crypto_refresh,
            pqc,
            aead,
            security_rules: true,
        }
    }

    fn supports(&self, tag: &str) -> bool {
        match tag {
            "crypto-refresh" => self.crypto_refresh,
            "pqc" => self.pqc,
            "aead" => self.aead,
            "security-rules" => self.security_rules,
            _ => false,
        }
    }
}

fn supports_public_key_algorithm(name: &str) -> bool {
    rnp::supports_feature(FeatureType::PublicKeyAlgorithm, name).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn find_primary_key<'ctx>(ctx: &'ctx Context) -> CaseResult<Key<'ctx>> {
    let fingerprints: Vec<String> = ctx
        .identifiers(rnp::IdentifierKind::Fingerprint)
        .map_err(|error| format!("fingerprint iterator: {error}"))?
        .collect();
    for fingerprint in fingerprints {
        let key = ctx
            .find_key(KeyIdentifier::Fingerprint(&fingerprint))
            .map_err(|error| format!("find key {fingerprint}: {error}"))?;
        if let Some(key) = key
            && key
                .is_primary()
                .map_err(|error| format!("primary check for {fingerprint}: {error}"))?
        {
            return Ok(key);
        }
    }
    Err("no primary key found in the keyring".to_string())
}

fn check_fingerprint(label: &str, actual: &str, expected: &str) -> CaseResult {
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(format!(
            "{label} mismatch: expected {}, got {}",
            expected.to_ascii_uppercase(),
            actual.to_ascii_uppercase()
        ))
    }
}

fn load_certificate(ctx: &Context, certificate: &[u8]) -> CaseResult<()> {
    ctx.load_keys(KeyringFormat::Gpg, certificate, LoadSaveFlags::PUBLIC)
        .map_err(|error| format!("load certificate: {error}"))
}

fn load_secret_key(ctx: &Context, secret_key: &[u8]) -> CaseResult<()> {
    ctx.load_keys(
        KeyringFormat::Gpg,
        secret_key,
        LoadSaveFlags::PUBLIC | LoadSaveFlags::SECRET,
    )
    .map_err(|error| format!("load secret key: {error}"))
}

enum DetachedOutcome {
    Valid { signer_fingerprint: String },
    Rejected { reason: String },
    Inconsistent(String),
}

fn verify_detached_outcome(ctx: &Context, data: &[u8], signature: &[u8]) -> DetachedOutcome {
    let result = match rnp::verify_detached(ctx, data, signature) {
        Ok(result) => result,
        Err(error) => {
            return DetachedOutcome::Rejected {
                reason: error.to_string(),
            };
        }
    };
    let signatures = match result.signatures() {
        Ok(signatures) => signatures,
        Err(error) => {
            return DetachedOutcome::Rejected {
                reason: format!("signatures could not be enumerated: {error}"),
            };
        }
    };
    let count = signatures.len();
    for signature in signatures {
        if !signature.status_is_valid() {
            continue;
        }
        let key = match signature.key() {
            Ok(Some(key)) => key,
            Ok(None) => {
                return DetachedOutcome::Inconsistent(
                    "valid signature has no signer key in the keyring".to_string(),
                );
            }
            Err(error) => {
                return DetachedOutcome::Inconsistent(format!("signer key lookup: {error}"));
            }
        };
        let fingerprint = match key.fingerprint() {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                return DetachedOutcome::Inconsistent(format!("signer fingerprint: {error}"));
            }
        };
        return DetachedOutcome::Valid {
            signer_fingerprint: fingerprint.to_ascii_uppercase(),
        };
    }
    DetachedOutcome::Rejected {
        reason: format!("no valid signature among {count} signature(s)"),
    }
}

fn check_detached_expectation(
    ctx: &Context,
    data: &[u8],
    signature: &[u8],
    expect: &json::Value,
) -> CaseResult {
    let want_valid = expect
        .bool_field("valid")
        .ok_or_else(|| "expect.valid is missing or not a boolean".to_string())?;
    let expected_fingerprint = if want_valid {
        Some(
            expect
                .str_field("signer_fingerprint")
                .ok_or_else(|| "expect.signer_fingerprint is missing".to_string())?,
        )
    } else {
        None
    };
    match verify_detached_outcome(ctx, data, signature) {
        DetachedOutcome::Valid { signer_fingerprint } => {
            if !want_valid {
                return Err(format!(
                    "signature verified unexpectedly (signer {signer_fingerprint}); expected invalid"
                ));
            }
            if let Some(expected) = expected_fingerprint {
                check_fingerprint("signer_fingerprint", &signer_fingerprint, expected)?;
            }
            Ok(())
        }
        DetachedOutcome::Rejected { reason } => {
            if want_valid {
                Err(format!("signature did not verify: {reason}"))
            } else {
                Ok(())
            }
        }
        DetachedOutcome::Inconsistent(message) => {
            if want_valid {
                Err(message)
            } else {
                Err(format!("unexpected verification state: {message}"))
            }
        }
    }
}

#[cfg(feature = "crypto-refresh")]
fn configure_aead(encryptor: Encryptor<'_>) -> Encryptor<'_> {
    // RFC 9580 v6 PKESK requires an AEAD-protected v2 SEIPD payload.
    encryptor.aead(AeadType::Ocb).enable_pkesk_v6()
}

#[cfg(not(feature = "crypto-refresh"))]
fn configure_aead(encryptor: Encryptor<'_>) -> Encryptor<'_> {
    encryptor.aead(AeadType::Ocb)
}

fn feature_type_from_manifest(name: &str) -> CaseResult<FeatureType> {
    match name {
        "hash algorithm" | "hash" => Ok(FeatureType::HashAlgorithm),
        "symmetric algorithm" | "symmetric" => Ok(FeatureType::SymmetricAlgorithm),
        "public key algorithm" | "public-key" => Ok(FeatureType::PublicKeyAlgorithm),
        "aead algorithm" | "aead" => Ok(FeatureType::AeadAlgorithm),
        "protection mode" => Ok(FeatureType::ProtectionMode),
        "compression algorithm" => Ok(FeatureType::CompressionAlgorithm),
        "elliptic curve" => Ok(FeatureType::Curve),
        other => Err(format!("unsupported security rule type {other:?}")),
    }
}

fn security_rule_from_manifest(rule: &json::Value) -> CaseResult<SecurityRule> {
    let type_name = rule
        .str_field("type")
        .ok_or_else(|| "rule.type is missing".to_string())?;
    let feature_type = feature_type_from_manifest(type_name)?;
    let name = rule
        .str_field("name")
        .ok_or_else(|| "rule.name is missing".to_string())?;
    let level_name = rule
        .str_field("level")
        .ok_or_else(|| "rule.level is missing".to_string())?;
    let level = match level_name {
        "default" => SecurityLevel::Default,
        "insecure" => SecurityLevel::Insecure,
        "prohibited" | "disabled" => SecurityLevel::Prohibited,
        other => return Err(format!("unsupported security rule level {other:?}")),
    };
    let mut flags = SecurityFlags::empty();
    if rule.bool_field("override").unwrap_or(false) {
        flags = flags | SecurityFlags::OVERRIDE;
    }
    let mut parsed = SecurityRule::new(level, flags, feature_type, name);
    if let Some(from) = rule.get("from").and_then(json::Value::as_u64) {
        parsed.from = from;
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn parse_certificate_case(case: &Case<'_>) -> CaseResult {
    let certificate = case.read("certificate")?;
    let ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    let loaded = ctx.load_keys(
        KeyringFormat::Gpg,
        certificate.as_slice(),
        LoadSaveFlags::PUBLIC,
    );
    if case.expect_error() {
        return match loaded {
            Err(_) => Ok(()),
            Ok(()) => {
                Err("expected certificate import to fail, but librnp accepted it".to_string())
            }
        };
    }
    loaded.map_err(|error| format!("load certificate: {error}"))?;
    let key = find_primary_key(&ctx)?;
    let expect = case.expect()?;

    let expected_fingerprint = expect
        .str_field("fingerprint")
        .ok_or_else(|| "expect.fingerprint is missing".to_string())?;
    let actual_fingerprint = key
        .fingerprint()
        .map_err(|error| format!("primary fingerprint: {error}"))?;
    check_fingerprint("fingerprint", &actual_fingerprint, expected_fingerprint)?;

    let expected_version = expect
        .get("version")
        .and_then(json::Value::as_u64)
        .ok_or_else(|| "expect.version is missing or not an integer".to_string())?;
    let actual_version = key
        .version()
        .map_err(|error| format!("key version: {error}"))?;
    if u64::from(actual_version) != expected_version {
        return Err(format!(
            "version mismatch: expected {expected_version}, got {actual_version}"
        ));
    }

    let expected_algorithm = expect
        .str_field("algorithm")
        .ok_or_else(|| "expect.algorithm is missing".to_string())?;
    let actual_algorithm = key
        .alg()
        .map_err(|error| format!("key algorithm: {error}"))?;
    if actual_algorithm != expected_algorithm {
        return Err(format!(
            "algorithm mismatch: expected {expected_algorithm:?}, got {actual_algorithm:?}"
        ));
    }

    let expected_userid = expect
        .str_field("userid")
        .ok_or_else(|| "expect.userid is missing".to_string())?;
    let uids = key
        .uids()
        .map_err(|error| format!("key user IDs: {error}"))?;
    let mut userid_strings = Vec::with_capacity(uids.len());
    for uid in &uids {
        userid_strings.push(
            uid.data_string()
                .map_err(|error| format!("user ID data: {error}"))?,
        );
    }
    if !userid_strings.iter().any(|uid| uid == expected_userid) {
        return Err(format!(
            "userid mismatch: expected {expected_userid:?} in {userid_strings:?}"
        ));
    }

    let expected_subkeys = expect
        .get("subkey_algorithms")
        .and_then(json::Value::as_array)
        .ok_or_else(|| "expect.subkey_algorithms is missing or not an array".to_string())?;
    let expected_subkeys: Vec<String> = expected_subkeys
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "expect.subkey_algorithms contains a non-string".to_string())
        })
        .collect::<Result<_, _>>()?;
    let subkeys = key
        .subkeys()
        .map_err(|error| format!("key subkeys: {error}"))?;
    let mut actual_subkeys = Vec::with_capacity(subkeys.len());
    for subkey in &subkeys {
        actual_subkeys.push(
            subkey
                .alg()
                .map_err(|error| format!("subkey algorithm: {error}"))?,
        );
    }
    if actual_subkeys != expected_subkeys {
        return Err(format!(
            "subkey algorithms mismatch: expected {expected_subkeys:?}, got {actual_subkeys:?}"
        ));
    }
    Ok(())
}

fn verify_detached_case(case: &Case<'_>) -> CaseResult {
    let certificate = case.read("certificate")?;
    let data = case.read("data")?;
    let signature = case.read("signature")?;
    let expect = case.expect()?;
    let ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_certificate(&ctx, &certificate)?;
    check_detached_expectation(&ctx, &data, &signature, expect)
}

fn sign_detached_roundtrip_case(case: &Case<'_>) -> CaseResult {
    let secret_key = case.read("secret_key")?;
    let certificate = case.read("certificate")?;
    let data = case.read("data")?;
    let expect = case.expect()?;
    let expected_fingerprint = expect
        .str_field("signer_fingerprint")
        .ok_or_else(|| "expect.signer_fingerprint is missing".to_string())?;

    let sign_ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_secret_key(&sign_ctx, &secret_key)?;
    let primary = find_primary_key(&sign_ctx)?;
    if !primary
        .have_secret()
        .map_err(|error| format!("secret key check: {error}"))?
    {
        return Err("loaded primary key carries no secret material".to_string());
    }
    let signing_key = primary
        .default_key_for(KeyUsage::Sign)
        .map_err(|error| format!("default signing key: {error}"))?
        .ok_or_else(|| "no signing-capable key in the secret keyring".to_string())?;
    let signature = rnp::sign_detached(&sign_ctx, &data, &signing_key)
        .map_err(|error| format!("sign detached: {error}"))?;
    if signature.is_empty() {
        return Err("sign_detached returned an empty signature".to_string());
    }

    let verify_ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_certificate(&verify_ctx, &certificate)?;
    match verify_detached_outcome(&verify_ctx, &data, &signature) {
        DetachedOutcome::Valid { signer_fingerprint } => check_fingerprint(
            "signer_fingerprint",
            &signer_fingerprint,
            expected_fingerprint,
        ),
        DetachedOutcome::Rejected { reason } => {
            Err(format!("round-trip signature did not verify: {reason}"))
        }
        DetachedOutcome::Inconsistent(message) => {
            Err(format!("round-trip signature verification: {message}"))
        }
    }
}

fn encrypt_decrypt_roundtrip_case(case: &Case<'_>) -> CaseResult {
    let secret_key = case.read("secret_key")?;
    let certificate = case.read("certificate")?;
    let plaintext = case.read("data")?;
    let expect = case.expect()?;

    let encrypt_ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_certificate(&encrypt_ctx, &certificate)?;
    let recipient = find_primary_key(&encrypt_ctx)?;
    let encryptor = Encryptor::new(&encrypt_ctx, plaintext.as_slice())
        .map_err(|error| format!("encryptor: {error}"))?
        .add_recipient(&recipient);
    // Cases tagged `aead` exercise the RFC 9580 v2 SEIPD container.
    let encryptor = if case.has_capability("aead") {
        configure_aead(encryptor)
    } else {
        encryptor
    };
    let mut output = Output::to_memory().map_err(|error| format!("memory output: {error}"))?;
    encryptor
        .build(&mut output)
        .map_err(|error| format!("encrypt: {error}"))?;
    let ciphertext = output
        .into_bytes()
        .map_err(|error| format!("read ciphertext: {error}"))?;

    let decrypt_ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_secret_key(&decrypt_ctx, &secret_key)?;
    let recovered = rnp::decrypt(&decrypt_ctx, ciphertext.as_slice())
        .map_err(|error| format!("decrypt: {error}"))?;

    let expected_path = expect
        .str_field("plaintext")
        .ok_or_else(|| "expect.plaintext is missing".to_string())?;
    let expected = fs::read(case.corpus_dir.join(expected_path))
        .map_err(|error| format!("cannot read expected plaintext {expected_path}: {error}"))?;
    if recovered != expected {
        return Err(format!(
            "decrypted plaintext mismatch ({} bytes, expected {} bytes)",
            recovered.len(),
            expected.len()
        ));
    }
    Ok(())
}

fn decrypt_case(case: &Case<'_>) -> CaseResult {
    let secret_key = case.read("secret_key")?;
    let ciphertext = case.read("ciphertext")?;
    let ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_secret_key(&ctx, &secret_key)?;
    let result = rnp::decrypt(&ctx, ciphertext.as_slice());
    if case.expect_error() {
        return match result {
            Err(_) => Ok(()),
            Ok(plaintext) => Err(format!(
                "expected decryption error, got {} plaintext bytes",
                plaintext.len()
            )),
        };
    }
    let plaintext = result.map_err(|error| format!("decrypt: {error}"))?;
    let expect = case.expect()?;
    let expected_path = expect
        .str_field("plaintext")
        .ok_or_else(|| "expect.plaintext is missing".to_string())?;
    let expected = fs::read(case.corpus_dir.join(expected_path))
        .map_err(|error| format!("cannot read expected plaintext {expected_path}: {error}"))?;
    if plaintext != expected {
        return Err(format!(
            "decrypted plaintext mismatch ({} bytes, expected {} bytes)",
            plaintext.len(),
            expected.len()
        ));
    }
    Ok(())
}

fn verify_receipt_case(case: &Case<'_>) -> CaseResult {
    let certificate = case.read("certificate")?;
    let receipt = case.read("receipt")?;
    let signature = case.read("signature")?;
    let expect = case.expect()?;
    let ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    load_certificate(&ctx, &certificate)?;
    check_detached_expectation(&ctx, &receipt, &signature, expect)?;

    let receipt_text = std::str::from_utf8(&receipt)
        .map_err(|error| format!("receipt is not valid UTF-8: {error}"))?;
    let required = expect
        .get("contains")
        .and_then(json::Value::as_array)
        .ok_or_else(|| "expect.contains is missing or not an array".to_string())?;
    for needle in required {
        let needle = needle
            .as_str()
            .ok_or_else(|| "expect.contains contains a non-string".to_string())?;
        if !receipt_text.contains(needle) {
            return Err(format!(
                "receipt does not contain required substring {needle:?}"
            ));
        }
    }
    Ok(())
}

fn policy_override_case(case: &Case<'_>) -> CaseResult {
    let certificate = case.read("certificate")?;
    let data = case.read("data")?;
    let signature = case.read("signature")?;
    let rule_json = case
        .json
        .get("rule")
        .ok_or_else(|| "case has no rule object".to_string())?;
    let rule = security_rule_from_manifest(rule_json)?;
    let expect = case.expect()?;

    // The override only proves anything if the default profile rejects the
    // fixture first.
    {
        let baseline_ctx = Context::new().map_err(|error| format!("context: {error}"))?;
        load_certificate(&baseline_ctx, &certificate)?;
        match verify_detached_outcome(&baseline_ctx, &data, &signature) {
            DetachedOutcome::Rejected { .. } => {}
            DetachedOutcome::Valid { signer_fingerprint } => {
                return Err(format!(
                    "signature was accepted by the default profile (signer {signer_fingerprint}); cannot verify override"
                ));
            }
            DetachedOutcome::Inconsistent(message) => {
                return Err(format!("baseline verification: {message}"));
            }
        }
    }

    let ctx = Context::new().map_err(|error| format!("context: {error}"))?;
    ctx.add_security_rule(&rule)
        .map_err(|error| format!("add_security_rule: {error}"))?;
    load_certificate(&ctx, &certificate)?;
    check_detached_expectation(&ctx, &data, &signature, expect)
}

// ---------------------------------------------------------------------------
// Minimal JSON parser (test-only; avoids pulling in a JSON crate)
// ---------------------------------------------------------------------------

mod json {
    #[derive(Debug)]
    pub enum Value {
        Null,
        Bool(bool),
        Number(f64),
        String(String),
        Array(Vec<Value>),
        Object(Vec<(String, Value)>),
    }

    impl Value {
        pub fn get(&self, key: &str) -> Option<&Value> {
            match self {
                Value::Object(entries) => entries
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value),
                _ => None,
            }
        }

        pub fn as_str(&self) -> Option<&str> {
            match self {
                Value::String(value) => Some(value),
                _ => None,
            }
        }

        pub fn as_u64(&self) -> Option<u64> {
            match self {
                Value::Number(value)
                    if value.is_finite()
                        && *value >= 0.0
                        && value.fract() == 0.0
                        && *value <= u64::MAX as f64 =>
                {
                    Some(*value as u64)
                }
                _ => None,
            }
        }

        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Value::Bool(value) => Some(*value),
                _ => None,
            }
        }

        pub fn as_array(&self) -> Option<&[Value]> {
            match self {
                Value::Array(items) => Some(items),
                _ => None,
            }
        }

        pub fn str_field(&self, key: &str) -> Option<&str> {
            self.get(key).and_then(Value::as_str)
        }

        pub fn bool_field(&self, key: &str) -> Option<bool> {
            self.get(key).and_then(Value::as_bool)
        }
    }

    pub fn parse(input: &str) -> Result<Value, String> {
        let mut parser = Parser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        parser.skip_whitespace();
        let value = parser.value()?;
        parser.skip_whitespace();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing data at byte {}", parser.pos));
        }
        Ok(value)
    }

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl Parser<'_> {
        fn skip_whitespace(&mut self) {
            while let Some(byte) = self.peek() {
                if !matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                    break;
                }
                self.pos += 1;
            }
        }

        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn value(&mut self) -> Result<Value, String> {
            self.skip_whitespace();
            match self.peek() {
                Some(b'{') => self.object(),
                Some(b'[') => self.array(),
                Some(b'"') => self.string().map(Value::String),
                Some(b't') => self.literal("true", Value::Bool(true)),
                Some(b'f') => self.literal("false", Value::Bool(false)),
                Some(b'n') => self.literal("null", Value::Null),
                Some(byte) if byte == b'-' || byte.is_ascii_digit() => self.number(),
                Some(byte) => Err(format!(
                    "unexpected byte {:?} at offset {}",
                    byte as char, self.pos
                )),
                None => Err(format!("unexpected end of input at offset {}", self.pos)),
            }
        }

        fn literal(&mut self, word: &str, value: Value) -> Result<Value, String> {
            if self.bytes[self.pos..].starts_with(word.as_bytes()) {
                self.pos += word.len();
                Ok(value)
            } else {
                Err(format!("invalid literal at offset {}", self.pos))
            }
        }

        fn object(&mut self) -> Result<Value, String> {
            self.pos += 1;
            let mut entries = Vec::new();
            self.skip_whitespace();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Value::Object(entries));
            }
            loop {
                self.skip_whitespace();
                let key = self.string()?;
                self.skip_whitespace();
                if self.peek() != Some(b':') {
                    return Err(format!("expected ':' at offset {}", self.pos));
                }
                self.pos += 1;
                let value = self.value()?;
                entries.push((key, value));
                self.skip_whitespace();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(Value::Object(entries));
                    }
                    _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
                }
            }
        }

        fn array(&mut self) -> Result<Value, String> {
            self.pos += 1;
            let mut items = Vec::new();
            self.skip_whitespace();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(Value::Array(items));
            }
            loop {
                let value = self.value()?;
                items.push(value);
                self.skip_whitespace();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(Value::Array(items));
                    }
                    _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
                }
            }
        }

        fn string(&mut self) -> Result<String, String> {
            if self.peek() != Some(b'"') {
                return Err(format!("expected string at offset {}", self.pos));
            }
            self.pos += 1;
            let mut result = String::new();
            loop {
                let byte = self
                    .peek()
                    .ok_or_else(|| "unterminated string".to_string())?;
                self.pos += 1;
                match byte {
                    b'"' => return Ok(result),
                    b'\\' => self.escape(&mut result)?,
                    0x00..=0x1f => {
                        return Err(format!("unescaped control byte at offset {}", self.pos - 1));
                    }
                    0x20..=0x7f => result.push(byte as char),
                    _ => {
                        let start = self.pos - 1;
                        let rest = std::str::from_utf8(&self.bytes[start..])
                            .map_err(|_| format!("invalid UTF-8 at offset {start}"))?;
                        let character = rest
                            .chars()
                            .next()
                            .ok_or_else(|| format!("invalid UTF-8 sequence at offset {start}"))?;
                        result.push(character);
                        self.pos = start + character.len_utf8();
                    }
                }
            }
        }

        fn escape(&mut self, result: &mut String) -> Result<(), String> {
            let escaped = self
                .peek()
                .ok_or_else(|| "unterminated escape sequence".to_string())?;
            self.pos += 1;
            match escaped {
                b'"' => result.push('"'),
                b'\\' => result.push('\\'),
                b'/' => result.push('/'),
                b'b' => result.push('\u{0008}'),
                b'f' => result.push('\u{000c}'),
                b'n' => result.push('\n'),
                b'r' => result.push('\r'),
                b't' => result.push('\t'),
                b'u' => result.push(self.unicode_escape()?),
                other => {
                    return Err(format!(
                        "invalid escape sequence \\{} at offset {}",
                        other as char,
                        self.pos - 1
                    ));
                }
            }
            Ok(())
        }

        fn unicode_escape(&mut self) -> Result<char, String> {
            let first = self.hex4()?;
            let code = if (0xd800..=0xdbff).contains(&first) {
                if self.peek() != Some(b'\\') || self.bytes.get(self.pos + 1) != Some(&b'u') {
                    return Err(format!(
                        "unpaired high surrogate \\u{first:04x} at offset {}",
                        self.pos
                    ));
                }
                self.pos += 2;
                let second = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return Err(format!(
                        "invalid low surrogate \\u{second:04x} at offset {}",
                        self.pos
                    ));
                }
                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            } else if (0xdc00..=0xdfff).contains(&first) {
                return Err(format!(
                    "unpaired low surrogate \\u{first:04x} at offset {}",
                    self.pos
                ));
            } else {
                first
            };
            char::from_u32(code).ok_or_else(|| format!("invalid Unicode code point U+{code:04X}"))
        }

        fn hex4(&mut self) -> Result<u32, String> {
            if self.pos + 4 > self.bytes.len() {
                return Err(format!("truncated \\u escape at offset {}", self.pos));
            }
            let mut value = 0u32;
            for _ in 0..4 {
                let byte = self.bytes[self.pos];
                self.pos += 1;
                let digit = match byte {
                    b'0'..=b'9' => u32::from(byte - b'0'),
                    b'a'..=b'f' => u32::from(byte - b'a') + 10,
                    b'A'..=b'F' => u32::from(byte - b'A') + 10,
                    _ => {
                        return Err(format!(
                            "invalid hex digit in \\u escape at offset {}",
                            self.pos - 1
                        ));
                    }
                };
                value = (value << 4) | digit;
            }
            Ok(value)
        }

        fn number(&mut self) -> Result<Value, String> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.peek() == Some(b'.') {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            let text = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| format!("invalid number at offset {start}"))?;
            text.parse::<f64>()
                .map(Value::Number)
                .map_err(|error| format!("invalid number {text:?} at offset {start}: {error}"))
        }
    }
}
