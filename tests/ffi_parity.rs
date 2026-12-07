//! FFI surface-parity enforcement.
//!
//! The safe crate's promise is full parity with librnp's public C API: every
//! function declared in `rnp.h` (as bound in `rnp-sys`) is exercised by a
//! safe wrapper in `src/`. This test keeps that promise mechanical — when
//! `rnp-sys` bindings regenerate against a newer librnp and new `rnp_*`
//! functions appear, CI fails here until each one is either wrapped or
//! consciously excluded (with a reason) in [`EXCLUDED`].
//!
//! The audit runs only inside the repository: it reads the bindings file
//! from the `rnp-sys` sibling, which is not part of the published package.
//! `scripts/parity-audit.sh` prints the same audit for humans.

use std::fs;
use std::path::{Path, PathBuf};

/// Functions consciously not wrapped, each with a reason.
///
/// Add an entry only with a justification that will still make sense a year
/// from now (e.g. "equivalent to a builder method", "added in librnp 0.19.0
/// and not wrapped yet"). An entry becomes stale — and the hygiene test
/// below fails — once the function is wrapped, or once the pinned librnp
/// stops declaring it.
const EXCLUDED: &[(&str, &str)] = &[
    // Added in librnp 0.19.0 (the pinned source). Not wrapped yet; the
    // audit fails here if one of them disappears from the pinned headers.
    (
        "rnp_backup_archive_create",
        "added in librnp 0.19.0; key backup archives are not wrapped yet",
    ),
    (
        "rnp_backup_archive_load",
        "added in librnp 0.19.0; key backup archives are not wrapped yet",
    ),
    (
        "rnp_entropy_decode_human_readable",
        "added in librnp 0.19.0; human-readable entropy is not wrapped yet",
    ),
    (
        "rnp_entropy_encode_human_readable",
        "added in librnp 0.19.0; human-readable entropy is not wrapped yet",
    ),
    (
        "rnp_entropy_encoding_validate",
        "added in librnp 0.19.0; human-readable entropy is not wrapped yet",
    ),
    (
        "rnp_get_security_rule_at",
        "added in librnp 0.19.0; security-rule enumeration is not wrapped yet",
    ),
    (
        "rnp_get_security_rule_count",
        "added in librnp 0.19.0; security-rule enumeration is not wrapped yet",
    ),
    (
        "rnp_is_fips_mode_enabled",
        "added in librnp 0.19.0; FIPS mode needs the OpenSSL backend",
    ),
    (
        "rnp_key_protect_ex",
        "added in librnp 0.19.0; Key::protect covers the 0.18.1 signature",
    ),
    // KeyBuilder defers every setter to build time and replays its own
    // vectors, so clearing a vector is exactly the C-side clear; calling
    // these on the builder's op would be a no-op by construction.
    (
        "rnp_op_generate_clear_pref_ciphers",
        "equivalent: KeyBuilder::clear_pref_cipher clears the local vector",
    ),
    (
        "rnp_op_generate_clear_pref_compression",
        "equivalent: KeyBuilder::clear_pref_compression clears the local vector",
    ),
    (
        "rnp_op_generate_clear_pref_hashes",
        "equivalent: KeyBuilder::clear_pref_hash clears the local vector",
    ),
    (
        "rnp_op_generate_clear_usage",
        "equivalent: KeyBuilder::clear_usage clears the local vector",
    ),
    (
        "rnp_op_verify_set_output_limit",
        "added in librnp 0.19.0; verification output limits are not wrapped yet",
    ),
    (
        "rnp_uid_get_photo",
        "added in librnp 0.19.0; photo user identifiers are not wrapped yet",
    ),
];

/// The `bindings-<librnp-version>.rs` that `rnp-sys` actually uses, i.e. the
/// one its build script selects pregenerated bindings by. Parsing the
/// version out of `rnp-sys/build.rs` keeps this audit on the file the
/// vendored build links against, even when an older generated file is still
/// in the directory. `None` outside the repo.
fn bindings_file() -> Option<PathBuf> {
    let build_script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rnp-sys/build.rs");
    let source = fs::read_to_string(build_script).ok()?;
    let marker = "const PREGENERATED_LIBRNP_VERSION: &str = \"";
    let version = source
        .split_once(marker)
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split_once('"'))
        .map(|(version, _)| version);
    let version = match version {
        Some(v) => v.to_string(),
        None => {
            // No pinned version in the build script: fall back to the first
            // generated file so the audit still runs.
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rnp-sys/bindings");
            let mut files: Vec<PathBuf> = fs::read_dir(&dir)
                .ok()?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("bindings-") && n.ends_with(".rs"))
                        .unwrap_or(false)
                })
                .collect();
            files.sort();
            return files.into_iter().next();
        }
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rnp-sys/bindings")
        .join(format!("bindings-{version}.rs"));
    path.exists().then_some(path)
}

fn declared_functions(bindings: &Path) -> Vec<String> {
    let content = fs::read_to_string(bindings).expect("read bindings");
    let mut names: Vec<String> = content
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub fn rnp_"))
        .map(|rest| {
            let end = rest.find('(').expect("bindgen puts '(' after the name");
            format!("rnp_{}", &rest[..end])
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Concatenate every `.rs` file under `src/`.
fn crate_source() -> String {
    fn walk(dir: &Path, out: &mut String) {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(content) = fs::read_to_string(&path)
            {
                out.push_str(&content);
            }
        }
    }
    let mut src = String::new();
    walk(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src").as_path(),
        &mut src,
    );
    src
}

#[test]
fn every_bound_ffi_function_is_exercised() {
    let Some(bindings) = bindings_file() else {
        // Published package: the rnp-sys sibling isn't shipped. See the
        // module docs — the audit runs in-repo and in CI.
        eprintln!("skipping: no rnp-sys bindings sibling found");
        return;
    };

    let declared = declared_functions(&bindings);
    assert!(
        declared.len() > 200,
        "suspiciously few declared functions ({}); bindings parsing broke?",
        declared.len()
    );

    let source = crate_source();
    let missing: Vec<&String> = declared
        .iter()
        .filter(|name| !EXCLUDED.iter().any(|(n, _)| n == *name))
        .filter(|name| !source.contains(&format!("ffi::{name}(")))
        .collect();

    assert!(
        missing.is_empty(),
        "{} bound FFI function(s) with no safe wrapper call site: {missing:?}\n\
         wrap them, or add them to the EXCLUDED list in tests/ffi_parity.rs \
         with a reason",
        missing.len()
    );
}

#[test]
fn exclusion_list_stays_hygienic() {
    let Some(bindings) = bindings_file() else {
        eprintln!("skipping: no rnp-sys bindings sibling found");
        return;
    };
    let declared = declared_functions(&bindings);
    let source = crate_source();

    for (name, _reason) in EXCLUDED {
        assert!(
            declared.iter().any(|d| d == name),
            "EXCLUDED entry {name} is not a bound function; remove it"
        );
        assert!(
            !source.contains(&format!("ffi::{name}(")),
            "EXCLUDED entry {name} is now wrapped; remove the exclusion"
        );
    }

    let mut sorted: Vec<&str> = EXCLUDED.iter().map(|(n, _)| *n).collect();
    sorted.sort();
    let names: Vec<&str> = EXCLUDED.iter().map(|(n, _)| *n).collect();
    assert_eq!(sorted, names, "EXCLUDED must stay sorted");
}
