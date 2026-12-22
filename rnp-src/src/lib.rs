//! rnp-src: compile librnp and all dependencies from source.
//!
//! A pure build-time library, mirroring the `botan-src` crate pattern: it
//! has no build script of its own and declares no `links`. The dependent
//! crate's build script (`rnp-sys`) calls [`build()`], so the compilation
//! lands in the *caller's* `OUT_DIR` and the caller owns all `cargo:`
//! directive emission.
//!
//! [`build()`] downloads and compiles:
//!
//! - librnp, from the pinned source ref [`RNP_REF`] (OpenPGP implementation)
//! - json-c 0.17 (JSON parsing; only needed by librnp releases older than 0.19.0)
//! - zlib 1.3.1 (compression)
//! - bzip2 1.0.8 (compression, with bz_internal_error fix)
//!
//! Botan is provided by the [`botan_src`] crate dependency.
//!
//! Pure-logic types and constants live in [`links`] so they are
//! unit-testable here without invoking the C/C++ toolchain.

pub mod config;
pub mod links;

pub use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use config::BuildConfig;
use links::{CmakeDep, Deps, JSON_C, ZLIB};

/// The librnp release the pinned source tree belongs to, as reported to
/// dependents ([`Installed::librnp_version`], `DEP_RNP_LIBRNP_VERSION`) and
/// as used to select the pregenerated FFI bindings.
///
/// [`RNP_REF`] is a commit on `main` that carries the complete 0.19.0 API
/// surface; `v0.19.0` is not tagged yet, so the reported version is that
/// release with a `-pre` suffix. The pin may equally name a release tag
/// (switching to `v0.19.0-rc.1` or `v0.19.0` is a one-line change of
/// [`RNP_REF`]); the bindings stay keyed on this value while the public
/// headers are unchanged, so the pregenerated file does not move until the
/// final release renames it.
pub const RNP_VERSION: &str = "0.19.0-pre";

/// The librnp source ref every vendored build compiles — one pin for the
/// default, the `crypto-refresh` and the `pqc` flavors alike.
///
/// Pinned to a specific commit for reproducible builds: `main` moves, and an
/// unpinned ref means a fresh build gets whatever landed that day — including
/// regressions nobody validated against this crate. The pinned clone is
/// synced (fetch + hard checkout) on every build, and the flavor cache
/// directory embeds a slug of the pin, so bumping this constant
/// automatically invalidates stale cached artifacts.
///
/// The ref may be a full commit SHA or a release tag (`v0.19.0-rc.1`,
/// `v0.19.0`, ...); both work with the fetch/checkout below, which checks
/// out FETCH_HEAD -- the ref is fetched by name into FETCH_HEAD and is
/// never required to resolve as a tag in the clone. The cache slug
/// is the first 8 characters for a SHA and the sanitized tag otherwise (see
/// [`rnp_ref_slug`]).
///
/// Release tags use the release's source tarball, which includes the
/// `src/libsexpp` submodule; commit SHAs (or a tag whose tarball cannot be
/// fetched) fall back to a shallow git clone plus submodule update.
///
/// To bump: update the ref to the new upstream commit or release tag, run the
/// vendored and the vendored+pqc builds (the CI jobs "vendored",
/// "pqc + crypto-refresh" and "crypto-refresh" validate), ship.
pub const RNP_REF: &str = "v0.19.0-rc.1";

/// The cache variable librnp's CMake uses to record the SEC1-loader FFI
/// probe verdict (`check_cxx_symbol_exists("botan_pubkey_load_ecdsa_sec1" ...)
/// → `_botan_has_sec1_loaders`), defined in `src/lib/CMakeLists.txt` of the
/// pinned tree ([`RNP_REF`]). rnp-src pre-seeds it with the verdict from its
/// own staged Botan archive (see [`SEC1_PROBE_SYMBOL`]); a future pin that
/// renames the variable turns the pre-seed into a harmless unused cache
/// entry and the probe runs again — the install gate still fails any
/// featureless resolution.
const SEC1_PROBE_VAR: &str = "_botan_has_sec1_loaders";

/// The Botan FFI symbol whose presence gates librnp's
/// `ENABLE_CRYPTO_REFRESH` / `ENABLE_PQC` (the `botan_pubkey_load_ec*_sec1`
/// loaders first shipped in Botan 3.10.0).
const SEC1_PROBE_SYMBOL: &str = "botan_pubkey_load_ecdsa_sec1";

/// Archive names the librnp install step produces across the supported
/// toolchains. Checked in order; GNU ar's `librnp.a` is the spelling every
/// CI leg links, the `.lib` variants cover MSVC/clang-cl installs (upstream
/// installs the static target as `rnp-static.lib` there per its own
/// CMakeLists comment).
const LIBRNP_ARCHIVE_CANDIDATES: &[&str] = &["librnp.a", "rnp.lib", "librnp.lib", "rnp-static.lib"];

/// Directory name of the librnp cmake build tree under the source dir.
const LIBRNP_BUILD_DIR_NAME: &str = "rnp-build";

/// Filesystem-safe slug of [`RNP_REF`], used in the per-flavor cache
/// directory. A full 40-character commit SHA keeps the short (8-character)
/// form that the cache layout has always used; anything else is treated as a
/// tag and sanitized, so `v0.19.0-rc.1` and `v0.19.0` never share a cache.
fn rnp_ref_slug() -> String {
    ref_slug_for(RNP_REF)
}

fn ref_slug_for(rnp_ref: &str) -> String {
    if rnp_ref.len() == 40 && rnp_ref.chars().all(|c| c.is_ascii_hexdigit()) {
        rnp_ref[..8].to_string()
    } else {
        rnp_ref
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect()
    }
}

const BZIP2_VERSION: &str = "1.0.8";

/// bzip2 tarball candidates: sourceware first, Debian source pool as the
/// mirror. Verified byte-identical for 1.0.8 (sha256
/// ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269) and
/// extracting to the same top-level `bzip2-1.0.8/` directory. The 502
/// outage of the single origin took down every CI leg at once (#99).
fn bzip2_tarball_candidates() -> Vec<String> {
    vec![
        format!("https://sourceware.org/pub/bzip2/bzip2-{BZIP2_VERSION}.tar.gz"),
        format!(
            "https://deb.debian.org/debian/pool/main/b/bzip2/bzip2_{BZIP2_VERSION}.orig.tar.gz"
        ),
    ]
}

// ---------------------------------------------------------------------
// Flavor — the single source of truth for "which librnp configuration is
// this build?".
//
// Historically the flavor lived in three hand-agreed places (cfg-gated
// source choice, hand-written install-prefix string, reported version
// string); when they disagreed, cached artifacts from one flavor were
// served to another (the stale-PQC-cache and unpatched-cache bugs). The
// enum makes the disagreement impossible: every downstream decision —
// cache directory, reported version, CMake options — is derived here, in
// one match.
// ---------------------------------------------------------------------

/// Which librnp configuration a vendored build compiles. Derived once from
/// the crate's Cargo features; every flavor-dependent decision is derived
/// from the value, never from the features again.
///
/// Every flavor compiles the same pinned source tree ([`RNP_REF`]); they
/// differ only in the CMake options they pass, and therefore in the library
/// they produce.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    /// The pinned librnp with `ENABLE_PQC=OFF` and `ENABLE_CRYPTO_REFRESH=OFF`:
    /// classical OpenPGP (v4 keys and signatures), which is what the 0.18.x
    /// releases shipped. Both options are passed explicitly because librnp
    /// 0.19.0 turns the crypto-refresh on by default — the crate's feature
    /// set, not librnp's default, decides.
    Default,
    /// The pinned librnp with `ENABLE_CRYPTO_REFRESH=ON`: the RFC 9580
    /// crypto-refresh (v6 keys and signatures, AEAD-protected v2 SEIPD,
    /// Argon2 key protection).
    CryptoRefresh,
    /// The pinned librnp with `ENABLE_PQC=ON` and `ENABLE_CRYPTO_REFRESH=ON`:
    /// the ML-KEM, ML-DSA and SLH-DSA composites on top of the
    /// crypto-refresh. Botan is built with the matching modules.
    Pqc,
}

impl Flavor {
    /// Resolve the flavor from this crate's Cargo features. The one place
    /// `cfg!` is consulted for flavor purposes.
    pub fn from_features() -> Self {
        if cfg!(feature = "pqc") {
            Flavor::Pqc
        } else if cfg!(feature = "crypto-refresh") {
            Flavor::CryptoRefresh
        } else {
            Flavor::Default
        }
    }

    /// Install directory name under the build prefix. Keyed by the pinned
    /// ref and the feature set — so two pins, or two flavors with
    /// different CMake options, never share a cached librnp.a / header set.
    pub fn cache_dir(self) -> String {
        let suffix = match self {
            Flavor::Default => "",
            Flavor::CryptoRefresh => "-crypto-refresh",
            Flavor::Pqc => "-pqc",
        };
        format!("rnp-{}{suffix}", rnp_ref_slug())
    }

    /// Whether this flavor's librnp needs json-c. No flavor does: librnp
    /// vendors nlohmann/json as a single header since upstream 4f5c4e6e
    /// ("Remove json-c mentions from the codebase") and the pinned tree is
    /// past that commit. The method stays because the dependent derives its
    /// link directives from it (rnp-sys links `advapi32` for json-c on
    /// Windows), and a flavor building a pre-0.19.0 release would need it
    /// again.
    pub fn needs_json_c(self) -> bool {
        match self {
            Flavor::Default | Flavor::CryptoRefresh | Flavor::Pqc => false,
        }
    }

    /// Version string reported in [`Installed::librnp_version`]. Drives
    /// pregenerated-bindings selection in dependents: the value names the
    /// API surface the shipped `bindings-<version>.rs` file was generated
    /// against.
    pub fn librnp_version(self) -> &'static str {
        RNP_VERSION
    }

    /// Whether librnp is compiled with post-quantum cryptography
    /// (`ENABLE_PQC=ON`).
    pub fn pqc(self) -> bool {
        matches!(self, Flavor::Pqc)
    }

    /// Whether librnp is compiled with the RFC 9580 crypto-refresh
    /// (`ENABLE_CRYPTO_REFRESH=ON`).
    pub fn crypto_refresh(self) -> bool {
        !matches!(self, Flavor::Default)
    }
}

/// Build librnp (+ deps) with the detected configuration (platform
/// defaults, cargo features, and the caller's `BOTAN_CONFIGURE_*` env).
pub fn build() -> Installed {
    build_with(BuildConfig::detect())
}

/// Build librnp (+ deps) with an explicit [`BuildConfig`] — for
/// programmatic callers that want to name the Botan compiler and module
/// sets in code instead of relying on environment ordering. Resolution
/// semantics and precedence are documented on [`BuildConfig`].
pub fn build_with(config: BuildConfig) -> Installed {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let src_dir = out_dir.join("src");
    let prefix = out_dir.join("install");
    fs::create_dir_all(&src_dir).ok();
    fs::create_dir_all(&prefix).ok();

    // Set macOS deployment target for consistent ABI compatibility.
    // env::set_var is unsafe in Rust 2024 edition.
    if cfg!(target_os = "macos") {
        unsafe {
            env::set_var("MACOSX_DEPLOYMENT_TARGET", "11.0");
        }
    }

    // Botan build configuration: one BuildConfig value, resolved with a
    // single precedence (defaults < env < feature-merge-as-union) and
    // applied at one write point. This replaces the scattered env
    // set_vars whose "default applied last" behavior stomped caller
    // intent (MSVC cross CC on Windows: #103; caller module lists under
    // the pqc feature). Policy and its table tests live in `config`.
    // Applied here — after the cache check — so cached builds never
    // mutate the process environment.
    config.apply();

    // --- 1. Botan (via botan-src crate) ---
    eprintln!("rnp-src: building Botan via botan-src crate...");
    let botan_prefix = build_botan(&prefix);

    // One flavor value decides everything below: which deps are built, the
    // cache directory (keyed by the pin + the flavor), the reported
    // version, and the CMake options librnp is configured with.
    let flavor = Flavor::from_features();

    // --- 2/3. cmake-based deps (json-c, zlib) ---
    // json-c is only needed by librnp releases older than 0.19.0; the
    // pinned tree vendors nlohmann/json (see Flavor::needs_json_c).
    let jsonc_prefix = prefix.join("json-c");
    if flavor.needs_json_c()
        && !jsonc_prefix
            .join("lib")
            .join(staged_static_marker("libjson-c.a"))
            .exists()
    {
        eprintln!("rnp-src: building json-c {}...", JSON_C.version);
        cmake_dep_build(&JSON_C, &src_dir, &jsonc_prefix);
    }

    let zlib_prefix = prefix.join("zlib");
    if !zlib_prefix
        .join("lib")
        .join(staged_static_marker("libz.a"))
        .exists()
    {
        eprintln!("rnp-src: building zlib {}...", ZLIB.version);
        cmake_dep_build(&ZLIB, &src_dir, &zlib_prefix);
    }

    // --- 4. bzip2 (manual make + bz_internal_error shim) ---
    let bzip2_prefix = prefix.join("bzip2");
    if !bzip2_prefix
        .join("lib")
        .join(staged_static_marker("libbz2.a"))
        .exists()
    {
        eprintln!("rnp-src: building bzip2 {BZIP2_VERSION}...");
        build_bzip2(&src_dir, &bzip2_prefix);
    }

    // --- 5. librnp ---
    let rnp_prefix = prefix.join(flavor.cache_dir());
    if !rnp_prefix
        .join("lib")
        .join(staged_static_marker("librnp.a"))
        .exists()
    {
        let mut deps = Deps::new();
        deps.push("botan", botan_prefix.clone());
        if flavor.needs_json_c() {
            deps.push("jsonc", jsonc_prefix.clone());
        }
        deps.push("zlib", zlib_prefix.clone());
        deps.push("bzip2", bzip2_prefix.clone());

        eprintln!(
            "rnp-src: building librnp {} ({:?})...",
            flavor.librnp_version(),
            flavor
        );
        build_librnp(&src_dir, &rnp_prefix, &deps, &botan_prefix);
    }

    // --- 6. Flavor-resolution gate (rnpgp/rnp-rs#140) ---
    // A capability the caller asked for must never resolve to nothing.
    // The gate runs on the fresh AND the cached install: a featureless
    // library fails this build no matter which path produced it, instead
    // of surfacing later as a downstream undefined symbol.
    assert_flavor_resolved(&rnp_prefix, &src_dir.join(LIBRNP_BUILD_DIR_NAME), flavor);

    let librnp_version = flavor.librnp_version().to_string();

    let mut deps = Deps::new();
    deps.push("botan", botan_prefix.clone());
    if flavor.needs_json_c() {
        deps.push("jsonc", jsonc_prefix.clone());
    }
    deps.push("zlib", zlib_prefix.clone());
    deps.push("bzip2", bzip2_prefix.clone());

    Installed {
        lib_dir: rnp_prefix.join("lib"),
        include_dir: rnp_prefix.join("include"),
        librnp_version,
        flavor,
        dep_lib_dirs: deps.lib_dirs().collect(),
    }
}

/// Install layout produced by [`build`].
#[derive(Debug, Clone)]
pub struct Installed {
    /// Directory containing `librnp.a` + `libsexpp.a`.
    pub lib_dir: PathBuf,
    /// Directory containing `rnp/rnp.h` and friends.
    pub include_dir: PathBuf,
    /// The release the built librnp belongs to ([`RNP_VERSION`]), as
    /// reported to dependents and used to select pregenerated bindings.
    pub librnp_version: String,
    /// Which flavor was built; lets dependents derive flavor-dependent
    /// decisions (e.g. whether json-c is linked) from the same value.
    pub flavor: Flavor,
    /// Per-dependency lib dirs (botan, json-c, zlib, bzip2) for the
    /// caller's `-L` link-search emissions.
    pub dep_lib_dirs: Vec<PathBuf>,
}

// ---------------------------------------------------------------------
// Botan — built via botan-src, then staged into our prefix via manual
// file copies (skipping the brittle `make install` step).
// ---------------------------------------------------------------------

// MSVC 19.52 tries to default-construct an empty visitor in
// BOTAN_FFI_VISIT; captureless `[=]` lambdas fail to compile
// (randombit/botan@83f7cd42, after 3.14.1). Patch the exact upstream call
// sites and the ffi_util.h static_assert in our private source copy before
// building; prefix-based replacements also match capturing lambdas and break
// the build (rnpgp/rnp-rs#155).
const MSVC_VISITOR_PATCHES: &[(&str, &str, &str)] = &[
    (
        "src/lib/ffi/ffi_cert.cpp",
        "return BOTAN_FFI_VISIT(cert, [=](const auto& c) { return c.is_CA_cert() ? 1 : 0; });",
        "return BOTAN_FFI_VISIT(cert, [](const auto& c) { return c.is_CA_cert() ? 1 : 0; });",
    ),
    (
        "src/lib/ffi/ffi_cipher.cpp",
        "return BOTAN_FFI_VISIT(cipher, [=](const auto& c) { return c.authenticated() ? 1 : 0; });",
        "return BOTAN_FFI_VISIT(cipher, [](const auto& c) { return c.authenticated() ? 1 : 0; });",
    ),
    (
        "src/lib/ffi/ffi_cipher.cpp",
        "return BOTAN_FFI_VISIT(cipher, [=](const auto& c) { return c.requires_entire_message() ? 1 : 0; });",
        "return BOTAN_FFI_VISIT(cipher, [](const auto& c) { return c.requires_entire_message() ? 1 : 0; });",
    ),
    (
        "src/lib/ffi/ffi_ec.cpp",
        "return BOTAN_FFI_VISIT(oid, [=](const auto& o) -> int { return Botan::EC_Group::unregister(o) ? 1 : 0; });",
        "return BOTAN_FFI_VISIT(oid, [](const auto& o) -> int { return Botan::EC_Group::unregister(o) ? 1 : 0; });",
    ),
    (
        "src/lib/ffi/ffi_ec.cpp",
        "return BOTAN_FFI_VISIT(ec_point, [=](const auto& p) -> int { return p.is_identity() ? 1 : 0; });",
        "return BOTAN_FFI_VISIT(ec_point, [](const auto& p) -> int { return p.is_identity() ? 1 : 0; });",
    ),
    (
        "src/lib/ffi/ffi_xof.cpp",
        "return BOTAN_FFI_VISIT(this_xof, [=](const auto& xof) { return xof.accepts_input() ? 1 : 0; });",
        "return BOTAN_FFI_VISIT(this_xof, [](const auto& xof) { return xof.accepts_input() ? 1 : 0; });",
    ),
    (
        "src/lib/ffi/ffi_util.h",
        concat!(
            "int botan_ffi_visit(HandleT* o, VisitorFnT func, const char* func_name) {\n",
            "   if(!o) {",
        ),
        concat!(
            "int botan_ffi_visit(HandleT* o, VisitorFnT func, const char* func_name) {\n",
            "   // MSVC 19.52 tries to default construct an empty visitor when it is named\n",
            "   // in the decltype below, so a lambda like [=] which captures nothing fails\n",
            "   static_assert(!std::is_empty_v<VisitorFnT> || std::is_default_constructible_v<VisitorFnT>,\n",
            "                 \"A visitor which captures nothing must use [] rather than [=] or [&]\");\n",
            "\n",
            "   if(!o) {",
        ),
    ),
];

// Bump whenever MSVC_VISITOR_PATCHES changes so an already-populated
// botan-src-patched cache is re-extracted instead of reusing the old patch.
const MSVC_VISITOR_PATCH_REVISION: &str = "2";

fn patch_msvc_botan_visitors(root: &Path) -> usize {
    let mut patched = 0;
    for (rel, from, to) in MSVC_VISITOR_PATCHES {
        let path = root.join(rel);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let count = text.matches(from).count();
        if count > 0 {
            fs::write(&path, text.replace(from, to))
                .unwrap_or_else(|e| panic!("rnp-src: failed to patch {}: {e}", path.display()));
            patched += count;
        }
    }
    patched
}

fn find_bundled_botan_tarball() -> Option<PathBuf> {
    let cargo_home = env::var_os("CARGO_HOME").map(PathBuf::from).or_else(|| {
        env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(|home| PathBuf::from(home).join(".cargo"))
    })?;
    let registry_src = cargo_home.join("registry").join("src");
    let version = botan_src::BOTAN_VERSION;
    for index in fs::read_dir(registry_src).ok()? {
        let Ok(index) = index else {
            continue;
        };
        let tarball = index
            .path()
            .join(format!("botan-src-{version}"))
            .join("vendor")
            .join(format!("Botan-{version}.tar.xz"));
        if tarball.is_file() {
            return Some(tarball);
        }
    }
    None
}

/// Extract the Botan source into a private cache and apply the MSVC
/// visitor-lambda fix, returning the source root for `BOTAN_SRC_DIR`.
fn prepare_msvc_botan_source(prefix: &Path) -> Option<PathBuf> {
    if !target_is_msvc() || env::var_os("BOTAN_SRC_DIR").is_some() {
        return None;
    }
    let cache = prefix.join("botan-src-patched");
    let stamp = cache.join(".botan-version");
    let stamp_value = format!(
        "{}-{}",
        botan_src::BOTAN_VERSION,
        MSVC_VISITOR_PATCH_REVISION
    );
    if fs::read_to_string(&stamp).ok().as_deref().map(str::trim) == Some(stamp_value.as_str())
        && let Some(top) = single_subdir(&cache)
    {
        return Some(top);
    }
    let tarball = match env::var_os("BOTAN_SRC_TARBALL") {
        Some(path) => PathBuf::from(path),
        None => find_bundled_botan_tarball()?,
    };
    let _ = fs::remove_dir_all(&cache);
    fs::create_dir_all(&cache).ok()?;
    const EXTRACT: &str = "import sys, tarfile\n\
        archive = tarfile.open(sys.argv[1])\n\
        members = [m for m in archive.getmembers() if not (m.issym() or m.islnk())]\n\
        archive.extractall(sys.argv[2], members=members)\n";
    let status = Command::new("python3")
        .args(["-c", EXTRACT])
        .arg(&tarball)
        .arg(&cache)
        .status()
        .ok()?;
    if !status.success() {
        eprintln!(
            "rnp-src: could not extract Botan source tarball {}",
            tarball.display()
        );
        return None;
    }
    let top = single_subdir(&cache)?;
    let patched = patch_msvc_botan_visitors(&top);
    eprintln!("rnp-src: patched {patched} MSVC Botan visitor sites");
    fs::write(&stamp, stamp_value).ok();
    Some(top)
}

// Keep in sync with build_botan's staging semantics. The cache shares one
// compiled Botan prefix across every rnp-src build in the same Cargo target
// directory (rebuilds, feature flavors, multiple vendored consumers), keyed
// by version, target, compiler, and Botan configure environment.
const BOTAN_CACHE_SCHEMA: &str = "rnp-src-botan-cache-1";

fn botan_cache_root() -> Option<PathBuf> {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR")?);
    // OUT_DIR = <target>/<profile>/build/<pkg>-<hash>/out
    let target_dir = out_dir.ancestors().nth(4)?;
    Some(target_dir.join("rnp-src-botan-cache"))
}

fn botan_cache_key() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut vars: Vec<(String, String)> = env::vars()
        .filter(|(key, _)| {
            key.starts_with("BOTAN_CONFIGURE_")
                || key.starts_with("BOTAN_SRC_")
                || key.starts_with("CARGO_CFG_")
                || matches!(
                    key.as_str(),
                    "PROFILE" | "DEBUG" | "OPT_LEVEL" | "CC" | "CXX"
                )
        })
        .collect();
    vars.sort();
    let mut hasher = DefaultHasher::new();
    BOTAN_CACHE_SCHEMA.hash(&mut hasher);
    botan_src::BOTAN_VERSION.hash(&mut hasher);
    vars.hash(&mut hasher);
    let version = botan_src::BOTAN_VERSION.replace('.', "-");
    format!("botan-{version}-{:016x}", hasher.finish())
}

fn botan_cache_lock(lock: &Path) -> bool {
    let Some(parent) = lock.parent() else {
        return false;
    };
    if fs::create_dir_all(parent).is_err() {
        return false;
    }
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock)
        {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = fs::metadata(lock)
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|time| time.elapsed().ok())
                    .map(|elapsed| elapsed.as_secs() > 1800)
                    .unwrap_or(false);
                if stale {
                    let _ = fs::remove_file(lock);
                    continue;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err(_) => return false,
        }
    }
}

fn load_botan_cache(entry: &Path, botan_prefix: &Path) -> bool {
    if !entry.join(".complete").is_file() {
        return false;
    }
    if copy_dir_recursive(entry, botan_prefix).is_err() {
        return false;
    }
    write_botan_cmake_config(botan_prefix);
    true
}

fn save_botan_cache(entry: &Path, botan_prefix: &Path) {
    let Some(parent) = entry.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = PathBuf::from(format!("{}.tmp-{}", entry.display(), std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    if copy_dir_recursive(botan_prefix, &tmp).is_err() {
        let _ = fs::remove_dir_all(&tmp);
        return;
    }
    if fs::write(tmp.join(".complete"), botan_src::BOTAN_VERSION).is_err() {
        let _ = fs::remove_dir_all(&tmp);
        return;
    }
    if fs::rename(&tmp, entry).is_err() {
        let _ = fs::remove_dir_all(&tmp);
    }
}

fn build_botan(prefix: &Path) -> PathBuf {
    let botan_prefix = prefix.join("botan");
    fs::create_dir_all(botan_prefix.join("lib")).ok();
    fs::create_dir_all(botan_prefix.join("include")).ok();

    // botan-src's configure.py defaults to the DLL CRT (/MD) on MSVC.
    // When the final Rust link is crt-static, forward /MT through
    // botan-src's env passthrough (--msvc-runtime) so botan's objects
    // match the link. In-process env: botan_src::build() reads it in
    // this same build-script process.
    if target_is_msvc() && crt_static() {
        // SAFETY: a cargo build script is single-threaded at this point —
        // nothing else can be reading the environment concurrently.
        unsafe { env::set_var("BOTAN_CONFIGURE_MSVC_RUNTIME", "MT") };
    }

    let cache_entry = botan_cache_root().map(|root| root.join(botan_cache_key()));
    if let Some(entry) = &cache_entry
        && load_botan_cache(entry, &botan_prefix)
    {
        eprintln!("rnp-src: reusing cached Botan build at {}", entry.display());
        return botan_prefix;
    }
    let mut cache_lock = None;
    if let Some(entry) = &cache_entry {
        let lock_path = entry.parent().map(|parent| {
            parent.join(format!(
                "{}.lock",
                entry.file_name().unwrap().to_string_lossy()
            ))
        });
        if let Some(lock_path) = lock_path
            && botan_cache_lock(&lock_path)
        {
            if load_botan_cache(entry, &botan_prefix) {
                let _ = fs::remove_file(&lock_path);
                eprintln!("rnp-src: reusing cached Botan build at {}", entry.display());
                return botan_prefix;
            }
            cache_lock = Some(lock_path);
        }
    }

    if let Some(patched_src) = prepare_msvc_botan_source(&botan_prefix) {
        // SAFETY: same single-threaded build-script context, before the
        // botan-src build reads BOTAN_SRC_DIR.
        unsafe { env::set_var("BOTAN_SRC_DIR", &patched_src) };
        eprintln!(
            "rnp-src: using patched Botan source at {}",
            patched_src.display()
        );
    }

    let (botan_build_dir, _botan_include_dir) = botan_src::build();

    // Botan's static lib filename differs by platform: Unix uses the
    // libfoo.a convention; Windows (even with mingw/MSYS2) produces
    // botan-3.lib via `ar crs`. Pick the right name so we don't panic
    // on Windows looking for a file that doesn't exist.
    let lib_name = if cfg!(target_os = "windows") {
        "botan-3.lib"
    } else {
        "libbotan-3.a"
    };

    // Static library.
    let lib_src = PathBuf::from(&botan_build_dir).join(lib_name);
    if !lib_src.exists() {
        panic!(
            "rnp-src: expected Botan static library at {}, but it was not produced",
            lib_src.display()
        );
    }
    // Always copy as libbotan-3.a — cargo's rustc-link-lib=static=botan-3
    // searches for libbotan-3.a on Unix AND on Windows GNU target
    // (x86_64-pc-windows-gnu). Botan's Windows build produces botan-3.lib;
    // renaming to libbotan-3.a is safe because the archive format is the
    // same (GNU ar).
    fs::copy(&lib_src, botan_prefix.join("lib").join("libbotan-3.a"))
        .expect("rnp-src: failed to copy Botan static library into prefix");

    // Public headers — botan-src places them at
    // {build_dir}/build/include/public/ (note the double `build/`).
    let headers_src = PathBuf::from(&botan_build_dir)
        .join("build")
        .join("include")
        .join("public");
    let headers_dst = botan_prefix.join("include").join("botan-3");
    copy_dir_recursive(&headers_src, &headers_dst)
        .expect("rnp-src: failed to copy Botan public headers into prefix");

    // Generate BotanConfig.cmake from a template. See
    // rnp-src/botan/BotanConfig.cmake.in.
    write_botan_cmake_config(&botan_prefix);

    if let (Some(entry), Some(lock_path)) = (&cache_entry, &cache_lock) {
        save_botan_cache(entry, &botan_prefix);
        let _ = fs::remove_file(lock_path);
    }

    eprintln!("rnp-src: botan install prefix = {}", botan_prefix.display());
    botan_prefix
}

fn write_botan_cmake_config(botan_prefix: &Path) {
    let cmake_dir = botan_prefix
        .join("lib")
        .join("cmake")
        .join(format!("Botan-{}", botan_src::BOTAN_VERSION));
    fs::create_dir_all(&cmake_dir).ok();

    let template = include_str!("../botan/BotanConfig.cmake.in");
    let prefix_str = botan_prefix.display().to_string();
    let config = template
        .replace("@BOTAN_VERSION@", botan_src::BOTAN_VERSION)
        .replace("@BOTAN_PREFIX@", &prefix_str);

    fs::write(cmake_dir.join("BotanConfig.cmake"), config)
        .expect("rnp-src: failed to write BotanConfig.cmake");
    fs::write(
        cmake_dir.join("BotanConfigVersion.cmake"),
        format!("set(PACKAGE_VERSION \"{}\")\n", botan_src::BOTAN_VERSION),
    )
    .expect("rnp-src: failed to write BotanConfigVersion.cmake");
}

// ---------------------------------------------------------------------
// Cross-compile passthrough. Without a toolchain file, CMake assumes a
// build for the host OS and injects host-only assumptions (-rdynamic,
// extensionless ELF executables) that break mingw/OHOS cross builds.
// Users declare the target platform via:
//   RNP_CMAKE_TOOLCHAIN=/path/to/toolchain.cmake  → -DCMAKE_TOOLCHAIN_FILE
//   RNP_CMAKE_ARGS="-DCMAKE_SYSTEM_NAME=..."      → extra configure flags
// ---------------------------------------------------------------------

fn cross_toolchain_set() -> bool {
    env::var("RNP_CMAKE_TOOLCHAIN")
        .map(|v| !v.trim().is_empty())
        .is_ok_and(|v| v)
}

/// True when the cargo TARGET abi is MSVC: no POSIX toolchain
/// (make/gcc/ar) exists on that host, and compiler flag spellings
/// differ from gcc/clang.
fn target_is_msvc() -> bool {
    env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
}

/// True when the final Rust link requests a static CRT
/// (`-C target-feature=+crt-static`): every C/C++ object we stage must
/// then be compiled /MT — the static CRT (libucrt.lib) carries no
/// `__imp_*` DLL-import thunks, so any /MD object in the link fails
/// with LNK2019 on `__imp_strdup` and friends. Absence of the feature
/// means /MD, the toolchain default, and nothing changes.
fn crt_static() -> bool {
    env::var("CARGO_CFG_TARGET_FEATURE")
        .map(|features| crt_static_in_features(&features))
        .unwrap_or(false)
}

/// The parse half of crt_static(), split out for unit tests.
fn crt_static_in_features(features: &str) -> bool {
    features.split(',').any(|f| f == "crt-static")
}

/// Map a canonical Unix static-archive name to what the staged install
/// actually contains for the current target: MSVC drops the `lib` prefix
/// and the `.a` suffix (`librnp.a` → `rnp.lib`; `libz.a` → `z.lib` once
/// the alias table has run). Idempotency guards check for this name —
/// checking the Unix name on MSVC would rebuild every dep on every run.
fn staged_static_marker(unix_archive: &str) -> String {
    if !target_is_msvc() {
        return unix_archive.to_string();
    }
    let stem = unix_archive.strip_prefix("lib").unwrap_or(unix_archive);
    let stem = stem.strip_suffix(".a").unwrap_or(stem);
    format!("{stem}.lib")
}

/// Compiler pair for the librnp cmake build. One precedence, matching
/// `build_bzip2`'s existing CC contract: caller's `CC`/`CXX` env first
/// (the standard way to point a cross build at the target compiler —
/// clang-only environments like MSYS2 clangarm64 have no gcc to fall
/// back to, see #120), then platform defaults.
fn librnp_compilers() -> (String, String) {
    librnp_compilers_with(|key| std::env::var_os(key))
}

/// Pure resolution core of [`librnp_compilers`] with the environment
/// injected, so the precedence is table-testable.
fn librnp_compilers_with(get_env: impl Fn(&str) -> Option<OsString>) -> (String, String) {
    fn pick(get_env: &impl Fn(&str) -> Option<OsString>, key: &str, default: &str) -> String {
        get_env(key)
            .map(|v| v.to_string_lossy().into_owned())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_string())
    }
    let macos_target = get_env("CARGO_CFG_TARGET_OS").as_deref() == Some(OsStr::new("macos"));
    let (default_cc, default_cxx) = if macos_target {
        ("/usr/bin/clang", "/usr/bin/clang++")
    } else {
        ("gcc", "g++")
    };
    (
        pick(&get_env, "CC", default_cc),
        pick(&get_env, "CXX", default_cxx),
    )
}

/// Stable fingerprint of the librnp cmake configuration. Cache-busting
/// key for the rnp-build tree: any change to the args or the caller's
/// cmake passthroughs must invalidate a previously configured tree.
fn cmake_fingerprint(cmake_args: &[String], toolchain: &str, extra_args: &str) -> String {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for arg in cmake_args {
        arg.hash(&mut hasher);
    }
    toolchain.hash(&mut hasher);
    extra_args.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// Guard the one invariant the ABI-mismatch crash taught us: librnp must
/// be compiled against the headers of the Botan we link. Panics at build
/// time instead of shipping a binary that corrupts C++ object layout.
fn assert_botan_headers_from_staged_prefix(build_dir: &Path, botan_prefix: &Path) {
    let Ok(cache) = fs::read_to_string(build_dir.join("CMakeCache.txt")) else {
        return;
    };
    let Some(include_dir) = cache
        .lines()
        .find_map(|line| line.strip_prefix("BOTAN_INCLUDE_DIR:PATH="))
    else {
        return;
    };
    if !Path::new(include_dir).starts_with(botan_prefix) {
        panic!(
            "rnp-src: librnp resolved Botan headers from {include_dir}, outside the staged \
             Botan prefix {}. Compiling librnp against foreign Botan headers while linking \
             ours corrupts the C++ ABI (rnpgp/rnp-rs#100). Remove that build tree and any \
             conflicting pkg-config entries, then rebuild.",
            botan_prefix.display()
        );
    }
}

fn append_cross_passthrough(cmd: &mut Command) {
    if let Ok(toolchain) = env::var("RNP_CMAKE_TOOLCHAIN")
        && !toolchain.trim().is_empty()
    {
        cmd.arg(format!("-DCMAKE_TOOLCHAIN_FILE={toolchain}"));
    }
    if let Ok(args) = env::var("RNP_CMAKE_ARGS") {
        cmd.args(args.split_whitespace());
    }
}

/// MSVC CRT selection for every cmake-built dep (json-c, zlib, librnp):
/// when the final Rust link is crt-static, force the static CRT.
/// CMAKE_MSVC_RUNTIME_LIBRARY only takes effect under policy CMP0091=NEW,
/// which projects with an old cmake_minimum_required pin to OLD — the
/// POLICY_DEFAULT override keeps the knob live for them. No-op elsewhere:
/// /MD stays the toolchain default, and mingw/OHOS never see the flags.
fn append_msvc_crt_args(cmd: &mut Command) {
    if target_is_msvc() && crt_static() {
        cmd.args([
            "-DCMAKE_POLICY_DEFAULT_CMP0091=NEW",
            "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
        ]);
    }
}

// ---------------------------------------------------------------------
// Generic cmake dep builder. json-c and zlib are config-driven via
// `CmakeDep`; this is the single place that knows how to invoke cmake.
// Adding a new cmake-based dep = one `CmakeDep` const + a `Deps::push`
// call in main(); no new function.
// ---------------------------------------------------------------------

fn cmake_dep_build(dep: &CmakeDep, src_root: &Path, prefix: &Path) {
    let src = dep.source_dir(src_root);
    if !src.exists() {
        download_and_extract(&[dep.url()], src_root);
    }

    let build_dir = dep.build_dir(src_root);

    let mut configure = Command::new("cmake");
    configure
        .args([
            "-S",
            src.to_str().unwrap(),
            "-B",
            build_dir.to_str().unwrap(),
        ])
        .args(["-DCMAKE_BUILD_TYPE=Release", "-DBUILD_SHARED_LIBS=OFF"])
        .args(dep.extra_cmake_args)
        .arg(format!("-DCMAKE_INSTALL_PREFIX={}", prefix.display()));
    if let Some(min) = dep.cmake_policy_minimum {
        configure.arg(format!("-DCMAKE_POLICY_VERSION_MINIMUM={min}"));
    }
    append_msvc_crt_args(&mut configure);
    append_cross_passthrough(&mut configure);
    run(&mut configure, &format!("{} cmake", dep.name));

    run(
        Command::new("cmake").args([
            "--build",
            build_dir.to_str().unwrap(),
            "--parallel",
            &nproc(),
            // Multi-config generators (the Visual Studio default on a
            // windows host) build Debug without this while the generated
            // install script looks in Release/. A no-op on single-config
            // generators.
            "--config",
            "Release",
        ]),
        &format!("{} build", dep.name),
    );
    run(
        Command::new("cmake").args([
            "--install",
            build_dir.to_str().unwrap(),
            "--config",
            "Release",
        ]),
        &format!("{} install", dep.name),
    );

    // Apply platform-specific library filename aliases (e.g., zlib's
    // libzlibstatic.a on MinGW → libz.a). See CmakeDep::installed_lib_aliases.
    apply_lib_aliases(dep.installed_lib_aliases, &prefix.join("lib"), dep.name);
}

/// For each `(actual, expected)` pair: if `actual` exists under `lib_dir`
/// and `expected` doesn't, copy `actual` → `expected`. Idempotent and
/// silent on platforms where the source doesn't exist.
///
/// If after processing all aliases, any `expected` target is still missing,
/// dumps the directory listing to stderr for diagnosis (cargo hides build
/// script stderr on success, but on failure it appears in the error log).
fn apply_lib_aliases(aliases: &[(&str, &str)], lib_dir: &Path, dep_name: &str) {
    for (actual, expected) in aliases {
        let actual_path = lib_dir.join(actual);
        let expected_path = lib_dir.join(expected);
        if !actual_path.exists() || expected_path.exists() {
            continue;
        }
        fs::copy(&actual_path, &expected_path).unwrap_or_else(|e| {
            panic!(
                "rnp-src: {dep_name}: failed to alias {actual} → {expected} in {}: {e}",
                lib_dir.display()
            )
        });
        eprintln!("rnp-src: {dep_name}: aliased {actual} → {expected}");
    }

    // Verify all expected targets now exist; if not, list the lib dir for
    // diagnosis so the exact platform-specific filename is visible.
    let mut missing: Vec<&str> = aliases
        .iter()
        .filter(|(_, expected)| !lib_dir.join(expected).exists())
        .map(|(_, expected)| *expected)
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if missing.is_empty() {
        return;
    }
    eprintln!(
        "rnp-src: {dep_name}: WARNING — expected lib(s) {} still missing after aliasing; listing {}:",
        missing.join(", "),
        lib_dir.display()
    );
    if let Ok(entries) = fs::read_dir(lib_dir) {
        for entry in entries.flatten() {
            eprintln!("  {}", entry.file_name().to_string_lossy());
        }
    }
}

// ---------------------------------------------------------------------
// bzip2 — hand-rolled because its Makefile is not cmake-compatible
// and it needs the bz_internal_error shim.
// ---------------------------------------------------------------------

fn build_bzip2(src_dir: &Path, prefix: &Path) {
    let bzip2_src = src_dir.join(format!("bzip2-{BZIP2_VERSION}"));
    if !bzip2_src.exists() {
        download_and_extract(&bzip2_tarball_candidates(), src_dir);
    }

    // MSVC targets: make/gcc/ar do not exist on a windows-msvc host, and
    // GNU-toolchain objects would carry the wrong CRT for the final link
    // anyway. Compile with cl and archive with lib instead.
    if target_is_msvc() {
        build_bzip2_msvc(&bzip2_src, prefix);
        return;
    }

    // Honor CC from the environment (cross builds point it at the target
    // compiler) before falling back to platform defaults.
    let cc = env::var("CC").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/usr/bin/clang".to_string()
        } else {
            "gcc".to_string()
        }
    });

    run(
        Command::new("make")
            .args(["libbz2.a"])
            .args(["-j", &nproc()])
            .args([format!("CC={cc}"), "CFLAGS=-O3 -fPIC".to_string()])
            .current_dir(&bzip2_src),
        "bzip2 make",
    );

    // Fix: bzip2's Makefile doesn't define bz_internal_error, leaving an
    // undefined symbol in libbz2.a. Write a small .c file, compile it,
    // and append the .o to the archive.
    let shim_src = bzip2_src.join("bz_internal_error_shim.c");
    fs::write(
        &shim_src,
        "#include <stdlib.h>\nvoid bz_internal_error(int errcode) { (void)errcode; abort(); }\n",
    )
    .unwrap();
    run(
        Command::new(cc)
            .args(["-c", "-O3", "-fPIC"])
            .arg(&shim_src)
            .arg("-o")
            .arg(bzip2_src.join("bz_internal_error_shim.o"))
            .current_dir(&bzip2_src),
        "bzip2 bz_internal_error shim compile",
    );
    run(
        Command::new("ar")
            .args(["rcs", "libbz2.a", "bz_internal_error_shim.o"])
            .current_dir(&bzip2_src),
        "bzip2 append shim to libbz2.a",
    );

    fs::create_dir_all(prefix.join("lib")).ok();
    fs::create_dir_all(prefix.join("include")).ok();
    fs::copy(
        bzip2_src.join("libbz2.a"),
        prefix.join("lib").join("libbz2.a"),
    )
    .unwrap();
    fs::copy(
        bzip2_src.join("bzlib.h"),
        prefix.join("include").join("bzlib.h"),
    )
    .unwrap();
}

/// bzip2 on MSVC: the Makefile path needs make/gcc/ar, none of which
/// exist on a windows-msvc host. bzip2 is seven C files — compile them
/// and the bz_internal_error shim with cl, archive with lib.
fn build_bzip2_msvc(bzip2_src: &Path, prefix: &Path) {
    const SRCS: &[&str] = &[
        "blocksort.c",
        "huffman.c",
        "crctable.c",
        "randtable.c",
        "compress.c",
        "decompress.c",
        "bzlib.c",
    ];

    // Match the final link's CRT: cargo's crt-static target feature is
    // the same signal every /MT consumer keys on; its absence means /MD.
    let crt = if crt_static() { "/MT" } else { "/MD" };

    let shim_src = bzip2_src.join("bz_internal_error_shim.c");
    fs::write(
        &shim_src,
        "#include <stdlib.h>\nvoid bz_internal_error(int errcode) { (void)errcode; abort(); }\n",
    )
    .unwrap();

    let mut objs: Vec<PathBuf> = Vec::new();
    for src in SRCS {
        let obj = bzip2_src.join(src.replace(".c", ".obj"));
        run(
            Command::new("cl")
                .args(["/nologo", "/c", "/O2", crt])
                .arg(bzip2_src.join(src))
                .arg(format!("/Fo{}", obj.display()))
                .current_dir(bzip2_src),
            "bzip2 cl",
        );
        objs.push(obj);
    }
    let shim_obj = bzip2_src.join("bz_internal_error_shim.obj");
    run(
        Command::new("cl")
            .args(["/nologo", "/c", "/O2", crt])
            .arg(&shim_src)
            .arg(format!("/Fo{}", shim_obj.display()))
            .current_dir(bzip2_src),
        "bzip2 bz_internal_error shim compile",
    );
    objs.push(shim_obj);

    let lib = bzip2_src.join("libbz2.lib");
    run(
        Command::new("lib")
            .arg("/nologo")
            .arg(format!("/OUT:{}", lib.display()))
            .args(&objs)
            .current_dir(bzip2_src),
        "bzip2 lib",
    );

    fs::create_dir_all(prefix.join("lib")).ok();
    fs::create_dir_all(prefix.join("include")).ok();
    fs::copy(&lib, prefix.join("lib").join("libbz2.lib")).unwrap();
    // FindBZip2's NAMES cover both spellings; stage both rather than
    // guess which cmake module version does the looking.
    fs::copy(&lib, prefix.join("lib").join("bz2.lib")).unwrap();
    fs::copy(
        bzip2_src.join("bzlib.h"),
        prefix.join("include").join("bzlib.h"),
    )
    .unwrap();
}

// ---------------------------------------------------------------------
// librnp — the final consumer of all deps above.
// ---------------------------------------------------------------------

/// Check out the pinned librnp source tree ([`RNP_REF`]) — one source for
/// every flavor.
///
/// Release tags use the release's source tarball, which bundles the
/// `src/libsexpp` submodule and needs no git; commit SHAs (or a tag whose
/// tarball cannot be fetched) fall back to a shallow git clone plus
/// submodule update.
fn prepare_librnp_source(src_dir: &Path) -> PathBuf {
    if RNP_REF.starts_with('v') {
        if let Some(release_src) = prepare_librnp_release(src_dir) {
            return release_src;
        }
        eprintln!("rnp-src: release source tarball unavailable for {RNP_REF}; falling back to git");
    }
    let rnp_src = src_dir.join("rnp-src");
    if !rnp_src.exists() {
        eprintln!("rnp-src: cloning librnp (shallow)...");
        run(
            Command::new("git")
                .args(["clone", "--depth", "1", "--no-checkout"])
                .arg("https://github.com/rnpgp/rnp.git")
                .arg(&rnp_src),
            "git clone librnp",
        );
    }

    // Sync the clone to the pin on every build — a cached clone from an
    // earlier pin must not keep serving stale source.
    run(
        Command::new("git")
            .args(["-C"])
            .arg(&rnp_src)
            .args(["fetch", "--depth", "1", "origin", RNP_REF]),
        "git fetch pinned librnp ref",
    );
    run(
        Command::new("git").args(["-C"]).arg(&rnp_src).args([
            "checkout",
            "--force",
            "--detach",
            "FETCH_HEAD",
        ]),
        "git checkout pinned librnp ref",
    );
    // libsexpp is a submodule of librnp and is linked into librnp.a.
    run(
        Command::new("git")
            .args(["-C"])
            .arg(&rnp_src)
            .args(["submodule", "sync", "--recursive"]),
        "git submodule sync",
    );
    run(
        Command::new("git").args(["-C"]).arg(&rnp_src).args([
            "submodule",
            "update",
            "--init",
            "--recursive",
        ]),
        "git submodule update",
    );
    eprintln!("rnp-src: librnp source at {RNP_REF}");

    rnp_src
}

/// Fetch and extract the librnp release source tarball for a release tag.
/// Returns `None` when the download fails so the caller can fall back to git.
fn prepare_librnp_release(src_dir: &Path) -> Option<PathBuf> {
    let extract_root = src_dir.join("rnp-release");
    let stamp = extract_root.join(".rnp-ref");
    if fs::read_to_string(&stamp).ok().as_deref().map(str::trim) == Some(RNP_REF)
        && let Some(top) = single_subdir(&extract_root)
    {
        eprintln!("rnp-src: librnp release source at {RNP_REF} (cached)");
        return Some(top);
    }
    let url =
        format!("https://github.com/rnpgp/rnp/releases/download/{RNP_REF}/rnp-{RNP_REF}.tar.gz");
    let bytes = download_with_retries(&url)?;
    let _ = fs::remove_dir_all(&extract_root);
    fs::create_dir_all(&extract_root).ok()?;
    extract_tarball_from(&bytes, &extract_root, &url);
    fs::write(&stamp, RNP_REF).ok();
    let top = single_subdir(&extract_root)?;
    eprintln!("rnp-src: librnp release source at {RNP_REF}");
    Some(top)
}

fn single_subdir(root: &Path) -> Option<PathBuf> {
    let mut dirs = fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir());
    let first = dirs.next()?;
    dirs.next().is_none().then_some(first)
}

fn build_librnp(src_dir: &Path, prefix: &Path, deps: &Deps, botan_prefix: &Path) {
    // One source tree for every flavor; the flavor only decides the CMake
    // options below.
    let flavor = Flavor::from_features();
    let rnp_src = prepare_librnp_source(src_dir);

    let (cc, cxx) = librnp_compilers();

    let build_dir = src_dir.join(LIBRNP_BUILD_DIR_NAME);

    // The full cmake configuration as one ordered value: fingerprinted
    // below to decide whether a cached rnp-build tree is still valid.
    let mut cmake_args: Vec<String> = vec![
        "-S".to_string(),
        rnp_src.display().to_string(),
        "-B".to_string(),
        build_dir.display().to_string(),
    ];
    // A user-supplied toolchain file owns compiler selection; our hardcoded
    // host defaults would override it and break cross builds.
    if !cross_toolchain_set() {
        cmake_args.push(format!("-DCMAKE_C_COMPILER={cc}"));
        cmake_args.push(format!("-DCMAKE_CXX_COMPILER={cxx}"));
    }
    // MSVC has no POSIX <dirent.h>/<getopt.h>; librnp's own sources
    // include both (uniwin.h -> getoptwin.h, file-utils.h,
    // librekey/rnp_key_store.cpp). Upstream's MSVC CI gets them from
    // vcpkg's MSBuild integration, which injects the port include dir
    // into EVERY target — find_path results alone only reach rnp-common
    // and the CLI targets, not librnp-obj. Our vendored compat headers
    // (compat/msvc/, MIT tronkko dirent + a declaration-only getopt shim)
    // replicate that global injection via /I on the flag vars.
    let msvc_compat = if target_is_msvc() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("compat")
            .join("msvc");
        Some(dir.display().to_string().replace('\\', "/"))
    } else {
        None
    };
    let cxx_force_include = if let Some(compat) = &msvc_compat {
        format!("-DCMAKE_CXX_FLAGS=/FI cstring /I{compat}")
    } else {
        "-DCMAKE_CXX_FLAGS=-include cstring".to_string()
    };
    cmake_args.extend([
        "-DCRYPTO_BACKEND=botan3".to_string(),
        "-DBUILD_SHARED_LIBS=OFF".to_string(),
        "-DBUILD_TESTING=OFF".to_string(),
        "-DENABLE_DOC=OFF".to_string(),
        "-DCMAKE_BUILD_TYPE=Release".to_string(),
        // librnp has translation units missing #include <cstring>;
        // force-include it. The spelling is toolchain-specific:
        // -include for gcc/clang, /FI for MSVC — cl ignores "-include"
        // (D9002) and then treats "cstring" as a SOURCE file (C1083),
        // which breaks cmake's compiler smoke test on the VS generator.
        cxx_force_include.to_string(),
        format!("-DCMAKE_PREFIX_PATH={}", deps.cmake_prefix_path()),
        format!("-DCMAKE_INSTALL_PREFIX={}", prefix.display()),
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5".to_string(),
        // Botan discovery authority: our staged Botan is what the final
        // link uses, so its headers must be what librnp is compiled
        // against. FindBotan ranks BOTAN_ROOT_DIR above pkg-config hints;
        // without it, a host pkg-config entry (e.g. Homebrew's botan-3.pc)
        // hijacks discovery via NO_DEFAULT_PATH and librnp gets compiled
        // against foreign headers while we link our Botan — a silent C++
        // ABI mismatch that crashes with garbage virtual dispatch
        // (rnpgp/rnp-rs#100).
        format!(
            "-DBOTAN_ROOT_DIR={}",
            botan_prefix.display().to_string().replace('\\', "/")
        ),
        "-DBOTAN_USE_PKGCONFIG=OFF".to_string(),
        // Seed FindBotan's cache entries directly as well. Cross toolchains
        // with CMAKE_FIND_ROOT_PATH can re-root the find_path/find_library
        // hints and silently leave Botan_FOUND false — which turns
        // ENABLE_CRYPTO_REFRESH off and links a featureless librnp
        // (aarch64-pc-windows-msvc cross builds, rnpgp/rnp-rs#146).
        // Pre-set cache entries skip the searches.
        format!(
            "-DBOTAN_INCLUDE_DIR:PATH={}",
            botan_prefix
                .join("include")
                .join("botan-3")
                .display()
                .to_string()
                .replace('\\', "/")
        ),
        format!(
            "-DBOTAN_LIBRARY:FILEPATH={}",
            botan_prefix
                .join("lib")
                .join("libbotan-3.a")
                .display()
                .to_string()
                .replace('\\', "/")
        ),
    ]);

    if let Some(compat) = &msvc_compat {
        // The CLI/example CMakeLists run find_path(GETOPT_INCLUDE_DIR /
        // DIRENT_INCLUDE_DIR) and find_library(GETOPT_LIBRARY) under
        // if(MSVC) and reference the results unconditionally; left
        // NOTFOUND they fail the whole cmake GENERATE step even though we
        // only ever build the librnp target. Presetting the vars skips
        // the searches. GETOPT_LIBRARY is only referenced by the CLI link
        // rules, which never execute — a placeholder path is enough; if
        // anyone ever does link a CLI against it, the empty archive fails
        // loudly instead of silently dropping getopt symbols.
        let placeholder = src_dir.join("rnp-msvc-getopt-placeholder.lib");
        fs::write(&placeholder, b"").ok();
        cmake_args.extend([
            format!("-DCMAKE_C_FLAGS=/I{compat}"),
            format!("-DDIRENT_INCLUDE_DIR={compat}"),
            format!("-DGETOPT_INCLUDE_DIR={compat}"),
            format!(
                "-DGETOPT_LIBRARY={}",
                placeholder.display().to_string().replace('\\', "/")
            ),
        ]);
    }

    // CRT pairing with the final Rust link (append_msvc_crt_args is the
    // Command-form twin used by the cmake-dep builder): crt-static means
    // every librnp object must be /MT or the exe link dies on missing
    // __imp_* CRT thunks (tamatebako/tebako#637's arm64 leg).
    if target_is_msvc() && crt_static() {
        cmake_args.extend([
            "-DCMAKE_POLICY_DEFAULT_CMP0091=NEW".to_string(),
            "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded".to_string(),
        ]);
    }

    // librnp's PQC and crypto-refresh switches, derived from the flavor.
    // Both are passed explicitly for every flavor: librnp 0.19.0 turns the
    // crypto-refresh on by default, so leaving it out would silently give
    // the default flavor v6 keys and signatures while the crate's own
    // `cfg(feature = "crypto-refresh")` expectations say otherwise.
    if flavor.pqc() {
        eprintln!("rnp-src: building librnp with ENABLE_PQC=ON");
        cmake_args.push("-DENABLE_PQC=ON".to_string());
    } else {
        cmake_args.push("-DENABLE_PQC=OFF".to_string());
    }
    if flavor.crypto_refresh() {
        eprintln!("rnp-src: building librnp with ENABLE_CRYPTO_REFRESH=ON");
        cmake_args.push("-DENABLE_CRYPTO_REFRESH=ON".to_string());
    } else {
        cmake_args.push("-DENABLE_CRYPTO_REFRESH=OFF".to_string());
    }

    // SEC1-loader probe verdict (rnpgp/rnp-rs#138, #140).
    //
    // librnp gates ENABLE_CRYPTO_REFRESH/ENABLE_PQC on a
    // check_cxx_symbol_exists probe for [`SEC1_PROBE_SYMBOL`] that links
    // ONLY the Botan archive (`set(CMAKE_REQUIRED_LIBRARIES
    // ${BOTAN_LIBRARIES})` right before the probe). With a static Botan
    // that probe link carries no transitive system libraries — no
    // -lpthread on glibc hosts (rnpgp/rnp#2667), no -lws2_32/-luser32 on
    // windows-gnu — so the probe fails its LINK, librnp silently flips
    // both features Off with a WARNING, and the install still lands under
    // the flavor's cache dir. Downstream, the first symptom is an FFI
    // undefined reference (rnp_op_encrypt_prefer_pqc_enc_subkey).
    //
    // The verdict is ours to give: the staged Botan archive is the exact
    // library the final link uses, so scan it for the probe symbol and,
    // when it is there, pre-seed the probe's cache variable — the fragile
    // probe link never runs. Pre-setting the variable skips
    // check_cxx_symbol_exists (it only runs when the result variable is
    // undefined), and it lands in cmake's cache so a reused build tree
    // keeps the verdict. Only the flavors that librnp can silently drop
    // need it; the Default flavor passes both options OFF and the flip is
    // a no-op. When the scan cannot vouch for the symbol, leave the probe
    // alone — the install gate below turns any silent drop into a FATAL
    // build error instead of a featureless green build.
    if flavor.crypto_refresh() {
        match botan_archive_has_symbol(botan_prefix, SEC1_PROBE_SYMBOL) {
            Some(true) => {
                eprintln!(
                    "rnp-src: staged Botan carries {SEC1_PROBE_SYMBOL}; \
                     pre-seeding the SEC1-loader probe verdict"
                );
                cmake_args.push(format!("-D{SEC1_PROBE_VAR}=1"));
            }
            Some(false) => eprintln!(
                "rnp-src: WARNING: the staged Botan archive does not carry \
                 {SEC1_PROBE_SYMBOL} (needs Botan >= 3.10.0); letting librnp's \
                 SEC1-loader probe run — the install gate fails this build if \
                 the features silently drop"
            ),
            None => eprintln!(
                "rnp-src: WARNING: could not scan the staged Botan archive for \
                 {SEC1_PROBE_SYMBOL}; letting librnp's SEC1-loader probe run — \
                 the install gate fails this build if the features silently drop"
            ),
        }
    }

    if cfg!(target_os = "macos") {
        cmake_args.push("-DCMAKE_OSX_DEPLOYMENT_TARGET=11.0".to_string());
    }

    // Windows + MSYS2: Botan's static lib references Winsock (ws2_32) and
    // CryptoAPI (crypt32) symbols. librnp's CMakeLists.txt uses its own
    // FindBotan.cmake (module mode), so our BotanConfig.cmake's
    // INTERFACE_LINK_LIBRARIES is never read. CMAKE_CXX_STANDARD_LIBRARIES
    // is ALWAYS appended to every C++ link command by cmake regardless of
    // generator or find_package mode — the bulletproof way to inject these.
    if cfg!(target_os = "windows") {
        cmake_args.push("-DCMAKE_CXX_STANDARD_LIBRARIES=-lws2_32 -lcrypt32".to_string());
    }

    // A reused CMakeCache keeps find_path results (BOTAN_INCLUDE_DIR is
    // sticky), so any configuration change must discard the tree. The
    // caller's cmake passthroughs alter cmake's view too — they belong in
    // the key even though BuildConfig deliberately does not own them.
    let stamp = src_dir.join("rnp-build.cmake-stamp");
    let fingerprint = cmake_fingerprint(
        &cmake_args,
        &env::var("RNP_CMAKE_TOOLCHAIN").unwrap_or_default(),
        &env::var("RNP_CMAKE_ARGS").unwrap_or_default(),
    );
    if fs::read_to_string(&stamp).ok().as_deref() != Some(&fingerprint) {
        eprintln!("rnp-src: cmake configuration changed; discarding cached librnp build tree");
        let _ = fs::remove_dir_all(&build_dir);
        fs::write(&stamp, &fingerprint).ok();
    }

    let mut cmd = Command::new("cmake");
    cmd.args(&cmake_args);
    append_cross_passthrough(&mut cmd);

    run(&mut cmd, "librnp cmake");

    assert_botan_headers_from_staged_prefix(&build_dir, botan_prefix);
    // Build only the library target. The rnp/rnpkeys CLI executables are of
    // no use to a static-library consumer, and on some cross builds rnp's
    // CMakeLists excludes the CLI from the build while its install rule
    // still references it — a bare `cmake --install` then fails. Skipping
    // the CLI also cuts compile time.
    run(
        Command::new("cmake").args([
            "--build",
            build_dir.to_str().unwrap(),
            "--target",
            "librnp",
            "--parallel",
            &nproc(),
            // Same multi-config contract as the dep builds (Visual Studio
            // would otherwise build Debug); a no-op on single-config.
            "--config",
            "Release",
        ]),
        "librnp build",
    );
    // Install only the development component (librnp.a, libsexpp.a, and all
    // rnp headers install under COMPONENT development upstream; the CLIs are
    // COMPONENT cli). Component-scoped install never touches the CLI rules,
    // so it cannot fail on an unbuilt executable.
    run(
        Command::new("cmake").args([
            "--install",
            build_dir.to_str().unwrap(),
            "--component",
            "development",
            "--config",
            "Release",
        ]),
        "librnp install",
    );
}

// ---------------------------------------------------------------------
// Flavor-resolution gate (rnpgp/rnp-rs#140): a build that asked for the
// pqc / crypto-refresh flavor must never leave a green build with the
// feature silently missing.
//
// librnp's CMake responds to a failing SEC1-loader probe by flipping
// ENABLE_CRYPTO_REFRESH and ENABLE_PQC to Off with only a WARNING, then
// builds and installs a classical-only library under the flavor's name
// (rnpgp/rnp#2667). The build.rs pre-seeds the probe from the staged
// Botan archive to prevent the known failure, and this gate is the
// authority afterwards: inspect the installed artifacts the way the
// issue sketches it (`nm librnp.a | grep <symbol>`), implemented as an
// archive byte-scan so it needs no nm/dumpbin on any host. A missing
// capability aborts the build with the probe cause named.
// ---------------------------------------------------------------------

/// Symbols the built librnp must carry for a flavor, beyond the classical
/// baseline. All are C API (`extern "C"`) names, unmangled in the archive.
///
/// - `rnp_ffi_create`: classical baseline — present in every flavor, so a
///   missing one means the archive itself is broken.
/// - `rnp_op_generate_set_v6_key`, `rnp_op_encrypt_enable_pkesk_v6`,
///   `rnp_op_encrypt_enable_skesk_v6`: the RFC 9580 crypto-refresh surface
///   (`RNP_EXPERIMENTAL_CRYPTO_REFRESH`; the first and third are the exact
///   symbols of the #140/#144 symptoms).
/// - `rnp_op_encrypt_prefer_pqc_enc_subkey`: the PQC-only surface
///   (`RNP_EXPERIMENTAL_PQC`; the symbol of the #138 windows-gnu report).
fn expected_symbols(flavor: Flavor) -> &'static [&'static str] {
    match flavor {
        Flavor::Default => &["rnp_ffi_create"],
        Flavor::CryptoRefresh => &[
            "rnp_ffi_create",
            "rnp_op_generate_set_v6_key",
            "rnp_op_encrypt_enable_pkesk_v6",
            "rnp_op_encrypt_enable_skesk_v6",
        ],
        Flavor::Pqc => &[
            "rnp_ffi_create",
            "rnp_op_generate_set_v6_key",
            "rnp_op_encrypt_enable_pkesk_v6",
            "rnp_op_encrypt_enable_skesk_v6",
            "rnp_op_encrypt_prefer_pqc_enc_subkey",
        ],
    }
}

/// Feature macros the installed `rnp/rnp_export.h` must define for a
/// flavor. librnp's CMake writes this header from the *resolved*
/// ENABLE_* values, so it is the configure's own record of which surface
/// it compiled (upstream's prebuilt CI asserts on it the same way:
/// `grep -q '^#define RNP_EXPERIMENTAL_PQC' rnp_export.h`).
fn expected_export_macros(flavor: Flavor) -> &'static [&'static str] {
    match flavor {
        Flavor::Default => &[],
        Flavor::CryptoRefresh => &["#define RNP_EXPERIMENTAL_CRYPTO_REFRESH"],
        Flavor::Pqc => &[
            "#define RNP_EXPERIMENTAL_CRYPTO_REFRESH",
            "#define RNP_EXPERIMENTAL_PQC",
        ],
    }
}

/// `nm <archive> | grep <symbol>` in pure Rust — the export-probe shape of
/// rnpgp/rnp-rs#140, without depending on nm/dumpbin being installed.
///
/// Scans the archive bytes for `<symbol>\0`: symbol names sit
/// NUL-terminated in every object format an ar archive carries (ELF and
/// COFF string tables, Mach-O symbol tables) and in the ar symbol index,
/// so the trailing NUL is the reliable name boundary. The scan is a
/// substring probe, so a longer symbol ending in the probed name also
/// matches; the safe direction is preserved — a false positive lets the
/// final link fail loudly on a genuinely missing symbol, it can never
/// mask a missing capability silently.
fn archive_contains_symbol(archive: &[u8], symbol: &str) -> bool {
    let mut needle = Vec::with_capacity(symbol.len() + 1);
    needle.extend_from_slice(symbol.as_bytes());
    needle.push(0);
    if needle.len() > archive.len() {
        return false;
    }
    archive.windows(needle.len()).any(|w| w == needle)
}

/// Anchored-line check for an installed export-header macro, mirroring the
/// `grep -q '^#define ...'` assertion in librnp's own prebuilt CI.
fn export_header_defines(header: &[u8], macro_line: &str) -> bool {
    String::from_utf8_lossy(header)
        .lines()
        .any(|line| line.starts_with(macro_line))
}

/// Whether the staged Botan archive (the exact library the final link
/// uses) carries `symbol`. `None` when the archive cannot be read — the
/// caller then leaves librnp's own probe in charge.
fn botan_archive_has_symbol(botan_prefix: &Path, symbol: &str) -> Option<bool> {
    let archive = botan_prefix.join("lib").join("libbotan-3.a");
    let bytes = fs::read(archive).ok()?;
    Some(archive_contains_symbol(&bytes, symbol))
}

/// First installed librnp archive under `lib_dir`, by [`LIBRNP_ARCHIVE_CANDIDATES`].
fn find_installed_librnp(lib_dir: &Path) -> Option<PathBuf> {
    LIBRNP_ARCHIVE_CANDIDATES
        .iter()
        .map(|name| lib_dir.join(name))
        .find(|path| path.exists())
}

/// The #140 gate: assert the install under `prefix` actually carries the
/// surface its flavor asked for. Panics (with the probe cause named and
/// the featureless install discarded) otherwise.
fn assert_flavor_resolved(prefix: &Path, build_dir: &Path, flavor: Flavor) {
    let lib_dir = prefix.join("lib");
    let Some(archive) = find_installed_librnp(&lib_dir) else {
        panic!(
            "rnp-src: the librnp install at {} carries no static library \
             (expected one of {}); the vendored build cannot continue",
            lib_dir.display(),
            LIBRNP_ARCHIVE_CANDIDATES.join(", ")
        );
    };
    let archive_bytes = fs::read(&archive)
        .unwrap_or_else(|e| panic!("rnp-src: failed to read {}: {e}", archive.display()));

    let missing_symbols: Vec<&str> = expected_symbols(flavor)
        .iter()
        .filter(|symbol| !archive_contains_symbol(&archive_bytes, symbol))
        .copied()
        .collect();
    if !missing_symbols.is_empty() {
        fail_featureless(
            prefix,
            build_dir,
            flavor,
            &format!("symbols {}", missing_symbols.join(", ")),
        );
    }

    let header = prefix.join("include").join("rnp").join("rnp_export.h");
    let header_bytes = fs::read(&header).unwrap_or_else(|e| {
        panic!(
            "rnp-src: failed to read the installed export header {}: {e}",
            header.display()
        )
    });
    let missing_macros: Vec<&str> = expected_export_macros(flavor)
        .iter()
        .filter(|macro_line| !export_header_defines(&header_bytes, macro_line))
        .copied()
        .collect();
    if !missing_macros.is_empty() {
        fail_featureless(
            prefix,
            build_dir,
            flavor,
            &format!("export-header macros {}", missing_macros.join(", ")),
        );
    }
}

/// Discard the featureless install and abort the build with the #140
/// FATAL. The discard mirrors the cmake-fingerprint cache invalidation:
/// the next build reconfigures instead of re-serving the bad artifacts.
fn fail_featureless(prefix: &Path, build_dir: &Path, flavor: Flavor, what: &str) -> ! {
    let message = featureless_panic_message(prefix, build_dir, flavor, what);
    eprintln!("{message}");
    let _ = fs::remove_dir_all(prefix);
    panic!("{message}");
}

/// The #140 FATAL: name the missing capability and the probe/threads cause
/// so the failure is actionable without re-running the configure.
fn featureless_panic_message(
    prefix: &Path,
    build_dir: &Path,
    flavor: Flavor,
    what: &str,
) -> String {
    format!(
        "rnp-src: FATAL: the {flavor:?} librnp build resolved FEATURELESS — \
         {what} absent from the install at {}.\n\
         \n\
         A vendored build invoked with the pqc / crypto-refresh flavor must never \
         produce a featureless library. Cause (the rnpgp/rnp#2667 class): librnp's \
         CMake probes the Botan FFI SEC1 loaders with \
         check_cxx_symbol_exists(\"{SEC1_PROBE_SYMBOL}\") linking only the static \
         Botan archive; when that probe's link fails (no transitive thread/system \
         libraries on the probe line: -lpthread on glibc hosts, -lws2_32 and \
         friends on windows-gnu), librnp silently turns ENABLE_CRYPTO_REFRESH and \
         ENABLE_PQC Off with a WARNING and still installs under the flavor's name. \
         rnp-src pre-seeds the probe's verdict ({SEC1_PROBE_VAR}) from the staged \
         Botan archive to prevent exactly this, so a featureless resolution means \
         the staged Botan itself lacks {SEC1_PROBE_SYMBOL} (Botan < 3.10.0) or the \
         probe dropped for another reason.\n\
         \n\
         The featureless install was discarded; the next build reconfigures. If it \
         fails again, inspect the configure log at {}/CMakeConfigureLog.yaml for \
         the probe's link errors and check that nothing overrode BOTAN_ROOT_DIR \
         via RNP_CMAKE_ARGS.",
        prefix.display(),
        build_dir.display(),
    )
}

// ---------------------------------------------------------------------
// Process utilities.
// ---------------------------------------------------------------------

fn nproc() -> String {
    Command::new("nproc")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "4".to_string())
}

fn download_and_extract(candidates: &[String], dest: &Path) {
    // Pure-Rust download path: no curl, no tar in PATH required. This
    // matters for Windows + MSYS2 UCRT64 (MSYS2 has them, but other
    // Windows toolchains may not) and minimal Linux images.
    //
    // Candidates are tried in order: each origin gets the full retry
    // budget (5 attempts, 2s backoff) to absorb transient 503s, and only
    // then does the next mirror get a chance — so a dead origin (the
    // sourceware 502 outage that took every CI leg down at once, #99)
    // costs its retries, not the build.
    for url in candidates {
        if let Some(bytes) = download_with_retries(url) {
            extract_tarball_from(&bytes, dest, url);
            return;
        }
        eprintln!("rnp-src: all retries against {url} failed; trying next mirror (if any)");
    }
    panic!(
        "rnp-src: failed to download from any of the {} candidate URL(s) after retries",
        candidates.len()
    );
}

fn download_with_retries(url: &str) -> Option<Vec<u8>> {
    let mut last_err: Option<String> = None;
    let mut body: Option<Vec<u8>> = None;
    for attempt in 1..=5 {
        // ureq 3.x: `ureq::get(uri).call()` returns Response<Body>;
        // the body is read via `res.body_mut().as_reader()` (the older
        // `res.into_reader()` was removed in 3.x).
        match ureq::get(url).call() {
            Ok(mut resp) => {
                use std::io::Read;
                let mut buf = Vec::with_capacity(2 * 1024 * 1024);
                match resp
                    .body_mut()
                    .as_reader()
                    .take(512 * 1024 * 1024)
                    .read_to_end(&mut buf)
                {
                    Ok(_) => {
                        body = Some(buf);
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(format!("attempt {attempt}: read body: {e}"));
                    }
                }
            }
            Err(e) => {
                last_err = Some(format!("attempt {attempt}: ureq: {e}"));
            }
        }
        eprintln!("rnp-src: download {url} failed (attempt {attempt}); retrying in 2s");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    if body.is_none() {
        eprintln!(
            "rnp-src: download {url} failed after 5 attempts: {}",
            last_err.unwrap_or_else(|| "unknown error".to_string())
        );
    }
    body
}

/// Extract a downloaded gzip tarball into `dest`.
fn extract_tarball_from(body: &[u8], dest: &Path, url: &str) {
    // Verify gzip magic bytes before attempting to decompress.
    if body.len() < 2 || body[0] != 0x1f || body[1] != 0x8b {
        let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]);
        panic!(
            "rnp-src: {url} did not return a gzip tarball (first {} bytes): {snippet}",
            body.len()
        );
    }

    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(body));
    let mut archive = tar::Archive::new(decoder);
    archive
        .unpack(dest)
        .unwrap_or_else(|e| panic!("rnp-src: failed to extract tarball from {url}: {e}"));
}

/// Capture stderr/stdout into the panic message so future failures
/// are diagnosable. Trade-off: callers lose live streaming; for the
/// long Botan compile, that's already handled by botan-src's own
/// stream-to-cargo. Use this for short configure/install steps where
/// error context matters more than progress visibility.
fn run(cmd: &mut Command, label: &str) {
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("rnp-src: failed to spawn {label}: {e}"));
    if !output.status.success() {
        panic!(
            "rnp-src: {label} failed with status {}\n\
             --- command ---\n\
             {cmd:?}\n\
             --- stdout ---\n\
             {}\n\
             --- stderr ---\n\
             {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

/// Recursively copy `src` into `dst`. Errors on IO failure but tolerates
/// destination-already-exists.
fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else {
            let _ = fs::remove_file(&to);
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Flavor mapping tests — the flavor → {cache dir, version, source} table
// is pure, so it is testable without compiling any C++.
// ---------------------------------------------------------------------

#[cfg(test)]
mod flavor_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn default_flavor_disables_pqc_and_the_crypto_refresh() {
        let f = Flavor::Default;
        assert!(!f.pqc());
        assert!(!f.crypto_refresh());
        assert_eq!(f.librnp_version(), RNP_VERSION);
        assert!(!f.needs_json_c(), "librnp vendors nlohmann/json");
    }

    #[test]
    fn crypto_refresh_flavor_enables_only_the_crypto_refresh() {
        let f = Flavor::CryptoRefresh;
        assert!(!f.pqc());
        assert!(f.crypto_refresh());
        assert_eq!(f.librnp_version(), RNP_VERSION);
    }

    #[test]
    fn pqc_flavor_enables_pqc_and_the_crypto_refresh() {
        let f = Flavor::Pqc;
        assert!(f.pqc());
        assert!(f.crypto_refresh(), "PQC composites need the crypto-refresh");
        assert_eq!(f.librnp_version(), RNP_VERSION);
    }

    #[test]
    fn cache_dirs_embed_the_pin_and_the_flavor() {
        // The cache dir embeds a slug of the pin: bumping RNP_REF
        // automatically invalidates cached artifacts from the old pin.
        let slug = rnp_ref_slug();
        assert_eq!(Flavor::Default.cache_dir(), format!("rnp-{slug}"));
        assert_eq!(
            Flavor::CryptoRefresh.cache_dir(),
            format!("rnp-{slug}-crypto-refresh")
        );
        assert_eq!(Flavor::Pqc.cache_dir(), format!("rnp-{slug}-pqc"));
    }

    #[test]
    fn ref_slug_keeps_a_sha_short_and_sanitizes_a_tag() {
        // A full SHA keeps the historical 8-character cache key.
        assert_eq!(
            ref_slug_for("e0583b6b07e82a76c5e7daa0e6d09f108f676e3f"),
            "e0583b6b"
        );
        // A tag is sanitized so it is a valid directory name and so
        // v0.19.0-rc.1 and v0.19.0 never share a cache.
        assert_eq!(ref_slug_for("v0.19.0-rc.1"), "v0-19-0-rc-1");
        assert_eq!(ref_slug_for("v0.19.0"), "v0-19-0");
        assert_ne!(ref_slug_for("v0.19.0-rc.1"), ref_slug_for("v0.19.0"));
    }

    fn os_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + use<'a> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), OsString::from(*v)))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    #[test]
    fn cc_cxx_env_steers_the_librnp_compilers() {
        // The #120 case: MSYS2 clangarm64 has no gcc — the caller's
        // CC/CXX must win over the gcc/g++ platform default.
        let (cc, cxx) = librnp_compilers_with(os_env(&[("CC", "clang"), ("CXX", "clang++")]));
        assert_eq!((cc.as_str(), cxx.as_str()), ("clang", "clang++"));
    }

    #[test]
    fn empty_cc_cxx_falls_back_to_platform_default() {
        let (cc, cxx) = librnp_compilers_with(os_env(&[("CC", "  ")]));
        assert_eq!((cc.as_str(), cxx.as_str()), ("gcc", "g++"));
    }

    #[test]
    fn macos_target_defaults_to_apple_clang() {
        let (cc, cxx) = librnp_compilers_with(os_env(&[("CARGO_CFG_TARGET_OS", "macos")]));
        assert_eq!(
            (cc.as_str(), cxx.as_str()),
            ("/usr/bin/clang", "/usr/bin/clang++")
        );
    }

    #[test]
    fn cmake_fingerprint_is_stable_for_identical_configuration() {
        let args = vec![
            "-S".to_string(),
            "/src/rnp".to_string(),
            "-DBOTAN_ROOT_DIR=/prefix/botan".to_string(),
        ];
        let first = cmake_fingerprint(&args, "", "");
        let second = cmake_fingerprint(&args, "", "");
        assert_eq!(first, second);
    }

    #[test]
    fn cmake_fingerprint_changes_with_any_configuration_input() {
        let args = vec!["-DBOTAN_ROOT_DIR=/a".to_string()];
        let base = cmake_fingerprint(&args, "", "");
        // A changed cmake arg (e.g. a new BOTAN_ROOT_DIR) must invalidate.
        assert_ne!(
            base,
            cmake_fingerprint(&["-DBOTAN_ROOT_DIR=/b".to_string()], "", "")
        );
        // So must the caller's toolchain / passthrough overrides.
        assert_ne!(base, cmake_fingerprint(&args, "/tc.cmake", ""));
        assert_ne!(base, cmake_fingerprint(&args, "", "-DENABLE_FOO=ON"));
    }

    #[test]
    fn cache_dirs_never_collide_across_flavors() {
        // Two flavors sharing a cache dir is the stale-artifact bug class
        // this enum exists to prevent. `crypto-refresh` and `pqc` produce
        // different libraries from the same source, so they need separate
        // cache dirs too.
        let dirs = [
            Flavor::Default.cache_dir(),
            Flavor::CryptoRefresh.cache_dir(),
            Flavor::Pqc.cache_dir(),
        ];
        for (i, a) in dirs.iter().enumerate() {
            for (j, b) in dirs.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "flavors {i} and {j} share a cache dir");
                }
            }
        }
    }

    #[test]
    fn from_features_matches_the_compiled_flavor() {
        // Under a default build this must be the default flavor; under
        // crypto-refresh the refresh flavor; under pqc the PQC flavor. The
        // cfg! consult and the enum are the same decision made once.
        let expect = if cfg!(feature = "pqc") {
            Flavor::Pqc
        } else if cfg!(feature = "crypto-refresh") {
            Flavor::CryptoRefresh
        } else {
            Flavor::Default
        };
        assert_eq!(Flavor::from_features(), expect);
    }

    #[test]
    fn pin_is_a_full_sha_or_a_release_tag() {
        // A short SHA would make the fetch/checkout in
        // prepare_librnp_source ambiguous; a release tag is accepted so
        // moving to v0.19.0-rc.1 (or v0.19.0) is a one-line change.
        let is_full_sha = RNP_REF.len() == 40 && RNP_REF.chars().all(|c| c.is_ascii_hexdigit());
        let is_tag = RNP_REF.starts_with('v')
            && RNP_REF
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
        assert!(
            is_full_sha || is_tag,
            "RNP_REF must be a full commit SHA or a release tag, got {RNP_REF}"
        );
    }

    #[test]
    fn crt_static_parsing_matches_only_the_exact_feature() {
        assert!(crt_static_in_features("crt-static"));
        assert!(crt_static_in_features("crt-static,panic=abort"));
        assert!(crt_static_in_features("panic=abort,crt-static"));
        assert!(!crt_static_in_features(""));
        assert!(!crt_static_in_features("panic=abort"));
        // Substring tricks must not trip it.
        assert!(!crt_static_in_features("crt-static-x"));
        assert!(!crt_static_in_features("xcrt-static"));
    }
}

// ---------------------------------------------------------------------
// Flavor-resolution gate tests (rnpgp/rnp-rs#138, #140). The validation
// is unit-tested against synthesized installs — a featureless one must
// fail, a resolved one must pass — so the gate does not depend on
// compiling librnp to prove itself.
// ---------------------------------------------------------------------

#[cfg(test)]
mod resolution_gate_tests {
    use super::*;

    fn temp_case(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rnp-src-gate-{}-{name}", std::process::id()))
    }

    /// Synthesize an install layout with the given archive bytes / header.
    fn stage_install(prefix: &Path, archive: &[u8], header: &[u8]) {
        let lib_dir = prefix.join("lib");
        let include_dir = prefix.join("include").join("rnp");
        fs::create_dir_all(&lib_dir).unwrap();
        fs::create_dir_all(&include_dir).unwrap();
        fs::write(lib_dir.join("librnp.a"), archive).unwrap();
        fs::write(include_dir.join("rnp_export.h"), header).unwrap();
    }

    fn run_gate(prefix: &Path, flavor: Flavor) -> Result<(), String> {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = std::panic::catch_unwind(|| {
            assert_flavor_resolved(prefix, &prefix.join("build"), flavor)
        });
        std::panic::set_hook(prev_hook);
        match result {
            Ok(()) => Ok(()),
            Err(payload) => Err(payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("non-string panic payload")
                .to_string()),
        }
    }

    #[test]
    fn expected_symbols_grow_with_the_flavor() {
        assert_eq!(expected_symbols(Flavor::Default), &["rnp_ffi_create"]);
        // The crypto-refresh symbols land with the refresh flavor, the PQC
        // symbol only with pqc — the #140 and #138 symptoms respectively.
        assert!(expected_symbols(Flavor::CryptoRefresh).contains(&"rnp_op_generate_set_v6_key"));
        assert!(
            expected_symbols(Flavor::CryptoRefresh).contains(&"rnp_op_encrypt_enable_pkesk_v6")
        );
        assert!(
            expected_symbols(Flavor::CryptoRefresh).contains(&"rnp_op_encrypt_enable_skesk_v6")
        );
        assert!(
            !expected_symbols(Flavor::CryptoRefresh)
                .contains(&"rnp_op_encrypt_prefer_pqc_enc_subkey")
        );
        assert!(expected_symbols(Flavor::Pqc).contains(&"rnp_op_generate_set_v6_key"));
        assert!(expected_symbols(Flavor::Pqc).contains(&"rnp_op_encrypt_enable_skesk_v6"));
        assert!(expected_symbols(Flavor::Pqc).contains(&"rnp_op_encrypt_prefer_pqc_enc_subkey"));
    }

    #[test]
    fn expected_export_macros_follow_the_flavor() {
        assert!(expected_export_macros(Flavor::Default).is_empty());
        assert_eq!(
            expected_export_macros(Flavor::CryptoRefresh),
            &["#define RNP_EXPERIMENTAL_CRYPTO_REFRESH"]
        );
        assert_eq!(
            expected_export_macros(Flavor::Pqc),
            &[
                "#define RNP_EXPERIMENTAL_CRYPTO_REFRESH",
                "#define RNP_EXPERIMENTAL_PQC",
            ]
        );
    }

    #[test]
    fn probe_constants_match_the_pinned_librnp_probe() {
        // Both names are pinned-tree internals (src/lib/CMakeLists.txt at
        // RNP_REF). If a pin bump renames them, this test flags it: the
        // pre-seed would silently stop applying and only the gate would
        // remain.
        assert_eq!(SEC1_PROBE_VAR, "_botan_has_sec1_loaders");
        assert_eq!(SEC1_PROBE_SYMBOL, "botan_pubkey_load_ecdsa_sec1");
    }

    #[test]
    fn archive_scan_matches_nul_terminated_symbol_names() {
        // A strtab-shaped blob: names are NUL-separated and only the tail
        // boundary is required, so the first entry (no leading NUL) hits.
        let strtab = b"\0other_sym\0rnp_op_generate_set_v6_key\0next_sym\0";
        assert!(archive_contains_symbol(
            strtab,
            "rnp_op_generate_set_v6_key"
        ));
        assert!(!archive_contains_symbol(
            strtab,
            "rnp_op_encrypt_prefer_pqc_enc_subkey"
        ));
        assert!(archive_contains_symbol(
            b"rnp_ffi_create\0",
            "rnp_ffi_create"
        ));
        // A symbol name must match whole (NUL-bounded); a prefix does not.
        assert!(!archive_contains_symbol(
            b"\0rnp_ffi_creat\0",
            "rnp_ffi_create"
        ));
        // Documented limitation: a longer symbol ending in the probed name
        // matches. The safe direction holds — the final link then fails
        // loudly on the genuinely missing symbol instead of us masking it.
        assert!(archive_contains_symbol(
            b"\0prefix_rnp_ffi_create\0",
            "rnp_ffi_create"
        ));
        // Degenerate inputs must not panic (windows() requires len >= n).
        assert!(!archive_contains_symbol(b"", "rnp_ffi_create"));
        assert!(!archive_contains_symbol(b"rn", "rnp_ffi_create"));
    }

    #[test]
    fn export_header_check_is_line_anchored() {
        let header = b"#ifndef RNP_EXPORT\n#define RNP_EXPORT\n\n#define RNP_EXPERIMENTAL_PQC\n";
        assert!(export_header_defines(
            header,
            "#define RNP_EXPERIMENTAL_PQC"
        ));
        // A mention inside a comment is not a definition.
        assert!(!export_header_defines(
            b"// #define RNP_EXPERIMENTAL_PQC is set by cmake\n",
            "#define RNP_EXPERIMENTAL_PQC"
        ));
        assert!(!export_header_defines(
            b"#define RNP_EXPORT\n",
            "#define RNP_EXPERIMENTAL_PQC"
        ));
    }

    #[test]
    fn featureless_pqc_install_fails_the_gate_and_is_discarded() {
        let root = temp_case("featureless");
        let prefix = root.join("rnp-e0583b6b-pqc");
        // A classical-only install: the library has the baseline symbol,
        // the export header has no experimental macros — exactly what a
        // silently dropped pqc flavor ships.
        stage_install(
            &prefix,
            b"\0rnp_ffi_create\0rnp_version_string\0",
            b"#ifndef RNP_EXPORT\n#define RNP_EXPORT\n#endif\n",
        );

        let message = run_gate(&prefix, Flavor::Pqc)
            .expect_err("a featureless pqc install must fail the gate");
        assert!(message.contains("FEATURELESS"), "{message}");
        assert!(
            message.contains("rnp_op_encrypt_prefer_pqc_enc_subkey"),
            "the missing capability must be named: {message}"
        );
        assert!(
            message.contains(SEC1_PROBE_SYMBOL),
            "the probe cause must be named: {message}"
        );
        assert!(message.contains("rnpgp/rnp#2667"), "{message}");
        assert!(message.contains("CMakeConfigureLog.yaml"), "{message}");
        assert!(
            !prefix.exists(),
            "the featureless install must be discarded so the next build reconfigures"
        );
    }

    #[test]
    fn crypto_refresh_gate_requires_the_skesk_v6_symbol() {
        let root = temp_case("missing-skesk");
        let prefix = root.join("rnp-v0.19.0-rc.1-crypto-refresh");
        // The #144 shape: PKESK v6 is present, but the ESK-v6 entry point is
        // missing from the archive; the gate must catch it before the Rust
        // linker reports an opaque undefined reference.
        stage_install(
            &prefix,
            b"\0rnp_ffi_create\0rnp_op_generate_set_v6_key\0rnp_op_encrypt_enable_pkesk_v6\0",
            b"#define RNP_EXPERIMENTAL_CRYPTO_REFRESH\n",
        );
        let message = run_gate(&prefix, Flavor::CryptoRefresh)
            .expect_err("a crypto-refresh install without the SKESK v6 symbol must fail");
        assert!(
            message.contains("rnp_op_encrypt_enable_skesk_v6"),
            "{message}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_resolved_archive_with_a_stale_export_header_still_fails_the_gate() {
        let root = temp_case("stale-header");
        let prefix = root.join("rnp-e0583b6b-pqc");
        stage_install(
            &prefix,
            b"\0rnp_ffi_create\0rnp_op_generate_set_v6_key\0rnp_op_encrypt_enable_pkesk_v6\
              \0rnp_op_encrypt_enable_skesk_v6\0rnp_op_encrypt_prefer_pqc_enc_subkey\0",
            b"#define RNP_EXPERIMENTAL_CRYPTO_REFRESH\n",
        );

        let message = run_gate(&prefix, Flavor::Pqc)
            .expect_err("a pqc header without RNP_EXPERIMENTAL_PQC must fail the gate");
        assert!(message.contains("export-header macros"), "{message}");
        assert!(
            message.contains("#define RNP_EXPERIMENTAL_PQC"),
            "{message}"
        );
    }

    #[test]
    fn pqc_install_with_the_full_surface_passes_the_gate() {
        let root = temp_case("resolved");
        let prefix = root.join("rnp-e0583b6b-pqc");
        stage_install(
            &prefix,
            b"\0rnp_ffi_create\0rnp_op_generate_set_v6_key\0rnp_op_encrypt_enable_pkesk_v6\
              \0rnp_op_encrypt_enable_skesk_v6\0rnp_op_encrypt_prefer_pqc_enc_subkey\0",
            b"#define RNP_EXPERIMENTAL_CRYPTO_REFRESH\n#define RNP_EXPERIMENTAL_PQC\n",
        );

        run_gate(&prefix, Flavor::Pqc).expect("a fully resolved pqc install must pass");
        // A passing gate leaves the install in place (nothing is rebuilt).
        assert!(prefix.join("lib").join("librnp.a").exists());
        // The default flavor ignores the experimental surface on purpose:
        // it asked for neither, so their absence is not a failure.
        run_gate(&prefix, Flavor::Default).expect("the default gate only checks the baseline");
        let _ = fs::remove_dir_all(&root);
    }
}
