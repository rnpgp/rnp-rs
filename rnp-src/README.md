# rnp-src

Build scripts for compiling [librnp](https://github.com/rnpgp/rnp) and all its
C/C++ dependencies from source.

## What it does

When the `vendored` Cargo feature is enabled on the parent [`rnp-rs`](https://crates.io/crates/rnp-rs)
crate, `rnp-src`'s build script downloads and compiles:

| Dependency | Version | Purpose |
|---|---|---|
| **Botan** | 3.14.1 (via [`botan-src`](https://crates.io/crates/botan-src)) | Cryptographic backend |
| **zlib** | 1.3.1 | Compression |
| **bzip2** | 1.0.8 | Compression (with `bz_internal_error` shim) |
| **librnp** | pinned commit of `main`, reported as 0.19.0-pre | OpenPGP implementation (the thing we actually wrap) |

All four are statically linked into the final Rust binary. No system libraries
required. json-c stays a known dependency for librnp releases older than
0.19.0, which is what
[`Flavor::needs_json_c`](https://docs.rs/rnp-src/latest/rnp_src/enum.Flavor.html#method.needs_json_c)
tracks; no current flavor needs it, because librnp vendors nlohmann/json.

Source tarballs are downloaded at build time via pure-Rust HTTP + decompression
(ureq + flate2 + tar), so `curl` and `tar` are **not** required on the host. The
librnp source is a git checkout of the pinned commit, so `git` **is** required.

## Usage

You don't use this crate directly. It's pulled in automatically when you enable
the `vendored` feature on `rnp-rs`:

```toml
[dependencies]
rnp = { version = "0.1", features = ["vendored"] }
```

## Cargo features

| Feature | Description |
|---|---|
| `pqc` | Builds librnp with `ENABLE_PQC=ON` and Botan with the PQC modules (ML-KEM, ML-DSA, SLH-DSA). Implies `crypto-refresh`. |
| `crypto-refresh` | Builds librnp with `ENABLE_CRYPTO_REFRESH=ON` (RFC 9580: v6 keys and signatures, AEAD v2 SEIPD, Argon2). |

Every feature combo compiles the **same pinned librnp ref** — `RNP_REF`
in `src/lib.rs`, a commit of `rnpgp/rnp` `main` (the pin accepts a release
tag too, so switching to `v0.19.0-rc.1` or `v0.19.0` is a one-line change).
The features only add CMake options, and both options are always passed
explicitly:

| Flavor | librnp configuration |
|---|---|
| neither feature | `ENABLE_PQC=OFF`, `ENABLE_CRYPTO_REFRESH=OFF` |
| `crypto-refresh` | `ENABLE_CRYPTO_REFRESH=ON` |
| `pqc` | `ENABLE_PQC=ON` + `ENABLE_CRYPTO_REFRESH=ON` |

The crypto-refresh is switched off explicitly for the default flavor
because librnp 0.19.0 turns it on by default; the crate's feature set is
what decides between v4 and v6 keys. Each flavor installs into its own
prefix under `OUT_DIR` (`rnp-<pin>`, `rnp-<pin>-crypto-refresh`,
`rnp-<pin>-pqc`), so cached artifacts of one flavor are never served to
another.

## Platform support

| Platform | Status | Toolchain |
|---|---|---|
| Linux x86_64 | Tested in CI | gcc/g++ |
| Linux arm64 | Tested in CI | gcc/g++ |
| macOS Intel | Tested in CI | clang/clang++ |
| macOS ARM (Apple Silicon) | Tested in CI | clang/clang++ |
| Windows x86_64 | Tested in CI (MSYS2 UCRT64) | mingw-w64 gcc/g++ |

## Build requirements

- **C/C++ compiler**: gcc/g++ (Linux), clang/clang++ (macOS), or mingw-w64-ucrt-x86_64-gcc/g++ (Windows MSYS2 UCRT64)
- **cmake** >= 3.5
- **python3** (for Botan's `configure.py`)
- **make** (for bzip2 and Botan; not needed on platforms with Ninja-only cmake)

No `curl`, `tar`, or `bsdtar` needed — source downloads are pure Rust
(ureq + flate2 + tar). `git` is required: the pinned librnp commit is cloned
and checked out on every build.

First build takes ~30-40 min (Botan dominates); cached in `OUT_DIR` after that.

### Steering the compilers

rnp-src picks the compilers for the librnp (and zlib/bzip2) builds
with one precedence:

1. **`CC` / `CXX` environment variables** — set both when the two differ
   in name. This is how you build on compiler-toolchain-pure environments
   such as MSYS2 **clangarm64** (aarch64 Windows, LLVM only — no gcc
   exists there): `export CC=clang CXX=clang++`.
2. **Platform defaults**: `/usr/bin/clang`/`/usr/bin/clang++` on a macOS
   target, `gcc`/`g++` everywhere else.

A full CMake toolchain file overrides both: set
`RNP_CMAKE_TOOLCHAIN=/path/to/toolchain.cmake`. Individual extra flags
can be passed with `RNP_CMAKE_ARGS` (split on whitespace).

### Windows setup (MSYS2 UCRT64)

```sh
# In an MSYS2 UCRT64 shell:
pacman -S --needed \
  mingw-w64-ucrt-x86_64-gcc \
  mingw-w64-ucrt-x86_64-cmake \
  mingw-w64-ucrt-x86_64-make \
  mingw-w64-ucrt-x86_64-python3 \
  make
```

## License

BSD-2-Clause, matching [RNP](https://github.com/rnpgp/rnp).
