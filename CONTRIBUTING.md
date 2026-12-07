# Contributing to rnp-rs

Thanks for your interest in contributing! This document covers the
basics. The full architectural guide lives in
[`CLAUDE.md`](./CLAUDE.md); the per-phase TODO files in
[`TODO.roadmap/`](./TODO.roadmap) are the audit trail for each feature
area.

## Project layout

```
src/                       Rust source
├── lib.rs                 crate root + re-exports
├── context.rs             Context (rnp_ffi_t wrapper), PasswordProvider
├── key.rs                 Key + read getters + mutation methods + flags
├── key_options.rs         ProtectOptions, AddUidOptions, RevocationReason
├── keygen.rs              KeyBuilder, SubkeyBuilder, Algorithm/Curve/Hash/Cipher enums
├── keyring.rs             save/load/import/homedir/counts/IdentifierIterator
├── key_signature_builder.rs  3 signature-creation builders + shared trait
├── signature.rs           sign, sign_detached, sign_cleartext, verify, verify_detached
├── signature_handle.rs    Signature + Subpacket + SubpacketType + SignatureType
├── encrypt.rs             Encryptor, decrypt, AddPasswordOptions
├── verify.rs              VerifyOp, VerifyResult, VerifySignature, Recipient, Symenc
├── armor.rs               enarmor, dearmor, guess_contents
├── dump.rs                packet dumps + JSON helpers
├── security.rs            SecurityRule, feature queries, calculate_iterations
├── version.rs             version helpers
├── callbacks.rs           KeyProvider + RequestedKeyType + KeyRequestOutcome
├── secret.rs              SecretString (zero-on-drop)
├── strconv.rs             FromStr / Display impls for model enums
├── ops/
│   ├── mod.rs
│   └── io.rs              Input, Output, call_for_string helpers
├── context.rs             Context, KeyringFormat, PasswordProvider
├── error.rs               Error, ErrorKind, from_rnp_code, unknown_variant
├── ffi.rs                 bindgen output (do not edit)
tests/                     Integration tests (one file per concern)
examples/                  Runnable example programs
TODO.roadmap/              Per-phase TODO files (40 phases)
vendor/rnp/                librnp C++ source at the pinned commit (git submodule; documentation reference — the vendored build checks out the same commit via rnp-src)
build.rs                   Link-mode resolution + bindgen invocation
wrapper.h                  bindgen input
```

## Coding style

- `cargo fmt` is canonical. Run before every commit.
- `cargo clippy --all-targets -- -D warnings` must pass.
- Comments: explain *why*, not *what*. Default to no comments.
- No AI attribution in commit messages, PR descriptions, or code
  comments (no `Co-authored-by:`, no `Generated with`).

## Test matrix

Three configurations must stay green:

1. **Default** — system-installed librnp.
   ```sh
   cargo test
   ```
2. **Vendored** — rnp-src compiles the pinned librnp commit, Botan and the
   compression libraries from source.
   ```sh
   cargo test --features vendored
   ```
3. **crypto-refresh** — the same librnp with `ENABLE_CRYPTO_REFRESH=ON`.
   ```sh
   cargo test --features vendored,crypto-refresh
   ```
4. **PQC + crypto-refresh** — the same librnp with `ENABLE_PQC=ON` and
   Botan's PQC modules enabled (`pqc` implies `crypto-refresh`). The first
   build of each configuration compiles Botan, so expect ~40 min.
   ```sh
   cargo test --features vendored,pqc
   ```

## Adding a new C function wrapper

Pick a function from `include/rnp/rnp.h` (or the bindgen output at
`$OUT_DIR/bindings.rs`). End-to-end recipe:

1. **Find the right module**. Use the layout above. (e.g. key getters
   go in `src/key.rs`.)
2. **Wrap the C call**. Use the helpers in `src/ops/io.rs`:
   ```rust
   pub fn my_getter(&self) -> Result<String> {
       crate::ops::call_for_string(|raw| unsafe {
           ffi::rnp_key_get_my_field(self.handle, raw)
       })
   }
   ```
   For optional getters, use `call_for_optional_string` which maps
   `RNP_ERROR_NOT_FOUND` → `None`.
3. **Document**. A `///` doc comment with what the field means, not
   what the FFI call does.
4. **Test**. Add a round-trip test in the relevant `tests/*.rs` file.
5. **Re-export**. Add to `lib.rs` if it's a new public type.
6. **Update CLAUDE.md / TODO** if it's part of a tracked phase.

## Adding a new feature flag

1. Declare in `Cargo.toml` `[features]`.
2. In `build.rs`, gate any bindgen `clang_arg`s on `cfg!(feature = ...)`.
3. Use `#[cfg(feature = "...")]` on the affected types / methods.
4. Add to the CI matrix if the feature has runtime requirements.
5. Document in `README.adoc` Cargo features table.

## Bumping the vendored librnp

The build compiles `RNP_REF` in `rnp-src/src/lib.rs` (a pinned commit of
`rnpgp/rnp` `main` until a release tag exists, then the release tarball).
The `vendor/rnp` submodule is the in-tree reference copy of the same
commit and moves with it.

```sh
cd vendor/rnp
git fetch --tags origin
git checkout v0.X.Y                 # or the pinned commit
git submodule update --init --recursive
cd ../..
git add vendor/rnp
git commit -m "vendor/rnp: bump to v0.X.Y"
# then update RNP_REF (and RNP_VERSION) in rnp-src/src/lib.rs to match
cargo test --features vendored      # confirm green
cargo test --features vendored,pqc  # and the PQC leg
```

Regenerate the pregenerated bindings when the librnp API surface changes
(see `scripts/regenerate-bindings.sh`); `tests/ffi_parity.rs` fails until
every newly declared function is wrapped or excluded.

## Filing issues

- Search existing issues first.
- Include: librnp version (`rnp::version_string()`), Rust version
  (`rustc --version`), Cargo features enabled, OS, and a minimal
  reproduction.

## Pull requests

- One concern per PR. Split refactors from feature additions.
- Branch from `main`. Target `main`.
- All conversations resolved before merge.
- Squash-merge with a 50/72 commit message.

## License

By contributing you agree that your contributions are licensed under the
BSD-2-Clause license (see `LICENSE.md`).

## Ribose Contributor License Agreement

Before your first pull request can be merged in any Ribose GitHub
organization, you need to be covered by the Ribose Contributor License
Agreement (CLA). Sign once; one signature covers every Ribose
organization.

- **Individual contributors** — sign the Individual CLA at
  <https://cla.ribose.com/icla>. The `cla/ribose` check on your pull
  request reports the state, and you can also sign from the pull request
  by commenting `@ribose-cla agree` and completing the one-click link
  the App replies with.
- **Corporate contributors** — if your employer has an executed
  Organization CLA, the employer's Point of Contact adds your GitHub
  handle to its Schedule A at
  <https://cla.ribose.com/organizations>, or you can request coverage
  there yourself. No individual signature is then needed.
- **The full guide** — the signing flows and the agreement text are at
  <https://github.com/riboseinc/cla/blob/main/docs/SIGNING.md>.
