# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Other

- Updated the following local packages: rnp-src by @[object]

### Other

- Updated the following local packages: rnp-src by @[object]

### Fixed

- Select the pregenerated bindings by the pinned librnp version by @[object]
- Resolve windows-gnu and windows-msvc cross-compile crypto-refresh and PQC flavors

### Other

- Release rnp-src 0.3.9 and rnp-rs 0.1.20 on the 0.19.0 pin by @[object]
- Release rnp-rs v0.1.19 (consumes rnp-src 0.3.8) by @[object]
- Link shell32 for the vendored Windows build (file-utils.cpp's SHGetFolderPathW) by @[object]

### Fixed

- No C++ stdlib line on MSVC targets — via CARGO_CFG, not cfg! by @[object]

### Added

- Sync vendored HEAD flavor to librnp main (pin, clone-sync, drop json-c) by @[object]

### Other

- Make docs.rs build work and clean every rustdoc warning by @[object]

### Added

- Botan 3.13.0 + mixed-graph duplicate-Botan detection (post-split port) by @[object]

### Other

- Split workspace into rnp-src / rnp-sys / rnp (botan-rs pattern) by @[object]
