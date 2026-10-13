# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The canonical `all-your-base` relay component recipe under `components/`. The
  guest is a separate build target: a `no_std` cdylib with the `dlmalloc`
  allocator, a custom panic handler, the `cabi_realloc` export, and the
  `wit-bindgen` generated bindings against its committed `wit/pop.wit` copy.
  The guest carries no cryptography: it decodes only the statement header
  proof role through a hand-written varint scan, appends the published path
  and key to the verification transcript, and delegates every proof check to
  the host imports.
- The committed component bytes at
  `components/all-your-base/all-your-base.wasm` and the `Makefile` targets.
  `make guests` rebuilds the component, and `make check` rebuilds and
  byte-compares against the committed bytes, so any byte drift fails the
  build.
- The `build.rs` build script and the `src/component.rs` constants. The
  build script computes the blake3-256 and SHA2-256 digests of the committed
  component bytes into `OUT_DIR/component_hashes.rs`. The module exports
  `ALL_YOUR_BASE_WASM`, the companion digests `ALL_YOUR_BASE_BLAKE3` and
  `ALL_YOUR_BASE_SHA2_256`, and the active `ALL_YOUR_BASE_HASH` pin: blake3
  by default, SHA2-256 under the `fips` feature.
- The `fips` feature: `fips = ["multi-hash/fips", "multi-transcript/fips"]`.
  Under `fips` the active relay pin hash is SHA2-256 and the transcript
  sponge is SHAKE256. Challenge and checkpoint values differ between the
  modes, so proofs verify only in the transcript mode they were built in.
  Engine commitment hashing stays blake3 by its domain tags. See
  `SECURITY.md`.
- The wit contract `wit/pop.wit` for package `cryptid:multiproof@1.0.0`: the
  `pop` host interface (`verify-pop`, `transcript-append`,
  `transcript-challenge`, `decode-multiproof`, `pq-only-codecs`,
  `kem-pop-codecs`, `scheme-suite-registry`) and the `all-your-base-script`
  world. This is the first release of the statement component recipe, with
  these deltas from the 2.0.0 statement component recipe draft: the
  `script-kind` enum and the `script-metadata` record stay deferred with the
  statement envelope; `decode-multiproof` reports the self-describing
  proof-system codec as the raw `u64` code instead of a `proof-suite` enum;
  its key-algorithm field is an `option` because an authorization statement
  may omit the key-algorithm attribute; the `payload` role variant is
  replaced by the open `site-local(u64)` role over the raw wire ids; and the
  three per-script worlds collapse into the one `all-your-base-script` world
  with its single `all-your-base` export.
- The `tests/component.rs` harness. It instantiates the committed bytes
  through `wasmtime`, implements all seven `pop` host imports over the
  native prover and verifier APIs, re-proves the digest pins before every
  instantiation, and round trips one publication of each active family. It
  pins the fail-closed rejection of the gate-pending ML-KEM suites and
  covers the role-mismatch, tamper, site-local, transcript-mode, and header
  rejection paths.

### Dependencies

- Added the build dependencies `blake3 = "1.8"` and `sha2 = "0.11"`,
  resolved to 1.8.7 and 0.11.0. The `sha2` version line matches the
  `multi-hash` build, so both SHA2-256 implementations resolve the same
  crate version and the digest pins never diverge.
- Added the dev dependency `wasmtime = "49.0"`, resolved to 49.0.2, with the
  component model, cranelift, and std features.
- The guest build target resolves `wit-bindgen = "0.46.0"` and
  `dlmalloc = "0.2.14"`.