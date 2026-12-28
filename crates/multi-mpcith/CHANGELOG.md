# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **The family-major port.** The manifest rises `multi-codec` to 5,
  `multi-hash` to 6, and the dev dependency `multi-key` to 6, each with
  `default-features = false` as before and the `blake3` named feature
  of the digest. The call sites change in nothing: the `Builder`
  streaming surface of multi-hash 6 (`new`, `update`, `output_len`,
  `try_build`, the `MAX_HASH_LENGTH` cap, and the
  `hash_compute_failed` and `output_len_invalid` error constructors)
  and the view builder of multi-key 6 (`ViewBuilder::with_local_codec`,
  `Multikey`) keep the shapes the engine uses, so the port stays a
  manifest edit and the proof logic changes in nothing. The lock
  resolves one version of every family crate after the port.

- **The unpublish of the engine.** The manifest takes
  `publish = false`: the engine ships no release while its audit
  findings stay open, and the workspace changelog records the member
  as unsupported.

## [0.6.0] - 2026-12-22

### Added

- **The `pqc` build profile.** The `pqc` feature forwards the digest
  profile to `multi-hash/pqc`, and every engine digest squeezes BLAKE3
  over 64 octets: the Fiat-Shamir digest, the Cv values and the fold
  root, the commitments, the seed-tree nodes, and the challenge
  expansion key. Every multi-hash squeeze emits exactly one 64-octet
  digest, and the squeezes of several digests walk a chain of them.
  The proofs of the two profiles do not interoperate: the framing is
  not self-describing, so a verifier of one profile desyncs at the
  first digest-sized field of a proof of the other and rejects with
  the structured framing errors, never a panic, and the round-trip
  tests pin both rejections. The default build keeps 32-octet digests,
  and every vector stays byte-identical.

### Changed

- **The dependencies of the profile.** `multi-hash` rises to 5.1 for
  the `pqc` rule of the digest builder, and the dev dependency
  `multi-key` rises to 5.0. No crate joins the engine graph, and no
  feature of the crate changes the wire forms.

## [0.5.1] - 2026-12-21

### Fixed

- **The form features forward to multi-hash.** The `serde`,
  `multiformats`, and `vbare` features of the crate forward to the
  same features of every family dependency — multi-codec AND
  multi-hash, whose form features carry forward to multi-codec and to
  multi-util — so a build that selects a form through the crate
  selects one wire form for the whole family graph. The forwarding of
  the sealed form pulls the `vbare` runtime and its compiler through
  multi-hash.

## [0.5.0] - 2026-12-21

### Changed

- **The forward-only family features.** `multi-codec` rises to 4.1
  and `multi-hash` to 5.0, each with `default-features = false` and
  the `blake3` named feature of the digest, and the dev dependency
  `multi-key` rises to 4 without default features, because the
  fixtures supply their own views through
  `ViewBuilder::with_local_codec`. The `std`, `serde`, `multiformats`,
  and `vbare` features of the crate are forward-only: each one
  forwards the same features of multi-codec and multi-hash, so the
  unification of the container selects one wire form for the whole
  graph. The crate carries no serialized types and no form module of
  its own, so no feature of the crate compiles wire code.

- **The alias features.** The empty alias features
  `deprecated`, `legacy_chacha20_fallback`, and `wasm` join as the
  slots behind the CI of the workspace.

## [0.4.1] - 2026-12-20

### Fixed

- The crate declares the `blake3` feature of `multi-hash` in its own
  manifest. The `multi-key` 3.2 dependency of the suite tests sets
  `default-features = false` on its own `multi-hash` dependency, so
  the graph no longer unifies the default features of `multi-hash`
  into this crate's build. The Fiat-Shamir digests of the engine are
  blake3 multihash digests, and the missing default made every proof
  run reject with `Multihash(UnsupportedHash { codec: blake3 })`. No
  code change rides: the manifest names the feature the digests
  always used.

## [0.4.0] - 2026-12-15

### Changed

- **Breaking — the sponge string domains rename.** The engine's
  commitment domain renames from `wacc-mpcith-commit-v1` to
  `multi-mpcith-commit-v1`, and the Fiat-Shamir and key-material domain
  renames from `wacc-mpcith-fs-v1` to `multi-mpcith-fs-v1`. Every hash
  output changes, so the regenerated known-answer constants and every
  0.3.0-era proof stop verifying. No compatibility path with the 0.2.0
  domains ships.

## [0.3.0] - 2026-11-26

### Added

- `Kkw18::state_positions(proof_bytes)`: the one-time state positions a
  proof consumed. The checked repetitions of a proof are exactly the
  repetitions the proof reveals response material for, so the read is
  the consumption record a one-time codec binds per proof. The
  positions are a fact of the proof bytes alone — the read needs no
  statement and no witness — and it rejects the framing failures
  `Kkw18::verify` rejects, plus a proof that checks a repetition twice.

### Changed

- The dependency graph moves to the next-generation releases:
  `multi-codec` 1.6 → 2.0 and `multi-hash` 2.0 → 4.0 (default features
  off, as before). The dev-dependencies follow the multi-proof
  workspace: the sponge dev-dependency moves to the renamed
  `multi-sponge` 0.3, and `multi-key` 2.3 → 3.0.
- The binding-input documentation names the shared sponge
  `Multisponge::challenge_bytes`, following the member crate rename.

### Notes

- The engine API keeps its shape: `prove` and `verify` carry the
  caller-supplied opaque `statement_digest` and `fs_seed` binding
  inputs, the proof wire form and the committed engine known-answer
  constants stay, and the version stamp tracks the multi-proof 0.4.0
  release this crate ships with.
- The 0.1.0 and 0.2.0 release history records below, with the text of
  the sections the multi-proof workspace changelog carried when it
  released this crate as a workspace member.

## [0.2.0] - 2026-10-15

The security-remediation release of the statement protocol. The crate
rode it as 0.2.0.

### Security

- The KKW18 binding caveat is documented where users read it: the crate
  documentation and the `Kkw18::new` contract. The suite layer must
  couple the external binding inputs `fs_seed` and `statement_digest` to
  the statement bytes a proof commits to, and no enforcement exists in
  this release: the engine checks the statement bits against the
  simulated output but cannot check that the caller's `statement_digest`
  derived from the same statement bits. A direct `Kkw18` caller must
  derive the digest from exactly the statement bytes the proof is
  generated over. The suite layer ships productization-gated: before the
  `mpcith` feature is productized, a suite-layer construction API must
  derive the statement digest internally from the statement bytes, and a
  cross-boundary test must prove the two values share one source.

## [0.1.0] - 2026-10-13

### Added

- The KKW18 MPC-in-the-head engine with preprocessing in the Picnic3
  line: GGM seed trees, repetitions with a soundness target of
  `2^-128`, blake3 commitment and Fiat-Shamir hashing through
  `multi-hash` domain tags, and mandatory external binding inputs
  `fs_seed` and `statement_digest`. The engine refuses to run without
  them.
- The circuit trait contract with checked arithmetic.
- The ML-KEM key-generation circuits for the 768 and 1024 suites over
  the 64-byte seed witness (`d || z`), cross-checked against the
  `ml-kem` reference, with known-answer tests and a verify-cost bench.
- The gate G1 report at `docs/gate-reports/ml-kem-g1.md`. The gate
  failed: the measured circuit sizes exceed the engine gate cap, so
  the suites `ml-kem-768-vg-v1` and `ml-kem-1024-vg-v1` stay
  registered but inactive in `multi-proof`.

[0.3.0]: https://github.com/cryptidtech/multi-mpcith/releases/tag/v0.3.0
