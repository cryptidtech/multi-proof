# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
- The 0.1.0 and 0.2.0 release history records with the multi-proof
  workspace changelog, which released this crate as a workspace member.

[0.3.0]: https://github.com/cryptidtech/multi-mpcith/releases/tag/v0.3.0
