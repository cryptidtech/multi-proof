# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.2] - 2026-12-30

The audit-fix patch release of the multi-proof workspace. The crate
itself takes one code change: the crate root forbids unsafe code. The
workspace-level changes ride in the root changelog.

### Security

- **XC-15.** `#![forbid(unsafe_code)]` at the crate root; the crate
  carries no unsafe code and no generated opt-out.

## [0.8.1] - 2026-12-27

The dependency patch release. The workspace merges its open
dependabot updates and the registry dependency requests of this
manifest keep their versions. No code change rides: the crate's
code, wire forms, and every pinned vector stay byte-identical.

### Dependencies

- **The patched workspace.** The workspace lock picks up the merged
  updates: the indirect dev-graph `walkdir` 2.5.1 (PR #4), the minor
  group of `multi-key` 5.1.0, `cc` 1.16.0, `find-msvc-tools` 0.1.18,
  `indexmap` 2.15.0, and `unicode-segmentation` 1.14.0 (PR #13), and
  the CI action updates of `dtolnay/rust-toolchain` (PR #10) and
  `actions/checkout` 7.0.1 (PR #11). This manifest pins no
  one of them: the bump carries the workspace release.

## [0.8.0] - 2026-12-25

### Changed

- **The dependency move.** The crate requires `multi-codec` 5, the
  majors of the 4.x family, and rises to 0.8.0 with the workspace. The
  digest transcript code changes in nothing, and its pins stay
  byte-identical.

## [0.7.0] - 2026-12-22

### Added

- **The `pqc` build profile.** The empty `pqc` feature marks the
  profile of the family, and one test under `pqc` pins the codec list
  of `AnyTranscript::from_codec`: the 512-bit codecs accept in every
  build, and no sub-512-bit codec joins the list, because a transcript
  digest is 64 bytes. The feature adds no dependency, compiles no new
  code, and every vector stays byte-identical.

## [0.6.0] - 2026-12-21

### Changed

- **The multi-codec 4 sigils.** `AnyTranscript::from_sigil` retires,
  and `AnyTranscript::from_codec` builds the transcript from one
  `Codec` of the multi-codec 4 table. The digest sigil aliases
  `SHA2_512_SIGIL`, `SHA3_512_SIGIL`, and `BLAKE2B_512_SIGIL` carry
  the codec values `Codec::Sha2512`, `Codec::Sha3512`, and
  `Codec::Blake2B512`, and an unsupported codec rejects with the same
  structured `UnsupportedHash` error.
- **The dependency rule.** `multi-codec` rides with
  `default-features = false, features = ["std"]`. The one-form rule of
  multi-codec 4 rejects a graph whose `serde` feature carries both
  wire forms, and this crate uses no form API of multi-codec.

## [0.5.0] - 2026-12-19

The digest transcript release. The Keccak-f1600 sponge duplex retires,
and the crate carries a digest transcript over any digest function
with a 64-byte output. No compatibility path with the 0.4.0 duplex
ships: the same absorb history derives different challenges under the
two constructions.

### Breaking

- **The sponge retires.** `Multisponge`, `SpongeMode`, the mode
  module, the error module, `MAX_CHALLENGE_BYTES`, and the `fips`
  feature leave the crate: `append_label` and `challenge_bytes`
  retire with the duplex, and no public function takes an output
  length. The state and one challenge are
  one digest of 64 bytes, and no function returns a part of a digest.

### Changed

- **The digest transcript.** `DigestTranscript<D>` holds one state of
  64 bytes over a digest function with a 64-byte output, and carries
  `new(domain)`, `absorb(label, data)`, and `squeeze(label)`. Each
  operation is one computation of the digest function, the squeeze is
  two, and each operand rides a one-octet operation tag and its
  big-endian 64-bit length, so an operand of any length is valid. The
  default alias is `Sha512Transcript` over `sha2::Sha512`.
- **The digest selection.** `AnyTranscript::from_sigil` builds the
  transcript from a multicodec sigil: SHA2-512 always compiles,
  SHA3-512 compiles behind the `sha3` feature, BLAKE2b-512 compiles
  behind the `blake2` feature, and every other sigil, including the
  sigils of functions with an output other than 64 bytes, gives
  `UnsupportedHash`.
- **Packaging.** The crate adds `#![no_std]`, and the dependencies
  become `digest` and `sha2` with no default features, with `sha3`
  and `blake2` as optional dependencies behind the default features
  `sha3` and `blake2`; `tiny-keccak` leaves. The known-answer vectors
  pin a squeeze with no absorb, one absorb, two absorbs, two
  squeezes, and an empty label, each for SHA2-512, SHA3-512, and
  BLAKE2b-512.

## [0.4.0] - 2026-11-29

### Breaking

- Removed the checkpoint and sealing API: `Multisponge::checkpoint`,
  `Multisponge::seal`, and the `SealedMultisponge` type. The proof
  stack's sealed-checkpoint pairing was removed with the push-only
  prover handoff redesign, and no consumer of the API remains. The
  committed challenge vectors of the known-answer tests are unchanged;
  the checkpoint digest vectors left with their API.
- Removed the `Error::UnsupportedHash` and `Error::Multihash` variants:
  only the checkpoint API produced them.
- Removed the `multi-hash` and `multi-codec` dependencies; the sponge
  needs no multihash framing and its wire surface is mode-value framing
  only.
- The `fips` feature no longer enables `multi-hash/fips`; it only
  switches the active duplex to the FIPS 202 SHAKE256.

### Changed

- The version stays at 0.4.0: a 0.4.0 sponge from the 2026-11-29
  release and a 0.4.0 sponge from this release produce the same
  outputs. The tests and the doc examples move from the retired
  `wacc-pop` string domain to the `multiproof-example` domain, and the
  known-answer constants the tests pin regenerate for the new domain
  bytes. No behavior change and no compatibility break ships.

## [0.3.0] - 2026-11-26

### Changed

- The crate renamed from `multi-transcript` to `multi-sponge`, and
  version 0.3.0 continues the `multi-transcript` 0.2.0 lineage through
  the rename. The sponge layer is unchanged: the duplex framing, the
  sponge modes and their `fips` feature, the seal/open state shape, and
  the checkpoint encodings carry over from the 0.2.0 lineage. The types
  `Multitranscript`, `SealedMultitranscript`, and `TranscriptMode`
  renamed to `Multisponge`, `SealedMultisponge`, and `SpongeMode`, and
  the identifiers named after them followed.
- A statement built against the multi-proof 0.4.0 container redesign
  derives different challenge bytes than a 0.3.0-era statement. The
  change rides the protocol's own absorb sequence and freshness
  derivation, which the multi-proof 0.4.0 release notes carry: the
  sponge crate itself stays wire-compatible with the 0.2.0 lineage.

### Notes

- This crate takes the `multi-sponge` name the rename leaves behind; the
  multi-transcript name moves to the 0.1.0 program-container crate. The
  0.1.0 and 0.2.0 release history of the multi-transcript lineage
  records below, with the text of the sections the multi-proof
  workspace changelog carried when it released this sponge as a
  workspace member.

## [0.2.0] - 2026-10-15

The security-remediation release of the statement protocol. The crate
rode it as 0.2.0 under the name `multi-transcript` that the 0.3.0
section carries into the `multi-sponge` name.

### Added

- `Multitranscript::seal()` and the `SealedMultitranscript` type. A live
  transcript finalizes into an immutable sealed state, and the open
  `Clone` on the transcript type is gone: two transcribers running from
  one mid-protocol copy would derive identical challenge streams, which
  is challenge reuse. `seal()` consumes the live transcript and freezes
  its state as a `SealedMultitranscript`, the immutable final state of
  the run. The sealed type is `Clone` — copies of finished protocol state
  cannot misbehave, and every clone reports the identical fixed
  checkpoint — and it exposes no absorb, no challenge derivation, and no
  path back to a live transcript; the sealed state is the only copyable
  form of transcript state.

## [0.1.0] - 2026-10-13

The first release, under the name `multi-transcript`.

### Added

- The `Multitranscript` absorb-challenge transcript with `new`,
  `append_label`, `challenge_bytes` (the label re-absorbs before the
  squeeze), and `checkpoint` through the `multi-hash` Builder. The
  `TranscriptMode` binding selects `Keccak` (0) or `Shake256` (1).
- The sponge modes. The default duplex is a Keccak-f1600 sponge. The
  `fips` feature switches the duplex to SHAKE256, the FIPS 202
  extendable-output function. Challenge and checkpoint values diverge
  between the modes, and a test pins the divergence.
- Known-answer tests for both modes with committed expected outputs, and
  multihash checkpoint round trips over the supported hash codecs.

[0.3.0]: https://github.com/cryptidtech/multi-sponge/releases/tag/v0.3.0
