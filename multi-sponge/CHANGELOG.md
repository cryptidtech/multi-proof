# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
  records in the multi-proof workspace changelog, which released this
  sponge as a workspace member.

[0.3.0]: https://github.com/cryptidtech/multi-sponge/releases/tag/v0.3.0
