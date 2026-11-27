# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
