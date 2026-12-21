# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-20

The first release. The crate carries the versioned BARE wire of the
Multiproof project: the schemas, the generated codecs, the two
envelopes, and the framing error.

### Added

- The schemas `schemas/transcript/v1.bare` and
  `schemas/multiproof/v1.bare`, with the notes on the shapes and the
  tag table in `schemas/README.md`. Each instruction of the full table
  is one union member of `Instruction` whose tag is the table tag of
  the instruction from `push` 0 to `check_possession_verify` 30. The
  `push` member carries its `index: uint` operand, and the two
  threshold members carry their `minimum` and `signers` operands. The
  top-level transcript type carries one list of instructions, and the
  container type carries the purpose data, the family data, the list
  of public values (the `bytes` union member of tag 0 and the
  `reference` union member of tag 1), and the verifier and prover
  transcripts.
- The schema folder modules the build script compiles:
  `transcript_v1` and `multiproof_v1`, one module per folder of the
  schemas directory.
- The envelopes `TranscriptVersioned` and `MultiproofVersioned` with
  `LATEST = 1` and the two-octet frame of the `u16` schema version.
  The seal helpers give the framed form of a versioned message, and
  the decode gives the message back with the checked version.
- The `WireError` type, `#[non_exhaustive]`, with the `Decode` and
  `Encode` variants over the framing errors of the runtime.
- The alias features `deprecated`, `legacy_chacha20_fallback`, and
  `wasm`, the empty slots behind the CI of the workspace.
