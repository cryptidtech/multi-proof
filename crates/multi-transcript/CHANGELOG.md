# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.2] - 2026-12-30

The audit-fix patch release of the multi-proof workspace. The crate
takes one code change: the crate root forbids unsafe code on the
default build, and the generated vbare modules keep the scoped
allowance under the manifest deny.

### Security

- **XC-15.** `#![cfg_attr(not(feature = "vbare"), forbid(unsafe_code))]`
  at the crate root; the manifest keeps `unsafe_code = "deny"` for the
  vbare build.

## [0.7.1] - 2026-12-27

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

## [0.7.0] - 2026-12-25

### Changed

- **The instruction cap moves into `validate`.** The
  `MAX_INSTRUCTIONS` check leaves `Transcript::new` and sits at the top
  of `Transcript::validate`, so `new`, `with_proof_values`, `from_table`,
  the builder assembly, and every wire decode enforce the cap in one
  place. A transcript over 256 instructions rejects with
  `TooManyInstructions` named by the instruction cap, where the same
  rule used to surface as the depth cap of the run. The docs of
  `validate` carry the error, and the run-semantics document states the
  prover end depth of 1 to the `MAX_PROOF_VALUES` of the engine where
  the text carried exactly one.

## [0.6.1] - 2026-12-21

### Fixed

- **The error module of the sealed form.** The `serde::vbare` module
  carries the family file trio to the end: the new `error` module
  re-exports the `Error` of the crate that the conversions of the
  sealed body return, and documents the two rejection surfaces — the
  envelope rejections of the `vbare` runtime ride the
  `DecodeError` of the runtime, and the role rules and the
  instruction-set rules of the conversions ride the crate `Error`,
  from `ValueIndexTooLarge` to `InvalidThreshold`. No existing name
  moves; the public surface grows `serde::vbare::error` and the
  `serde::vbare::Error` alias.
- **The version-zero rejection has its name.** The sealed open
  rejects the two-byte header of schema version 0, and the
  known-answer body under a version-zero header, each through the
  `UnsupportedVersion` kind: the new
  `test_open_rejects_version_zero` pins the rejection by name beside
  the unknown-version test, whose version-zero case it now shares.

## [0.6.0] - 2026-12-21

The fold. The wire forms of the transcript live with the crate, and the
schema sits under `schemas/vbare` of its owner.

### Changed

- **The `serde` feature takes exactly one wire form.** The feature
  no longer implies `multiformats`: a build of the transcript carries
  the multiformats form, the sealed VBARE form, or neither serde form
  at all, never both. The manifest forwards the `std`, `serde`,
  `multiformats`, and `vbare` features through multi-util with weak
  dependencies, so the unification of the graph selects one form.
- **The wire modules move in.** The multiformats wire of the
  instructions and the transcripts lives in
  `multi_transcript::serde::multiformats`, and the sealed framing with
  the generated schema of `schemas/vbare/transcript` and the
  `TranscriptVersioned` envelope lives in
  `multi_transcript::serde::vbare`. The `Transcript::seal()` layout,
  the conversions, and every pinned byte stay. The cross-form
  integration test of the two forms lives with the owners.

## [0.5.0] - 2026-12-20

The wire-feature release. The typed instruction lists of the
constructors, the `multiformats` feature that selects the multiformats
wire, and the `vbare` feature that converts the transcripts against
the versioned BARE schemas.

### Changed

- **The instruction lists of the constructors are typed.**
  `Transcript::new` and `Transcript::with_proof_values` take the
  member type of the set instead of the instruction of the full
  table, and the validation reads each member through the shared tag
  table, so a transcript of one set cannot carry an instruction
  outside the set at build or at decode time. The decoder rejects the
  union tags that the set carries no member of, and the serde forms
  are generic over the set.

- **The multiformats feature.** The feature is the default feature of
  the crate and carries the wire dependencies (multi-trait and
  unsigned-varint) as optional, so a build compiles the instruction
  set with no wire form. The `serde` feature requires it. The empty
  alias features `deprecated`, `legacy_chacha20_fallback`, and `wasm`
  join as the slots behind the CI of the workspace.

- **The vbare feature.** `From<&Transcript<S>>` converts a transcript
  to the generated schema type of the wire crate, and the `TryFrom`
  conversions of the sealed bytes build the transcript under the
  role and under the role and the proof-value cap. Every conversion
  runs the multiformats decoder rules through `Transcript::from_table`
  with the table caps, the role rules, the set of the transcript, the
  proof-value cap, and the push indexes.

## [0.4.0] - 2026-12-19

The instruction set release. `Command` becomes `Instruction`, the
tag table grows to 30 with the plain-check zoo, the inline threshold,
the group threshold, and the possession pair, and an engine picks its
subset of the table as one `InstructionSet` type. `squeeze` reads no
length operand and pushes 64 challenge octets. The run semantics
become a specification with conformance vectors. No compatibility
path with 0.3.0 ships: a 0.3.0 prover transcript with the old length
operand of `squeeze` fails the static shape check.

### Breaking

- **The rename to instructions.** `Command` becomes `Instruction`,
  and the rename changes each public name that holds `Command`.
  `command.rs` becomes `instruction.rs`, a command list becomes the
  instruction list of `Transcript`, and the public items and messages
  name their instructions now. The instruction bytes for the tags 0
  to 19 do not change, except that `squeeze` reads no length.
- **`squeeze` reads no length.** The `squeeze` instruction drops the
  length operand and pushes 64 challenge octets for its label, so the
  stack effect is `label -- challenge`, and the length cap leaves the
  crate. A 0.3.0 prover transcript with the length operand fails the
  static stack-shape check, because it ends with two values.

### Changed

- **The instruction set type.** The `InstructionSet` trait selects
  the instructions an engine supports: `from_instruction` returns
  `None` for an instruction outside the set, `to_instruction` returns
  the instruction of the full table, and `Transcript<S>` is generic
  over its set with the full table `Instruction` as the default set,
  so a transcript of one set cannot hold an instruction outside the
  set.
- **The instructions 20 to 30 join the table.** The plain-check zoo
  arrives as verify forms: `CheckEqVerify` (20), `CheckNeVerify` (21),
  `CheckRangeVerify` (22), `CheckPrefixVerify` (23),
  `CheckInSetVerify` (24), and `CheckMemberVerify` (25). The inline
  threshold arrives as `CheckThreshold` (26) with its `Verify` form
  (27) over the `ThresholdMinimum` and `ThresholdSigners` operand
  newtypes, with `MAX_THRESHOLD_SIGNERS` of 32 and one validating
  constructor that requires `1 <= minimum <= signers <= 32`.
  `CheckGroupThresholdVerify` (28) checks a signed group, and the
  possession pair `ProvePossession` (29) and `CheckPossessionVerify`
  (30) joins it. The `TranscriptRole` allow rules cover the new
  instructions: the verifier rejects the three generation
  instructions `Sign`, `Encapsulate`, and `ProvePossession`, and the
  prover rejects the check instructions.
- **The run-semantics specification and the conformance vectors.**
  `SEMANTICS.md` states the run semantics of the instruction table
  one time, and the `conformance` feature adds pure data: each
  `Vector` names one run case and carries the public values, the
  bindings, and the scripted check results a harness binds, so every
  interpreter of the stack instruction set proves the same vectors.
  The vectors change with `squeeze`, and each vector that uses it
  carries no length.

## [0.3.0] - 2026-12-15

The stack command set release. The instruction and program model of
0.2.0 retires whole, and a transcript becomes the ordered command list
of one container. No compatibility path with 0.2.0 ships: a 0.2.0
program container does not decode under this release.

### Breaking

- **The instruction and program model retires.** `Instruction`,
  `Program`, and `Descriptor` leave the crate, with the 0.2.0 wire
  extension and the check zoo that rode the program wire. No
  re-encoder exists.

### Changed

- **The stack command set.** A `Transcript` carries the ordered
  commands of one container: `push` over a `ValueIndex` immediate,
  `pop`, `dup`, `over`, `swap`, `absorb`, `squeeze`, `hash`, `sign`,
  `Encapsulate`, and one check command per provider check
  (`CheckCombinedSignature`, `CheckDetachedSignature`, `CheckPreimage`,
  `CheckDecapsulate`, and `CheckMpcith` for the MPC-in-the-head
  family), each with its `Verify` form. The role command sets
  (`TranscriptRole`) pin what a prover may run and what a verifier may
  run: a prover must generate and ends with exactly one value on the
  stack, a verifier must check.
- **The canonical wire.** `Transcript::encode` frames the command count
  and one tagged command per entry, every varuint is minimal-length,
  and `Transcript::decode` and `Transcript::validate` reject a
  non-canonical varuint, an unknown command tag, a command outside its
  role's set, a violated cap, a static stack-shape violation, and
  framing that runs past the input's end before any command runs. The
  known-answer constants regenerate under the new set, and the serde
  forms round-trip the command stacks.

## [0.2.0] - 2026-11-29

The public-input-block and zoo release of the program container wire.
No compatibility path with 0.1.0 ships: a 0.1.0 program container does
not decode under this release.

### Changed

- **Breaking — the public-input block on the wire.** A program
  container now encodes an ordered public-input block after the
  instruction list: each entry is a reserved id built by
  `public_input_id(position)` from a 256-cap block, and the program
  digest covers the block. The block is empty on a `Program::new`
  build; ` Program::new_with_public_inputs` carries one. A prover
  container rejects a non-empty block and rejects any non-`Push`
  instruction; the verifier-side zoo checks that take a key argument
  accept only public-input ids (`check_public_range`).
- **Breaking — the retirements on the wire.** `Seal` (tag 2) and
  `CheckEvidence` (tag 8) leave the instruction set and their tags
  reject at decode, alongside the unknown tags. The deposit-table
  handoff makes the seal instruction obsolete, and the evidence check
  retires with the declaration run.
- **Breaking — the zoo.** The check zoo grows the verdict connectives
  `And` and `Or` over referenced check positions, the push trio
  `PushData`, `PushProof`, and `PushVladSignature`, and the signature
  checks `CheckCombinedSignature` and `CheckDetachedSignature` over
  public-input keys. The tag space of this version is the values 0, 1,
  and 3 through 17.

## [0.1.0] - 2026-11-26

### Added

- The program container of the statement sponge: the wire layer a
  Multi-Proof verifier executes. Two forms share one wire shape, the
  prover program and the verifier program, and they pair into one
  two-stage run: a prover run absorbs its absorb steps, deposits pushed
  values, and seals its run state for handoff, and a verifier run opens
  the sealed run state, re-traces the same absorb history, squeezes the
  challenges, and runs the check instructions.
- `Program`, `ProgramRole`, and the two side sigils
  `PROVER_PROGRAM_SIGIL` and `VERIFIER_PROGRAM_SIGIL`. A program encodes
  the sigil, the role, the instruction count, and one tagged,
  varbytes-framed argument blob per `Instruction`. The encoding is
  canonical: every varuint is minimal-length, and `Program::decode`
  rejects every deviation from the rules — an unknown sigil, a role that
  disagrees with its sigil, a non-canonical varuint, an unknown or
  removed instruction tag, an instruction outside its side's set, a
  violated cap, and trailing octets all reject before any instruction
  executes.
- The instruction set `Instruction`: the absorb, challenge, seal, open,
  check, and push instructions (`Absorb`, `Challenge`, `Seal`, `Open`,
  `CheckFreshness`, `CheckPath`, `CheckKey`, `CheckSignature`,
  `CheckEvidence`, `VerifyFamily`, and `Push`), with the per-instruction
  cap check (`check_caps`) and the value-length cap (`check_value_len`).
- The caps `MAX_ID_LEN`, `MAX_LABEL_LEN`, `MAX_VALUE_LEN`,
  `MAX_CHALLENGE_LEN`, and `MAX_INSTRUCTIONS`.
- The program digest and the pinning surface. `program_digest` is
  blake3-256 by default and SHA2-256 under the `fips` feature.
  `ProgramDescriptor` carries a program and its digest, and
  `ProgramDescriptor::check` recomputes the digest over the
  descriptor's program bytes and rejects a mismatch before execution.
- The wire layer boundary: the crate carries no domain strings and no
  host assumptions, and it executes nothing. The executor, the
  derivation of prover programs, and the run context that resolves data
  ids live with the Multi-Proof implementation; this crate pins their
  shared wire, the caps, and the policy pinning surface.

### Notes

- The crate takes the `multi-transcript` name from the absorb-challenge
  transcript member of the multi-proof workspace, which renamed to
  `multi-sponge` at 0.3.0; this crate starts at 0.1.0 with the
  program-container role.

[0.1.0]: https://github.com/cryptidtech/multi-transcript/releases/tag/v0.1.0
