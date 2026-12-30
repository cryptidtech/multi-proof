# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.10.2] - 2026-12-30

The audit-fix patch release. The workspace corrects MP-17, raises the
multi-mpcith dev-dependency to multi-key 7 so the lock holds one
version of each family crate, and lands the shared 2026-12 changes:
the pinned msrv and fuzz toolchains, the licenses gate, the
unsafe-code forbids on the default builds, the heapless-free postcard
dev-dependency, the CI trust model, and the supported-lines table. No
wire or KAT change rides: the derived wire cap stays 256, the
mock-possession canary still refuses release builds, and the pinned
vectors stay byte-identical. The published members move to
multi-sponge 0.8.2, multi-transcript 0.7.2, and multi-proof 0.10.2.

### Security

- **MP-17.** The wire value cap derives from the in-memory cap through
  the unsigned wire arithmetic, so the wire gate and the maximum the
  error names cannot drift apart (multi-proof 0.10.2).
- **XC-15.** The crate roots forbid unsafe code on the default build;
  the generated vbare modules keep the scoped allowance under the
  manifest deny (multi-proof and multi-transcript), and multi-sponge
  forbids unconditionally.
- **XC-17.** The postcard dev-dependency turns its default features
  off, so the unsound heapless 0.7.17 chain and its unmaintained
  atomic-polyfill dependency leave the lock.
- The shared changes X4 (pinned msrv and fuzz toolchains), XC-16
  (licenses gate), XC-11 (CI trust model), and XC-13 (supported
  lines) land in this workspace with the members' 0.8.2 / 0.7.2 /
  0.10.2.

## [0.10.1] - 2026-12-27

The dependency patch release. The workspace merges its open
dependabot updates and bumps the three published members to their
patch versions. No code change rides: the member code, the wire
forms, and every pinned vector stay byte-identical, and the
multi-mpcith member takes its manifest port to the family majors
under `## [Unreleased]` in its own changelog, with `publish = false`.

### Dependencies

- **The merged dependabot updates.** PR #10 updates the
  `dtolnay/rust-toolchain` action requirement to
  `e3de266d830a87de7ef0d2a8fd0427848d6e58f1`, and PR #11 updates
  `actions/checkout` from 4.4.0 to 7.0.1. PR #4 bumps the indirect
  dev-graph `walkdir` from 2.5.0 to 2.5.1, of the criterion bench
  harness. PR #13 bumps the minor group: `multi-key` 5.0.0 to 5.1.0,
  `cc` 1.10.0 to 1.16.0, `find-msvc-tools` 0.1.15 to 0.1.18,
  `indexmap` 2.14.2 to 2.15.0, and `unicode-segmentation` 1.13.3 to
  1.14.0.
- **The member patches.** multi-sponge releases 0.8.1,
  multi-transcript releases 0.7.1, and multi-proof releases 0.10.1;
  the member changelogs record the same workspace updates, and the
  `multi-mpcith` member stays unpublished with its manifest now on
  `multi-codec` 5, `multi-hash` 6, and the dev dependency
  `multi-key` 6.

## [0.10.0] - 2026-12-25

The security audit release. The workspace applies the findings of the
December 2026 audit: every count and every length cap of the decode and
builder paths binds before the input materializes, the mock possession
generator serves only its own codec, and the multi-mpcith member is
documented as unsupported. No wire form changes: the known-answer pins
of both forms stay byte-identical. The release ships in the
`multi-sponge`, `multi-transcript`, `multi-proof` publish order, and
`multi-mpcith` ships no release with findings open.

### Changed

#### multi-sponge (0.8.0)

- **The dependency move.** The crate requires `multi-codec` 5, the
  majors of the 4.x family, and rises to 0.8.0 with the workspace. The
  digest transcript code changes in nothing, and its pins stay
  byte-identical.

#### multi-transcript (0.7.0)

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

#### multi-proof (0.10.0)

- **The builder checks the count and the size.** The `Builder` rejects
  a value table above `MAX_PUBLIC_VALUES` before it copies the values
  into the wire table, and the vbare-only build seals the purpose and
  the family and rejects a container above `MAX_DECODED_SIZE`.
- **The readable caps bind before materialization.** The readable
  decoders reject an encoded string above its encoded-size cap before
  the base decode, in both wire forms, and reject a table whose value
  count is over `MAX_PUBLIC_VALUES` before any entry decodes.
- **The sealed caps bound the decoded body.** The open of the sealed
  form rejects a value table and each transcript over the 256 cap; the
  runtime reader of the sealed form bounds its list preallocation by
  the remaining input, so no claimed count allocates beyond the
  bounded body.
- **The mock generator binds to the mock codec.** `MockGenerator`
  serves only the private-use `mock-kem-pop` codec; the real ML-KEM
  public key codecs reject. A build with `mock-possession` on without
  debug assertions is a compile error, and the CI carries the debug
  test and the release rejection of the feature.
- **The doctests port to set-portable purposes.** The three doc
  examples build over `Varbytes` purposes, so the examples compile on
  every feature set the family workflow runs.
- **The multi-mpcith member is unsupported.** The member keeps its
  dependency majors and ships no release; its README carries the
  unsupported notice and the open findings MP-01, MP-03, MP-08, MP-09,
  MP-10, and MP-11, and the security policy carries the same notice.

## [0.9.1] - 2026-12-21

### Fixed

- **The error module of the sealed form.** The `serde::vbare` module
  carries the family file trio to the end: the new `error` module
  re-exports the `Error` of the crate, whose `Wire` variant carries
  the `WireError` of multi-util and whose variants the open
  validation returns for the container rules, and documents the
  rejection surfaces. No existing name moves; the public surface
  grows `serde::vbare::error` and the `serde::vbare::Error` alias.
- **The version-zero rejection has its name.** The container open
  rejects the two-byte header of schema version 0, and the
  known-answer container body under a version-zero header, each
  through the `UnsupportedVersion` wire kind: the new
  `test_open_rejects_version_zero` pins the rejection in the vbare
  tests, and the new `open_rejects_version_zero` pins the
  cross-form surface beside `open_rejects_unknown_version`.

## [0.9.0] - 2026-12-21

The fold. The BARE wire crate and its unpublished test crate are gone:
each schema and every wire form lives with its owner
crate, and the crate carries its own cross-form tests. The graph takes
exactly one wire form per serde feature.

### Breaking

#### multi-proof

- **The `serde` feature takes one wire form.** The feature separates
  from the form features: a build of the container carries the
  multiformats form, the sealed VBARE form, or neither serde form at
  all, never both. The manifest forwards the form features through
  multi-util with weak dependencies, so the unification of the graph
  selects one form. A serde build with neither form, or with both,
  rejects with the one-form message of multi-codec.
- **The wire modules move in.** The multiformats code of the container
  lives in `multi_proof::serde::multiformats`, and the sealed framing
  with the generated schema of `schemas/vbare/multiproof` and the
  `MultiproofVersioned` envelope lives in `multi_proof::serde::vbare`.
  The `VbareValue` trait of a purpose or family value is the multi-util
  3 trait, re-exported. The readable form and the binary form carry the
  same five fields in both wire forms: the transcripts ride the sealed
  bytes of their own form.
- **The cross-form test moves in.** `tests/cross_form_tests.rs` carries
  the known-answer bytes of one transcript and two containers, the
  round trips of both forms, the content invariance, and the rejections
  of the sealed framing, behind the required features of both forms.

#### multi-transcript

- The sealed framing of the transcript moves into
  `multi_transcript::serde::vbare` with the generated schema of
  `schemas/vbare/transcript`, and the multiformats wire moves into
  `multi_transcript::serde::multiformats`. The `serde` feature no
  longer implies `multiformats` and takes exactly one wire form.

#### the workspace

- **Six members become four.** The crates are multi-proof,
  multi-transcript, multi-sponge, and multi-mpcith.
- **The `multi-codec-2` transition dependency drops.** multi-mpcith
  moves to multi-codec 4.1, multi-hash 5, and the dev dependency
  multi-key 4, each without default features, and its `std`, `serde`,
  `multiformats`, and `vbare` features are forward-only. The lock file
  carries multi-codec 4.1 only.
- **The CI runs the three feature sets per member** through the
  `-p` runs of the shared workflow, and multi-sponge runs only the
  multiformats set.

## [0.8.0] - 2026-12-20

The wire-form release. The workspace moves its members under
`crates/`, names every algorithm sigil through the multi-codec 4
codec table, and gives the container and the transcripts two
selectable wire forms: the multiformats form behind the default
`multiformats` feature, and a new sealed VBARE form behind the
`vbare` feature, whose versioned BARE schemas live in the new
`multi-proof-wire` crate. The 0.7.0 container above is the design
baseline: the container design stays, and the one wire change this
release carries is the mock generator's proof sigil.

### Changed

#### multi-proof

- **The workspace layout.** The member crates `multi-transcript`,
  `multi-sponge`, and `multi-mpcith` move under `crates/`, and the
  workspace adds `multi-proof-wire` and the unpublished test crate
  `multi-proof-tests`. The workspace `[lints]` table governs every
  member, and the publish metadata of every member matches the root
  package. The lockfile stays one file for the workspace.
- **The multi-codec 4 sigils.** Every algorithm sigil of the
  workspace is a `Codec` value of the multi-codec 4 table. `SIGIL`
  stays the multiproof-evidence value, and the validation of public
  value 0 checks the multihash rows through the tag column of the
  table instead of its frozen code list: it keeps 122 of the 123
  codes of the list and adds the 236 multihash rows the list omitted.
  `Builder::hash(codec)` names the hash function of the transcripts
  over one `Codec`, with SHA2-512 as its default, and the possession
  sigils, the served key codecs, the generator map, and the
  possession error payloads are codec values. The mock generator
  names mock-kem-pop `0xd04018` instead of the private-use code
  `0x3fff00`, so the leading varuint of each mock proof changes.
- **The transition dependency `multi-codec-2`.** multi-util 2 still
  names its codec inside its `CodecInfo` impl, so the crate carries
  the multi-codec 2 dependency under the renamed crate name
  `multi-codec-2`, documents the multiproof-evidence code conversion
  between the two tables, and pins the equality of the two codes
  with a test. The dependency leaves when multi-util moves to
  multi-codec 4.
- **The typed instructions of the builder.** `Builder::verifier()`
  and `Builder::prover()` take the member type of the engine's
  instruction set instead of the instruction of the full table, and
  the serde decoder reads the two transcripts under the set of the
  engine. `Multiproof::rebind` converts the stored members through
  the target set with one conversion helper, and an instruction
  outside the target set rejects. Two subset engines in the tests
  pin the behavior: a lock engine over the tags 0 to 20, 26, and 27
  with one proof value, and a policy engine over the tags 0 to 8,
  15, 17, 20 to 25, and 28 to 30 with sixteen proof values.
- **The two wire-form features.** The `multiformats` feature (the
  default) selects the multiformats wire of the container: the sigil
  frame, the container version, the canonical varuint value table,
  and the multibase string form. The six dependencies of the form
  (multi-base, multi-trait, the transition codec, multi-util,
  unsigned-varint, and serde) are optional behind it, so the crate
  compiles with no wire form, with one, or with both. The `serde`
  forms require the multiformats form. The features `deprecated`,
  `legacy_chacha20_fallback`, and `wasm` join as empty alias slots
  for the feature-driven CI.
- **The sealed VBARE form.** The `vbare` feature carries the
  versioned BARE form of the container. `Multiproof::seal()` writes
  the schema version `1` as a little-endian `u16` and then the BARE
  body of the container schema, and `Multiproof::open()` decodes the
  frame and runs the shared validation of the container parts. The
  purpose and the family are values of the consumer's own schema
  through the `VbareValue` trait, and public value 0 is the varuint
  bytes of the hash codec. The conversion to the generated wire
  instruction is fallible, because the BARE union of schema version
  1 is closed: an instruction that the newest schema carries no
  union member of rejects with
  `Error::InstructionNotInSchema { tag }`, so `seal` returns
  `Result`. The `Wire` variant of `Error` wraps the framing error of
  the wire crate.
- **The cross-form test crate.** `multi-proof-tests` carries the
  integration tests of the two forms in the workspace: the
  known-answer bytes of one transcript and of two containers, the
  round trips of each form, the content invariance across the forms,
  and the rejection battery of the sealed framing (truncated,
  trailing, non-shortest and above-64-bit varints, unknown version,
  unknown union tag, an instruction outside the engine set, a value
  0 that is not a multihash code, and a purpose that does not open).
  The crate publishes nothing, and its `multi-codec` dependency
  carries no default features, so the serde-and-two-forms rule of
  multi-codec 4 stays out of its graph.
- **Feature-name note.** The tectonic plans name the BARE feature of
  the form `bare`; this workspace selected the name `vbare`. The
  tectonic plans must change their name or add an alias.

#### multi-transcript 0.5.0

- **The typed instruction lists.** `Transcript::new` and
  `Transcript::with_proof_values` take the member type of the
  instruction set, the serde forms are generic over the set, and the
  decoder reads the tags under the set, so a transcript of one set
  cannot carry an instruction outside the set.
- **The multiformats feature.** The feature is the default feature
  of the crate, the `serde` feature requires it, and its wire
  dependencies (multi-trait and unsigned-varint) are optional, so a
  build compiles the instruction set with no wire form.
- **The vbare feature.** The `From` and the two `TryFrom`
  conversions carry the generated schema type of the wire crate, and
  each conversion applies the decode rules of the container through
  `Transcript::from_table`.

#### multi-sponge 0.6.0

- **The multi-codec 4 sigils.** `AnyTranscript::from_sigil` retires,
  and `AnyTranscript::from_codec` builds the transcript from one
  `Codec`; the digest sigil aliases carry `Codec::Sha2512`,
  `Codec::Sha3512`, and `Codec::Blake2B512`, and an unsupported
  codec rejects with the structured `UnsupportedHash` error.
- **The dependency rule.** `multi-codec` rides with no default
  features, per the one-form rule of multi-codec 4.

#### multi-mpcith 0.4.1

- **The `blake3` feature of `multi-hash` in the crate's own
  manifest.** The re-resolved `multi-key` 3.2 dev-dependency stops
  unifying the default features of `multi-hash` into the graph, and
  the Fiat-Shamir digests of the engine are blake3 multihash
  digests, so the crate names the feature itself. No code change
  rides.

#### multi-proof-wire 0.1.0

- **The new crate.** The versioned BARE wire of the Multiproof
  project: the schemas `schemas/transcript/v1.bare` and
  `schemas/multiproof/v1.bare`, whose `Instruction` union carries
  one member per table tag, the generated modules `transcript_v1`
  and `multiproof_v1` from the build script, the
  `TranscriptVersioned` and `MultiproofVersioned` envelopes with
  `LATEST = 1`, and the `WireError` framing error.

### CI

- The workflow and the dependabot file are byte-identical copies of
  the `multi-key` files, and each member of the workspace carries
  the three alias features. Every command of the workflow passes
  locally: the format check, the clippy of all targets and all
  features with `-D warnings`, the build with the target triple, the
  test step whose 18 suites match the counts of the tests above, and
  `cargo doc`, which the copied workflow carries no step of.
- The audit of the copied workflow was red on the tracked lockfile,
  and the re-resolution moved the multi-key subtree (`multi-key`
  3.2.0 with `sad-rsa` 0.10.7 and `blsful` 4.2.1 behind it),
  `curve25519-dalek` 5.1.0, `p521` 0.14.1, and `serde_json` 1.0.157
  into the lock. Every patched version sits inside the range of its
  manifest request, and the audit is clean.

### Dependencies

- The `multi-codec` dependencies of `multi-proof`, `multi-sponge`,
  and the test crate carry `default-features = false, features =
  ["std"]`. The one-form rule of multi-codec 4 rejects a graph whose
  `serde` feature carries both wire forms, and the `serde` features
  of this workspace need only the multiformats form.
- The container dependency of `multi-proof` raises to
  `multi-transcript` 0.5 and `multi-proof-wire` 0.1.

## [0.7.0] - 2026-12-19

The engine release. The container drops the role value and moves to
container version 66, and one container carries two transcripts, the
verifier transcript and an optional prover transcript, under one
engine type parameter that is not on the wire. The instruction model
renames from commands to instructions, the instruction tag table grows
to 30 with the group-threshold and possession instructions, and each
container names the hash function of its transcripts in public value
0. The proof of possession becomes a generator trait behind
`Generators`. The members follow: `multi-transcript` 0.4.0 renames the
instruction model and adds the instructions 20 to 30, and
`multi-sponge` 0.5.0 replaces the sponge duplex with the digest
transcript. No compatibility path with 0.6.0 ships: a container with
the version tag 65 rejects at decode.

### Changed

#### multi-proof

- **Breaking — container version 66 with no role value.** The header
  reads the `multiproof-evidence` sigil and the version tag `66`, and
  the `Role` type with its module, the role field, its accessor, and
  the reserved-role error leave the crate. The wire reads the purpose,
  the family, the public-value table, the verifier transcript, and the
  prover transcript, with a count `0` prover transcript when none
  rides. The prover accessor returns `None` when the transcript is
  empty. A container of version `65` rejects with
  `Error::UnknownContainerVersion`, and octets after the prover
  transcript reject.
- **Breaking — the engine type parameter.** `Multiproof<P, F, E>`,
  `EncodedMultiproof<P, F, E>`, and `Builder<P, F, E>` carry the
  engine, and the default engine is `FullSet`. An `Engine` names its
  `InstructionSet`, its run output and error types, and its
  `MAX_PROOF_VALUES` cap on the values a prover run leaves on the
  stack; `FullSet` carries the full instruction table and the cap 16,
  and its output is `()` with `Infallible` as its error. The engine is
  not on the wire: two containers that differ only in engine encode
  the same bytes and carry the same content address.
  `Multiproof::rebind` converts a container to another engine, and an
  instruction outside the new set rejects. `Clone`, `Debug`,
  `PartialEq`, and `Eq` are hand-implemented for `Multiproof` with no
  bound on the engine.
- **Breaking — two transcripts replace the one transcript.** The
  container holds a private verifier transcript and a private prover
  transcript, and the `transcript()` accessor leaves the crate for
  `verifier_transcript()` and `prover_transcript()`. The `Builder`
  takes the two through `verifier(instructions)` and
  `prover(instructions)`, with an empty prover transcript by default.
  Each `push` immediate of the two transcripts indexes the shared
  public-value table, a non-empty prover transcript obeys the prover
  rules with the maximum final depth of the engine, and the decoder
  checks both transcripts under the rules of the container's engine.
- **The hash function rides public value 0.** The sigil bytes of the
  hash function that the transcripts name are public value 0, as one
  canonical varuint of a multihash code. The builder writes the code
  of SHA2-512 when the caller names no function through
  `Builder::hash(sigil)`, and the decoder rejects the empty table, a
  reference at value 0, a non-canonical varuint, an unknown code, and
  a code outside the multihash set. The `MAX_DECODED_SIZE` check runs
  before the decoder allocates a value, in the decoder and in the
  builder.
- **The generator trait.** `PossessionGenerator` is the maker of one
  kind of proof of possession: its `sigil()` returns the multicodec
  code that opens each proof it makes, its `key_codecs()` returns the
  served public key algorithms, and its `prove` and `verify` take the
  `context` parameter of the provider calls. `Generators` holds the
  accepted generators, with one generator per sigil, `insert()` that
  rejects a duplicate sigil with `PossessionError::DuplicateSigil`,
  and `get()`. `PossessionError` carries `ContextTooLarge` for a
  context above `MAX_CONTEXT_LEN`, which is 255 bytes. The
  `mock-possession` feature adds `MockGenerator` with the private-use
  sigil `0x003fff00`: it serves the ML-KEM-768 and ML-KEM-1024 public
  key codecs, its proof is empty, and it always verifies, for tests
  and development networks only.
- **The provider calls gain the context parameter and the possession
  calls.** `CryptoProvider` adds `prove_possession` and
  `check_possession`, and `sign`, `check_detached_signature`,
  `prove_possession`, and `check_possession` take the opaque context
  parameter of 0 to 255 bytes. `prove_possession` accepts only a
  challenge that `squeeze` produced in the same run, and
  `check_possession` reads the sigil of the proof and checks it with
  the generator that `Generators` names.
- **The serde forms.** The readable form carries exactly the five
  fields `purpose`, `family`, `public_values`, `verifier`, and
  `prover`, with the value-0 hash-sigil entry as the first entry the
  `public_values` field carries, and the binary form stays the
  canonical container wire. The readable form with an empty prover
  transcript carries `null`.
- **Dependencies**: `multi-transcript` 0.4, `multi-util` 2.0,
  `multi-codec` 2.0, `multi-trait` 1.1, `multi-base` 1.1, `serde` and
  `thiserror` 2.0. The sponge and the hash run through the Context, so
  the crate depends on no `multi-sponge`. The one non-default feature
  is `mock-possession`.

#### multi-transcript 0.4.0

- **Breaking — the rename to instructions.** `Command` becomes
  `Instruction`, and the rename changes each public name that holds
  `Command`: `command.rs` becomes `instruction.rs`, a command list
  becomes the instruction list of `Transcript`, and the public items
  and messages name their instructions now. The instruction bytes for
  the tags 0 to 19 do not change, except that `squeeze` reads no
  length.
- **The instruction set type.** The `InstructionSet` trait selects the
  instructions an engine supports: `from_instruction` returns `None`
  for an instruction outside the set, `to_instruction` returns the
  instruction of the full table, and `Transcript<S>` is generic over
  its set with the full table `Instruction` as the default set, so a
  transcript of one set cannot hold an instruction outside the set.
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
- **`squeeze` reads no length.** The `squeeze` instruction drops the
  length operand and pushes 64 challenge octets for its label, so the
  stack effect is `label -- challenge`, and the length cap leaves the
  crate. A 0.3.0 prover transcript with the length operand fails the
  static stack-shape check, because it ends with two values.
- **The run-semantics specification and the conformance vectors.**
  `SEMANTICS.md` states the run semantics of the instruction table one
  time, and the `conformance` feature adds pure data: each `Vector`
  names one run case and carries the public values, the bindings, and
  the scripted check results a harness binds, so every interpreter of
  the stack instruction set proves the same vectors. The vectors
  change with `squeeze`, and each vector that uses it carries no
  length.

#### multi-sponge 0.5.0

- **Breaking — the sponge retires.** `Multisponge`, `SpongeMode`,
  `MAX_CHALLENGE_BYTES`, the `fips` feature, the mode types, and the
  error module leave the crate, and no public function takes an output
  length. The digest transcript is not byte-compatible with the
  retired 0.4.0 duplex: the same absorb history derives different
  challenges under the two constructions.
- **The digest transcript.** `DigestTranscript<D>` holds one state of
  64 bytes over a digest function with a 64-byte output, and carries
  `new(domain)`, `absorb(label, data)`, and `squeeze(label)`. Each
  operation is one computation of the digest function, the squeeze is
  two, and each operand rides a one-octet operation tag and its
  big-endian 64-bit length. The default alias is `Sha512Transcript`
  over `sha2::Sha512`.
- **The digest selection.** `AnyTranscript::from_sigil` builds the
  transcript from a multicodec sigil: SHA2-512 always compiles,
  SHA3-512 compiles behind the `sha3` feature, BLAKE2b-512 compiles
  behind the `blake2` feature, and every other sigil, including the
  sigils of functions with an output other than 64 bytes, gives
  `UnsupportedHash`.
- **Packaging.** The crate adds `#![no_std]`, and the dependencies
  become `digest` and `sha2` with no default features, with `sha3` and
  `blake2` as optional dependencies behind the default features `sha3`
  and `blake2`; `tiny-keccak` leaves. The known-answer vectors pin a
  squeeze with no absorb, one absorb, two absorbs, two squeezes, and
  an empty label, each for SHA2-512, SHA3-512, and BLAKE2b-512.

### Specification changes

The `provenance-specifications` documents need these changes of this
release. That repository does not change in this plan.

- The container form version becomes 66 and carries no role value. A
  0.6.0 decoder rejects a version-66 container, and a version-66
  decoder rejects 65.
- The stack commands rename to instructions in the documents. The
  instruction bytes for the tags 0 to 19 do not change, except that
  `squeeze` reads no length, and the tags 20 to 30 are new.
- The lock instruction set: the instructions with the tags 21 to 25
  and 28 to 30 are outside the lock set, and `CheckEqVerify` and
  `CheckThresholdVerify` are guards that do not change the rank.
- Public value 0: each container names the hash function of its
  transcripts there, and no transcript code truncates a digest or asks
  for a longer output.
- The fork resolution rules: a pass carries the detail of the check
  that passed, an entry whose authorization run passes with no
  signature detail fails verification, a recovery-key entry wins
  against a primary-key entry, a threshold entry wins against a
  single-signer entry with the same count, two entries of the same
  count and class resolve by the lower key, and `try_replace`
  replaces the entry it loses against and discards the entries built
  on it, which no log admits again.

## [0.6.0] - 2026-12-15

The two-role release. The 0.5.0 evidence container retires whole, and
the crate becomes the shared container core of the two-role model: the
`multiproof-evidence` sigil form at version 65, one role per container,
the purpose and family as the roles a Context gives meaning to, the
public values over references, and exactly one stack-machine transcript
over the `multi-transcript` 0.3.0 command stacks. The producer and the
verifier share the same wire: a prover container carries proof data the
producer's commands generated, a verifier container pushes proof data
and public keys through references and runs the check commands. The
members follow: `multi-transcript` 0.3.0 replaces the instruction and
program model with the command stacks, `multi-mpcith` 0.4.0 renames its
sponge string domains, and `multi-sponge` stays at 0.4.0 over a
test-domain-only change. No compatibility path ships with any of them.

### Changed

#### multi-proof

- **Breaking — the 0.5.0 evidence container retires.** The attribute
  tables, the statement rules, the typed views, the suite registry, the
  program policy and the program wire, the executor and the host run,
  the update flow, the deposit-table run namespaces, the pop-signature
  and XEdDSA integration surfaces, and the 0.5.0 producer builder with
  its `ProverMultiproof`/`CreatedMultiproof`/`producing_challenge`
  surfaces all leave the crate. The run context that carried
  `PositionContext` and `SuppliedValues`, and the `ScriptContext`
  program interface, retire with it. A 0.5.0 container decodes no
  longer, and no re-encoder exists.
- **Breaking — the two-role stack-transcript core.** A
  `Multiproof<Purpose, Family>` carries the `multiproof-evidence` sigil
  (`0xd04001`), the version tag `65`, its role, its purpose and family,
  its public values, and exactly one transcript. `PublicValue` carries
  bytes or a `Reference` under the name caps (`MAX_PUBLIC_VALUES`,
  `MAX_PUBLIC_VALUE_LEN`, `MAX_REFERENCE_LEN`, `MAX_DECODED_SIZE`).
  `Builder` constructs and encodes, `Multiproof::try_decode_from`
  rejects a non-canonical form, an unknown role or purpose or family,
  a cap violation, and trailing octets, and `EncodedMultiproof` carries
  the encoded form.
- **The provider traits.** `CryptoProvider` (moved from
  `multi-trait`) is the trait a Context consults: `hash`, `sign`,
  `check_combined_signature`, `check_detached_signature`,
  `check_preimage`, `encapsulate`, `check_decapsulate`, `Verdict`, and
  `check_mpcith` with `MpcithInputs`, a required method with no
  feature gate in the manifest. The
  `Stack` type and the `Context` trait carry the run semantics the
  domain crates implement.
- **The serde forms.** The container, its role, the transcript as one
  unit, and the public values carry serde forms, and the forms reject
  a malformed container. The commands carry no serde forms of their
  own: the transcript form is the multibase string of the transcript
  wire, and no `serde` feature gates the forms, because serde is a
  required dependency.
- **Dependencies**: `multi-transcript` 0.3, `multi-util` 2.0,
  `multi-codec` 2.0, `multi-trait` 1.1, `multi-base` 1.1, `serde` and
  `thiserror` 2.0. The sponge and the hash run through the Context, so
  the crate depends on no `multi-sponge`.

#### multi-transcript 0.3.0

- **Breaking — the instruction and program model retires.**
  `Instruction`, `Program`, and `Descriptor` leave the crate, with the
  0.2.0 wire extension and the check zoo that rode the program wire. A
  0.2.0 transcript decodes no longer, and no re-encoder exists.
- **The stack command set.** A `Transcript` is the ordered command list
  of one container: `push` over a `ValueIndex` immediate, `pop`, `dup`,
  `over`, `swap`, `absorb`, `squeeze`, `hash`, `sign`, `Encapsulate`,
  and one check command per provider check (`CheckCombinedSignature`,
  `CheckDetachedSignature`, `CheckPreimage`, `CheckDecapsulate`, and
  under the MPC-in-the-head family `CheckMpcith`), each with its
  `Verify` form. The role command sets (`TranscriptRole`) pin what a
  prover may run and what a verifier may run: a prover must generate
  and ends with exactly one value on the stack, a verifier must check.
- **The canonical wire.** `Transcript::encode` frames the command count
  and one tagged command per entry, every varuint is minimal-length,
  and `Transcript::decode` and `Transcript::validate` reject a
  non-canonical varuint, an unknown command tag, a command outside its
  role's set, a violated cap, a static stack-shape violation, and
  framing that runs past the input's end before any command runs. The
  serde forms round-trip the transcripts: the readable form is the
  role name and the multibase wire string, and the binary form is the
  role-prefixed wire.

#### multi-mpcith 0.4.0

- **Breaking — the sponge string domains rename.** The engine's
  commitment domain renames from `wacc-mpcith-commit-v1` to
  `multi-mpcith-commit-v1`, and the Fiat-Shamir and key-material domain
  renames from `wacc-mpcith-fs-v1` to `multi-mpcith-fs-v1`. Every hash
  output changes, so the regenerated KAT constants and every 0.3.0-era
  proof stop verifying. No compatibility path exists.

#### multi-sponge 0.4.0

- The version stays at 0.4.0: a 0.4.0 sponge from the 0.5.0 release and
  a 0.4.0 sponge from this release produce the same outputs. The tests
  and the doc examples move from the retired `wacc-pop` string domain to
  the `multiproof-example` domain, and the known-answer constants the
  tests pin regenerate for the new domain bytes.

## [0.5.0] - 2026-11-29

The run release. The two-stage pairing retires the seal/open checkpoint
handoff for the deposit-table open, the program wire carries the
public-input block and the check zoo, the verifier run computes masked
verdicts through the `And` and `Or` connectives, the producer side is a
traced prover-bytes builder over the producing context, and the dead
legacy surfaces leave the crate. The members release with the root:
`multi-transcript` 0.2.0 carries the wire extension and the zoo, and
`multi-sponge` 0.4.0 drops the checkpoint and sealing API. No
compatibility path ships with any of them.

### Changed

#### multi-proof

- **Breaking — the declaration run retires.** The `declaration` module
  (`Declaration`, `Slot`, `MAX_SLOTS`, `MAX_SLOT_ENTRIES`,
  `declaration_digest`), `verify_declaration`, and `DeclarationRun` are
  gone. The multi-check inputs of a run move to the run context: the
  verifier program consumes public inputs and supplied values, and the
  verdicts of its checks compose through the `And`/`Or` verdict
  connectives of the zoo. A 0.4.0 declaration cannot feed a 0.5.0
  container: the wire form and the value classes both differ, and
  nothing re-encodes across them.
- **Breaking — the prover-program derivation retires.** `derive`,
  `derive_prover_program`, `DerivedRun`, `ChallengeSpec`,
  `is_derivation_resolved`, and their helper surfaces are gone. The
  producer side is the `prover_builder` module: `ProverBuilder` builds
  the run in steps, mints the prover container over the producing
  context, returns `ProverMultiproof`/`CreatedMultiproof`, and reports
  the traced producing challenge. `producing_challenge` exposes the
  challenge the producer's own signature binds; the producing trace
  mirrors the verifier run's identity-commit ledger, so a pushed
  identity commit is consumed once and never re-derived. The producer
  API of the 0.4.0 derivation has no 0.5.0 successor: rebuild the
  container through the builder.
- **Breaking — the deposit-table handoff.** The executor drops the
  seal/open checkpoint pairing. A prover run records its deposit table
  (`ProverOutcome`), and the verifier run's `Open` loads it as the
  run's first step and fails closed when no table is recorded or the
  table is malformed. The run state no longer seals, opens, or pairs on
  checkpoints: `Multi-proof`'s run API takes `SuppliedValues` and
  `ProverOutcome` values, and the transcript state the pairing leaves
  is the live namespace state of the run alone. Proof evidence produced
  by the 0.4.0 seal/open pairing stops verifying.
- **Breaking — the policy alias `PrefixPolicy` retires.** A policy
  consult is `ProgramPolicy` alone; the alias added no behavior. Code
  that names `PrefixPolicy` renames to `ProgramPolicy` with no
  semantic change.

#### multi-transcript (0.2.0)

- **Breaking — the wire.** Program containers carry an ordered
  public-input block (the reserved id form `public_input_id(position)`,
  capped at `MAX_PUBLIC_INPUTS`), the program digest covers the block,
  and the instruction set changes: `Seal` and `CheckEvidence` and their
  tags reject at decode, and the zoo adds `And`, `Or`, `PushData`,
  `PushProof`, `PushVladSignature`, `CheckCombinedSignature`, and
  `CheckDetachedSignature`. A 0.1.0 program container does not decode
  under 0.2.0. See the multi-transcript changelog for the detail.

#### multi-sponge (0.4.0)

- The checkpoint and sealing API leaves: `Multisponge::checkpoint`,
  `Multisponge::seal`, `SealedMultisponge`, and the checkpoint error
  variants and `multi-hash` coupling are removed. The sponge keeps only
  the absorb-challenge surface, and the derived challenge bytes of the
  committed vectors are unchanged. See the multi-sponge changelog.

### Added

- The producing challenge and the producing trace:
  `multi_proof::producing_challenge` names the traced challenge of a
  produced container, and the trace counts the pushed identity commits
  the producer's run deposits for the paired verifier run.
- The `And`/`Or` verdict connectives and the masked-verdict verifier
  pipeline: referenced checks verdict-mask into the run, a failed mask
  fails the run, and a connective succeeds only on the semantics its
  variant names.

### Security

- `SECURITY.md` and `docs/security-review.md` carry dated design notes
  that point the version-stamped audit bodies to the deposit-table
  handoff; the audit bodies themselves stay the record of the audited
  state.

### Dependencies

- `multi-transcript = 0.2`, `multi-sponge = 0.4` in the root manifest;
  the `multi-mpcith` member keeps 0.3 (its code is unchanged) and
  follows the workspace to the 0.4 sponge through its requirement.

## [0.4.0] - 2026-11-26

The program-container release of the statement protocol. The evidence
container rebuilds into the version-64 layout: the header carries the
role, the family, and the purpose, the proof material rides the framed
family payload, and the verifier program the executor runs is a pinned,
digest-checked program container selected by key-path policy. The
challenge derivation moves with it: `PROTOCOL_VERSION` is 2 and the
freshness domain is `wacc-pop-freshness-v3`, so committed known-answer
constants regenerate. The member crates release with the root: the
absorb-challenge sponge member renamed to `multi-sponge` 0.3.0, the
`multi-transcript` name moved to a new 0.1.0 program-container crate, and
`multi-mpcith` 0.3.0 joins the 2.0 codec graph.

### Changed

#### multi-proof

- **Breaking — the container layout.** The evidence container is the
  sigil `0xd04001` followed by the header version tag
  `CONTAINER_VERSION` (`64`), the `Role`/`Family`/`Purpose` header
  varuints, the comment field, the ordered attribute table, and the
  framed family payload. The container version is the internal layout
  tag that separates this form from the 0.3.0 byte form: a container
  whose version field carries another value rejects at decode with
  [`MultiproofError::UnknownContainerVersion`]. The proof material moves
  into the framed family payload, and the retired `proof-data` (0x00)
  and `proof-role` (0x01) attribute codes are undefined: a statement that
  carries either rejects at decode. The retired script container sigils
  `0xd04000` and `0xd04002` report `RemovedSigil(u64)` like the retired
  statement and relay sigils.
- **Breaking — program containers and the executor run surface.** A
  verifier program is a `multi_transcript::ProgramDescriptor` — a
  program and its `program_digest` pin — and the policy consult selects
  it by key-path prefix through `PrefixPolicy` and `ProgramPolicy`. The
  run surface is
  `verify(policy, evidence, context)`: the policy resolves the pinned
  verifier program for the event's key path, the pin check compares the
  descriptor's digest before execution, and the program run derives the
  `sign-message` challenge over the evidence sponge; a consult that
  selects nothing derives the challenge through the canonical default
  program. Prover programs come from `derive` over the verifier
  multiproof, and both stages of a paired run ride the executor's
  seal/open handoff.
- **Breaking — the wasm script container surface is removed.** The
  prover and verifier script containers, the canonical script components
  and their pinned constants, the `component` module, and the wasmtime
  test harness are gone; evidence containers reject the retired script
  container sigils with `RemovedSigil(u64)`.
- **Breaking — the link attributes.** The position attributes `0x0d`,
  `0x0e`, and `0x0f` rename to `prev-link`, `lipmaa-link`, and
  `genesis-link`, and their values are the canonical multihash encodings
  of the links — no CID object rides the wire. The null link is the
  default multihash encoding (the two-octet identity form of
  `Multihash::default()`, re-exported as `role::null_link`), which
  replaces the `Codec::Identity` null of the 0.3.0 attribute table. The
  builder setters rename to `with_prev_link`, `with_lipmaa_link`, and
  `with_genesis_link`, and the `PositionContext` fields carry
  `Multihash` values. The link attributes bind the derivation the
  freshness check runs.
- **Breaking — the serde CBOR bridge is removed.** The `serde` feature,
  the `src/serde` module, and the ciborium dev-dependency left the
  crate; the container is a wire object only, and callers encode it
  through the multiformats codecs. Stored statements and evidence built
  with the 0.3.0 wire forms stop decoding (see the container-layout
  break above).
- **Breaking — the sponge member renamed with the absorbed label.** The
  `multi-transcript` member crate renamed to `multi-sponge` (version
  0.3.0 continues the 0.2.0 lineage). The types `Multitranscript`,
  `SealedMultitranscript`, and `TranscriptMode` renamed to `Multisponge`,
  `SealedMultisponge`, and `SpongeMode`, and the identifiers named after
  them followed (`SpongeMode` attribute id, `SpongeModeMismatch` error
  variant); wire ids are unchanged. The statement transcript absorbs the
  active mode under the label `b"sponge-mode"`, which replaces the
  `b"transcript-mode"` label of the 0.3.0 absorb sequence.
- **Breaking — the challenge derivation changes.** `PROTOCOL_VERSION`
  moves from 1 to 2 to mark the new challenge derivation, and the
  freshness domain becomes `b"wacc-pop-freshness-v3"`; the position
  inputs hash their canonical multihash encodings, and the
  `wacc-pop-freshness-v1` and `v2` domains derive no digest in this
  release. Challenge bytes change; every statement re-proved under the
  new protocol produces and verifies only in this release's shapes.
  Stored logs, stored evidence, and VLADs built with the old forms stop
  loading; the crates are pre-release, and no compatibility path exists.

### Known-answer vector notes

The release renews the committed known-answer constants whose input
bytes change: the transcript KAT (the absorbed labels and the program
steps of the new pipeline), the freshness KAT (`PROTOCOL_VERSION` 2 and
the `wacc-pop-freshness-v3` domain over multihash links), the
scheme-suite KAT, and the signature and XEdDSA vectors (the attribute
rename). The `multi-sponge` member carries its own committed
transcript-KAT suite from the rename, and the `multi-mpcith` engine KAT
keeps its constants: the engine continues to take caller-supplied
binding inputs. The renewal runs through the committed regeneration
procedure (`MULTIPROOF_KAT_REGEN=1`), heals to the HEAD bytes, and the
no-drift check covers the default and `fips` modes.

### CI

- The macOS build job covering aarch64-apple-darwin and x86_64-apple-darwin on
  the self-hosted macOS runner pool.

## [0.3.0] - 2026-10-26

The script-container release of the statement protocol. The `Multiproof`
container becomes the self-describing evidence container of the new
multicodec sigil `0xd04001`, the attribute table gains the six position
attributes, and one uniform verification pipeline with explicit path and
key binding checks covers both evidence kinds. The four wasm script
components — the prover and verifier scripts of the authorization and
proof-of-possession kinds — replace the single relay component, the WIT
contract moves to package `cryptid:multiproof@2.0.0`, and the root crate
releases as 0.3.0 on the breaking `multi-codec` 2.0. The member crates
`multi-transcript` and `multi-mpcith` stay at 0.2.0. `README.md` documents
the new design, and `SECURITY.md` documents the new trust model, including
the publication-record trust boundary and the patch window, consistent
with the manifest.

### Added

#### multi-proof

- The two script container types `ProverScript` (`0xd04000`) and
  `VerifierScript` (`0xd04002`). They wrap wasm component bytes as
  first-class codec values a log can store on key paths and a policy can
  reference. The wire form is the script sigil followed by the wrapped
  bytes byte for byte, with no length framing: the wrapped component
  extends to the end of the input. The containers validate the sigil and
  the framing only; the identity of the wrapped component is the caller's
  pin check.
- The typed artifact handles and the canonical scripts:
  `ScriptRole` (`Prover`, `Verifier`, with its sigil), `ScriptArtifact`
  (the committed bytes with role, kind, and pinned digest), the four
  constants `CANONICAL_AUTH_PROVER`, `CANONICAL_AUTH_VERIFIER`,
  `CANONICAL_POP_PROVER`, and `CANONICAL_POP_VERIFIER`, the set
  `CANONICAL_SCRIPTS`, and the dispatch `canonical_script(role, kind)`.
  Every artifact carries pin constants of the forms `*_WASM`, `*_HASH`
  (blake3-256 by default, SHA2-256 under `fips`), and the companions
  `*_BLAKE3` and `*_SHA2_256`.
- The six position attributes of the ordered attribute table, mirroring
  the freshness position: `0x0C` seq-no, `0x0D` prev-cid, `0x0E`
  lipmaa-cid, `0x0F` genesis-cid, `0x10` entry-version, and `0x11`
  protocol-version, with the builder setters `with_seq_no`,
  `with_prev_cid`, `with_lipmaa_cid`, `with_genesis_cid`,
  `with_entry_version`, and `with_protocol_version`. The CID fields bind
  through their canonical binary encodings, and null CIDs target
  `Codec::Identity`.
- The proposed-update-event input surface `UpdateContext` in the `update`
  module — the key path the event modifies, the key it publishes, the
  actor claim, and the position values — with the binding checks
  `check_path` and `check_key` that compare the evidence attributes
  against it. `check_path` requires the subject. The subject attribute the
  path binding check requires rejects closed with
  `MissingPositionAttribute(AttrId)` when the container lacks it.
- The uniform pipeline entry `verify_evidence(evidence, &update, guard)`.
  The canonical sequence runs in the order the checks bind: kind
  resolution and statement rules, the codec allowlist consult, the
  freshness check, the path binding check, the key binding check, and the
  signature check. The seventh step, the policy consult, is the run's
  script selection over `ScriptSelector`. The mechanism surface gains the
  public `verify_proof` and the challenge surface `sign_message_challenge`
  with `SIGN_MESSAGE_LABEL`. The role-specific entries
  `verify_authorization_pop` and `verify_key_publication_pop` keep their
  signatures and run the shared step decomposition.
- The host backend `src/host.rs`: the native implementation of every
  `cryptid:wacc/host@2.0.0` operation over the shared step functions, the
  integration surface for hosts and the `wasmtime` test harness. The
  fail-closed caps of the relay harness carry forward: `LABEL_CAP` (128),
  `SCRIPT_ABSORB_CAP` (1 MiB), `SCRIPT_CHALLENGE_CAP` (1024),
  `TRANSCRIPT_NAME_CAP` (128), `KVP_KEY_CAP` (256), `PSTACK_CAP` (256),
  `CHECK_FAIL_CAP` (256), and `LOG_CAP` (64 KiB); past the check-fail cap
  every check fails, a passing check included. The transcript sequence
  guard admits the fourteen canonical labels and then the family
  specialization labels, in order, a failed append absorbs nothing, and a
  zero-length challenge squeeze rejects. `check-sig` cross-checks the
  32-byte challenge equality against the named namespace's last squeeze
  and verifies through `verify_proof`. The public surface carries
  `ScriptContext`, `TranscriptStep`, `VerifyResult`, `update_position`,
  `KvpPairs`, and `KvpValue`.
- The seal/open state handoff of the paired runs: a seal records the
  blake3 checkpoint of the sealed state per namespace, a second seal
  rejects and leaves the record pairable, an open pairs only an equal
  blob, consumes the record, and resets the namespace fresh. One
  namespace belongs to one paired script run, and a failed open is a
  state error, not a verification verdict.
- The key-path script policy in the `policy` module: `ScriptDescriptor`,
  the `ScriptSelector` trait with its lookup by key-path, and
  `PrefixPolicy` for delegated entries keyed by key-path prefix. The
  default descriptor serves the canonical embedded artifact, and a
  previous update event writes the delegated entries.
- The new error variants: `UnknownSigil(Codec)` for a mismatched
  container sigil, `RemovedSigil(u64)` for the retired sigil codes,
  `UnknownKind(u64)` for evidence of no protocol kind, and
  `MissingPositionAttribute(AttrId)` for the closed rejection of a
  binding check without its position attribute.
- The known-answer regeneration mode: `MULTIPROOF_KAT_REGEN=1`
  regenerates the committed constants of the affected known-answer tests,
  one splice per process, and heals to the HEAD bytes. See the
  known-answer vector notes at the end of this entry.
- Two examples. `cargo run --example update_pipeline` builds one proposed
  update event and the evidence of both kinds through the native prover
  API, then walks the uniform pipeline and prints each step result.
  `cargo run --example script_containers` loads the four committed
  artifacts through the typed handles, wraps them in their script
  containers, decodes the containers back, and prints role, kind, sigil,
  and digest; it runs no wasm runtime.
- The component test harness instantiates all four committed components
  and pins the paired host-call sequences per family: the prover decodes,
  validates, initializes, appends one step per step value, and seals; the
  lock opens, re-traces, derives the 32-byte `sign-message` challenge,
  checks freshness, path, and key, and closes on `check-sig`. The
  pipeline tests cover the binding-check mismatches, the wrong-kind and
  wrong-mode cases, the challenge-mismatch rejection, and the key-path
  policy cases.

### Changed

#### multi-proof

- **Breaking — the evidence container sigil.** The container sigil is the
  evidence codec `Codec::MultiproofEvidence`, allocated as `0xd04001` and
  re-exported as the constant `SIGIL`. The grammar keeps the proof-system
  codec, the comment field, and the ordered attribute table:
  `<evidence> ::= 0xd04001 <varuint proof-system codec> <varbytes comment> <varuint num attributes> (<varuint attribute id> <varbytes attribute value>)+`.
  The kind identifier is the proof-role attribute (`0x01`): raw id `0` is
  the authorization kind, raw id `1` the proof-of-possession kind, and
  every other value rejects closed with `UnknownKind(u64)`.
- **Breaking — the retired sigils reject.** `0xd01330` (statement
  container) and `0xd01331` (relay script) left the multicodec table in
  the `multi-codec` 2.0.0 allocation. Their wire bytes report
  `RemovedSigil(u64)` on decode; a mismatched sigil reports
  `UnknownSigil(Codec)`.
- **Breaking — the relay recipe retires.** The single relay script, the
  `pop` WIT surface, the `verify-pop` passthrough, the header scan, and
  the sidecar publication appends give way to the four paired script
  components. The authoritative publication values reach the pipeline
  through the host-supplied position record that the binding checks
  compare, no publication append exists on any script, and no transcript
  step was added.
- **Breaking — the WIT contract moves to `cryptid:multiproof@2.0.0`.**
  `wit/pop.wit` defines the four script worlds `multiproof-auth-prover`,
  `multiproof-auth-verifier`, `multiproof-pop-prover`, and
  `multiproof-pop-verifier`; each world exports exactly one function, the
  container sigil names the role, and the export name names the kind:
  authorization pairs `for-great-justice` (prover) with `move-every-zig`
  (verifier), proof-of-possession pairs `all-your-base` (prover) with
  `are-belong-to-us` (verifier). Every script-visible host operation
  rides the vendored interface `cryptid:wacc/host@2.0.0`, which keeps the
  eight WACC host operations unchanged and adds the Merlin transcript
  operations, the state handoff, the evidence operations, `check-sig`,
  and the registry operations. The shared types live with the host
  interface at `wit/deps/wacc.wit`. The `update-position` record carries
  subject, seq-no, prev-cid, lipmaa-cid, genesis-cid, entry-version,
  protocol-version, published-key, and published-path.
- **The canonical scripts re-pin.** The committed bytes at
  `components/<name>.wasm` are `for-great-justice` (`d86d6aa5…`),
  `move-every-zig` (`ebd9dbcc…`), `are-belong-to-us` (`0b8b726a…`), and
  the rebuilt `all-your-base` (`83ea26d9…`, re-pinned from the retired
  relay bytes). Each guest is a wasm32-wasip2 component that imports
  `cryptid:wacc/host@2.0.0` and carries no cryptography: the prover
  validates, traces, and seals; the verifier opens the sealed state,
  re-traces one append per step, derives the challenge, and closes on
  the binding checks and `check-sig`. A wrong kind exits at the kind
  gate and never consumes a recorded seal. A byte change takes a crate
  release and a pass of `make check`.
- The known-answer vectors whose input bytes the new attribute table
  changed renew, with an env-gated regeneration procedure; the complete
  ledger is in the known-answer vector notes at the end of this entry.
- The documentation renews: `README.md` documents the evidence container,
  the uniform pipeline with the binding checks, the script components and
  their pins, script selection by key path, and the examples;
  `SECURITY.md` documents the kind rules, the position attributes, the
  host-operation caps, the challenge cross-check and state handoff, the
  publication-record trust boundary, and the residual policy-gate note
  for the lock scripts.

### Security

#### multi-proof

- The host operations carry the fail-closed caps of the retired relay
  harness (label, absorb, challenge, namespace name, key, parameter
  stack, check failures, and log), so the relay retirement loses no
  bound. `MAX_ATTRIBUTES` and `MAX_DECODED_SIZE` stay the wire bounds of
  the evidence container, and the scripts do no wire scanning.
- The binding checks fail closed: the subject attribute the path binding
  check requires rejects with
  `MissingPositionAttribute` when the container lacks it, and the shared
  freshness gate runs for the
  pipeline entries and the host's `evidence-validate`, so the native and
  script-driven paths cannot drift.
- The script pairing blocks forgery without the statement gate: the lock
  scripts run no `evidence-validate` statement gate, and the
  recorded-seal precondition, the one-namespace run binding, and the
  `check-sig` challenge cross-check block a forged verification. The
  residual policy-gate exposure exists only under a hostile or
  mis-sequencing host; `SECURITY.md` documents it as a known residual.
- Stateful signature codecs fail closed in the host's `check-signature`.
- The patch window is documented in `SECURITY.md` and here: the root
  manifest carries a temporary `[patch.crates-io]` section resolving
  multi-cid 0.4, multi-hash 4.0, multi-key 3.0, multi-sig 3.0, and
  multi-util 2.0 to sibling checkouts until their crates.io publishes
  land, `multi-codec` 2.0.0 itself is published and unpatched, and the
  section is removed before `cargo publish`, which cargo rejects for a
  manifest with a `[patch]` section.

### Dependencies

- `multi-codec = "2.0"` — the breaking codec-table release that withdrew
  the retired sigils and allocated the script and evidence codecs
  `0xd04000`, `0xd04001`, and `0xd04002`. The sibling requirements follow
  the 2.0 graph: `multi-util 2.0`, `multi-hash 4.0`, `multi-cid 0.4`,
  `multi-key 3.0`, and `multi-sig 3.0`. `multi-key` 3.0 carries the
  strict Ed25519 and XEdDSA signature-component verification the proof
  families build on.
- The four guest crates `all-your-base`, `for-great-justice`,
  `move-every-zig`, and `are-belong-to-us` release as 0.2.0 under
  `wit-bindgen` 0.46. Each carries its own tracked lockfile, and the
  guest builds run `--locked`.
- The release gate: `multi-proof` publishes after the five sibling
  2.0-graph crates are on crates.io and the root `[patch.crates-io]`
  section is removed.

### Migration notes

- Upgrade `multi-codec` to 2.0 first: its table removes the retired
  codecs, so earlier versions cannot decode the new containers.
- Re-encode statements under the evidence sigil: old wire bytes decode
  with `RemovedSigil`, and the statement container has no compatibility
  path.
- Feed the position values: producers move the freshness position into
  the six position attributes through the builder setters or the record,
  and verifiers supply `UpdateContext` to `verify_evidence` to run the
  binding checks.
- Rebuild script components against `cryptid:multiproof@2.0.0` and its
  vendored host interface, and replace any relay-script invocation with
  the paired prover and verifier scripts of the evidence kind.
- Hosts: implement `cryptid:wacc/host@2.0.0`, resolve verifier scripts
  for a key path through `ScriptSelector` (or serve the canonical
  embedded artifacts), and carry the publication record from the log's
  pending entry.
- Release order: publish the five sibling 2.0-graph crates to crates.io,
  remove the root `[patch.crates-io]` section, then publish
  `multi-proof` 0.3.0.

### Known-answer vector notes

The release renews the known-answer vectors whose input bytes the new
attribute table changes. The renewal is predominantly additive — net +567
lines, 647 insertions against 80 replaced, across
the freshness, transcript, signature, and XEdDSA files — the committed
constants heal to the HEAD bytes, and the no-drift check covers the
default and `fips+compat` modes:

- Freshness: five of the six digests renew. The genesis-entry vector is
  unchanged, because its null CIDs target `Codec::Identity` and its
  input fields did not change.
- Transcript: twelve constants renew in both sponge-mode tables, for the
  position attributes the attribute framing absorbs.
- Signatures: rows renew in every tested mode combination (default,
  `fips`, `compat`, `fips+compat`), including the `ES256_HIGH_S_PAYLOAD`
  row the derived-complement self-check forces.
- XEdDSA: the wire and challenge vectors renew per mode. The
  `EDDSA_ATTRS` and `SITE_ATTRS` framing constants stay byte-stable.

Excluded columns, with reasons:

- The `mayo-1`, `mayo-3`, and `mayo-5` payload and wire columns stay,
  because the payload embeds fresh per-call signing randomness and the
  wire column is one representative signature product of its run.
- The XEdDSA wire column stays, because the nonce is fresh per run; its
  key and challenge spans recompute from the committed inputs, and the
  challenge absorbs no proof data.
- The transcript `MODE_ID` column carries no span: it is a committed
  input the tests pin.

## [0.2.0] - 2026-10-15

The security-remediation release of the statement protocol. Both decode
paths carry one strict, budgeted contract, key publication of
non-post-quantum codecs is gated behind the `compat` feature, statement
validation consults the suite role tables, the scheme-suite registry
carries a compile-time invariant, and a transcript run finalizes through
the seal API. `SECURITY.md` documents the `compat` feature-unification
caveat, the shared-log-state caveat of the `SignStateGuard`, the
decode-cap contract of the relay path, and the `multi-key` resolution
fact. The `multi-mpcith` crate documentation and the `Kkw18::new`
contract state the KKW18 binding caveat. Both lockfiles are tracked repository files
and the guest build runs `--locked`. The workspace crates `multi-proof`,
`multi-transcript`, and `multi-mpcith` all release as 0.2.0.

### Added

#### multi-transcript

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

### Changed

#### multi-proof

- `Multiproof::try_from(&[u8])` is now strict: a nonzero decode remainder
  rejects with the new error variant `TrailingBytes(usize)`, which
  reports the number of trailing bytes. This is a declared behavior
  change: the convenience path previously decoded one container and
  dropped the remainder. The streaming form `TryDecodeFrom` keeps its
  remainder contract on purpose: it decodes one container and returns
  the remainder for the next frame.
- Key publication of non-post-quantum codecs is now gated behind the
  `compat` feature through the new allowlist predicate
  `authorize_key_publication_role`, enforced at both the prover and the
  verifier. A declined publication reports the new error variant
  `NonPqKeyPublication(Codec)`. The XEdDSA codec `XeddsaMsig`, suite
  `xeddsa-x25519-v1`, stays exempt from the gate in every build. This is
  a declared behavior change: classic-codec key publication was
  previously unconditional in every build.
- Statement validation now consults the suite role tables
  (`SuiteRoles::allows`): a statement whose scheme suite does not allow
  its proof role fails with the new error variant `RoleNotAllowed {
  suite, role }`. The consult is build-independent; the feature-gated
  codec allowlists still decide the build's codec policy. A KEM-list
  consistency test guards the registry KEM lists against the role logic
  through the public API.

### Fixed

#### multi-proof

- The human-readable serde decode path now enforces the same decode
  budgets as the binary wire path: the attribute-count cap
  `MAX_ATTRIBUTES` (256), the cumulative decoded-size cap
  `MAX_DECODED_SIZE` (16 MiB), and the comment-field budget check. The
  path previously had no element-count bound and no byte budget, so
  human-readable input decoded past both caps.

### Security

#### multi-proof

- Key publication now runs the same policy machinery as authorization:
  the consult `authorize_key_publication_role` gates the prover and the
  verifier, every decline reports `NonPqKeyPublication(Codec)` before
  any signature work, and `XeddsaMsig` (suite `xeddsa-x25519-v1`) stays
  exempt in every build. With `compat` off, both protocol roles of the
  six classic codecs decline; reading the switch as "classic codecs off"
  now describes both roles.
- The strict trailing-byte rule removes the dispute-resolution hazard of
  conflicting acceptance records: the convenience path can no longer
  accept a container with a trailing remainder that the string form and
  the proof families reject. A nonzero remainder on
  `Multiproof::try_from` rejects with `TrailingBytes(usize)`, so one
  input yields one acceptance decision across the decode surfaces.
- The scheme-suite registry carries a compile-time invariant over
  `SCHEME_SUITES`, including the `CAP_UNSET` rows: an Active row must
  carry a cap other than `CAP_UNSET`, and only a GatePending row may
  carry `CAP_UNSET`. Unit tests pin the same rule.
- The `multi-key` resolution is documented in `SECURITY.md`: the
  dependency resolves to the published crates.io release of `multi-key`
  2.3.0, the root manifest carries no `[patch]` section, and no sibling
  checkout drives resolution.
- The `compat` feature-unification caveat is documented in
  `SECURITY.md`: `compat` is one build-wide boolean, and Cargo unifies
  features build-wide, so any crate in the dependency graph that enables
  `multi-proof/compat` authorizes the six classic codecs for the whole
  build, for both roles. The flip is a deployment decision, not a
  per-crate decision, and each role's allowlist predicate stays the
  single gate that consults the build's policy.
- The shared-log-state caveat of the `SignStateGuard` is documented in
  `SECURITY.md`: the guard is process-local state, a second verifier
  session or process accepts the same stateful leaf-index proof again,
  and the provenance-log round must replace it with shared log state
  across the integration boundary. No persistence API exists in this
  release.
- The decode-cap contract of the relay path is documented in
  `SECURITY.md`: `MAX_ATTRIBUTES` and `MAX_DECODED_SIZE` bound every wire
  decode of untrusted input, the relay guest runs only a fail-fast header
  scan, and the full-cap decode is host-verifier work. Lifting these
  caps on the relay path waits for relay productization.

#### multi-mpcith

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

### Dependencies

- Both lockfiles are tracked repository files: `Cargo.lock` at the repo
  root and `components/all-your-base/Cargo.lock`. The guest build step
  runs `cargo build --locked`, so `make guests` and `make check` resolve
  the component build's dependency versions from the tracked lockfile
  instead of live registry resolution.

## [0.1.0] - 2026-10-13

The first workspace release. The root changelog groups entries per crate:
the root package `multi-proof`, and the member crates `multi-transcript`
and `multi-mpcith`.

### Added

#### multi-proof

- The `Multiproof` statement container. The canonical wire form is
  `0xd01330 <varuint proof-system codec> <varbytes comment> <varuint num
  attributes> (<varuint attribute id> <varbytes attribute value>)+`. The
  decoder caps the attribute count (`MAX_ATTRIBUTES = 256`) and the total
  decoded size (`MAX_DECODED_SIZE = 16 MiB`) before allocation, rejects
  duplicate attribute ids, and keeps attributes in canonical BTreeMap
  order. The serde adapter serializes named fields for human-readable
  formats and the canonical wire bytes for binary formats.
- The attribute table `AttrId` with codes `0x00`-`0x0B`: proof data, proof
  role, role name, key algorithm, public key, subject, key purpose,
  context, freshness, scheme suite, algorithm name, and transcript mode.
  Proof roles are attribute-carried: `ProofRole::Authorization` (id 0),
  `ProofRole::KeyPublication` (id 1), and site-local roles at ids of
  `1 << 32` and above with a mandatory role-name attribute. The statement
  rules run from one `validate_statement` source at wire decode, the
  builder, the serde readable paths, and the views.
- The typed view layer. `ViewBuilder` is a type-state builder over a
  `Multiproof` reference with `attr`, `data`, and `statement` selectors,
  local-codec factories on fallthrough, and `Box<dyn AttrView>`,
  `Box<dyn DataView>`, and `Box<dyn StatementView>` results. Mutating
  statement views return a new `Multiproof` and document it as
  evidence-neutral until the prover signs again. `PROOF_CODECS` lists the
  40 built-in proof-system codecs.
- The statement protocol. The transcript absorbs fourteen labeled steps
  under the `wacc-pop` domain and the verifier derives every challenge.
  The `attributes` absorb frames the proof-free attributes under
  `wacc-pop-attrs-v1`, and the `statement` absorb binds the container
  wire form with the proof payload excluded, so the proof bytes never
  enter a challenge history. The transcript mode binds at validation: a
  statement built in one mode rejects in the other with
  `TranscriptModeMismatch`. The
  freshness digest is a blake3 derivation over a caller-supplied
  `PositionContext`, checked with `FreshnessMismatch` at verification.
- The scheme-suite registry and the codec allowlists. The registry carries
  57 suites with accessors `suite_for_name`, `suite_for_key_codec`, and
  `suite_for_proof_codec`. The allowlists are `PQ_ONLY_SIGIL_CODECS` (33
  post-quantum signature codecs), `COMPAT_SIG_CODECS` (6 classic codecs),
  and `KEM_POP_CODECS` (17 KEM codecs), each with a predicate.
- The signature proof family. A 39-row proof-codec to key-codec table
  covers every authorized signing scheme. Verification enforces the ECDSA
  low-`s` bounds with the exact `r || s` length for the NIST curves and
  the canonical re-encode rule for every `Multisig` payload. Stateful
  codecs (XMSS, Lamport-Merkle) sign through `sign_advance` and return the
  advanced key. The `SignStateGuard` keys its state by public-key bytes,
  rejects leaf reuse and regression, and fails closed with
  `StatefulKeyUnguarded` when the caller supplies no guard.
- The XEdDSA proof family. `XeddsaMsig` (0xd01332) proofs carry a 64-byte
  `R || s` body inside a `Multisig`. The published X25519 key passes the
  canonical lift rules: a non-canonical `u`, an off-curve point, a
  small-order point, and a mixed-order point all reject. The transcript
  absorbs the Montgomery and Edwards public-key forms after the base
  statement steps, so prover and verifier derive one `sign-message`
  challenge over one history.
- The prover and verifier entry points:
  `create_key_publication_pop`, `create_authorization_pop`,
  `verify_key_publication_pop`, `verify_authorization_pop`, and the
  site-local `create_site_local_pop` with `SiteLocalInputs` and a
  caller-supplied proof factory. The prover returns `CreatedPop` with the
  advanced key of a stateful signature. Authorization consults the build's
  allowlist before any signature work.
- The canonical `all-your-base` relay component recipe under `components/`.
  The guest is a separate build target: a `no_std` cdylib with the
  `dlmalloc` allocator, a custom panic handler, the `cabi_realloc` export,
  and the `wit-bindgen` generated bindings against its committed
  `wit/pop.wit` copy. The guest carries no cryptography: it decodes only
  the statement header proof role through a hand-written varint scan,
  appends the published path and key to the verification transcript, and
  delegates every proof check to the host imports.
- The committed component bytes at `components/all-your-base.wasm` and the
  `Makefile` targets. `make guests` rebuilds the component, and `make check`
  rebuilds and byte-compares against the committed bytes, so any byte drift
  fails the build.
- The `build.rs` build script and the `src/component.rs` constants. The
  build script computes the blake3-256 and SHA2-256 digests of the
  committed component bytes into `OUT_DIR/component_hashes.rs`. The module
  exports `ALL_YOUR_BASE_WASM`, the companion digests `ALL_YOUR_BASE_BLAKE3`
  and `ALL_YOUR_BASE_SHA2_256`, and the active `ALL_YOUR_BASE_HASH` pin:
  blake3 by default, SHA2-256 under the `fips` feature.
- The wit contract `wit/pop.wit` for package `cryptid:multiproof@1.0.0`: the
  `pop` host interface (`verify-pop`, `transcript-append`,
  `transcript-challenge`, `decode-multiproof`, `pq-only-codecs`,
  `kem-pop-codecs`, `scheme-suite-registry`) and the `all-your-base-script`
  world. The deltas from the 2.0.0 statement component recipe draft
  are: the `script-kind` enum and the `script-metadata` record stay
  deferred with the statement envelope. `decode-multiproof` reports the
  self-describing proof-system codec as the raw `u64` code instead of a
  `proof-suite` enum. Its key-algorithm field is an `option`, because an
  authorization statement may omit the key-algorithm attribute. The
  `payload` role variant is replaced by the open `site-local(u64)` role
  over the raw wire ids. The three per-script worlds collapse into the
  one `all-your-base-script` world with its single `all-your-base`
  export.
- The `tests/component.rs` harness. It instantiates the committed bytes
  through `wasmtime`, implements all seven `pop` host imports over the
  native prover and verifier APIs, re-proves the digest pins before every
  instantiation, and round trips one publication of each active family. It
  pins the fail-closed rejection of the gate-pending ML-KEM suites and
  covers the role-mismatch, tamper, site-local, transcript-mode, and header
  rejection paths.
- The `fips` feature: `fips = ["multi-transcript/fips", "multi-hash/fips"]`.
  Under `fips` the active relay pin hash is SHA2-256 and the transcript
  sponge is SHAKE256. Challenge and checkpoint values differ between the
  modes, so proofs verify only in the transcript mode they were built in.
  Engine commitment hashing stays blake3 by its domain tags. See
  `SECURITY.md`.
- The consolidated crate-root re-exports with a `prelude`, a public-API
  inventory doctest, and property tests for construction-order invariance,
  per-suite caps, transcript determinism, cross-mode binding, XEdDSA lift
  determinism, and MPCitH foreign-binding rejection. The `verify_cost`
  bench measures per-suite and per-family verify cost and the transcript
  duplex throughput.

#### multi-transcript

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

#### multi-mpcith

- The KKW18 MPC-in-the-head engine with preprocessing in the Picnic3 line:
  GGM seed trees, repetitions with a soundness target of `2^-128`, blake3
  commitment and Fiat-Shamir hashing through `multi-hash` domain tags, and
  mandatory external binding inputs `fs_seed` and `statement_digest`. The
  engine refuses to run without them.
- The circuit trait contract with checked arithmetic.
- The ML-KEM key-generation circuits for the 768 and 1024 suites over the
  64-byte seed witness (`d || z`), cross-checked against the `ml-kem`
  reference, with known-answer tests and a verify-cost bench.
- The gate G1 report at `docs/gate-reports/ml-kem-g1.md`. The gate failed:
  the measured circuit sizes exceed the engine gate cap, so the suites
  `ml-kem-768-vg-v1` and `ml-kem-1024-vg-v1` stay registered but inactive
  in `multi-proof`.

### Security

#### multi-proof

- Authorization is post-quantum by default. The verifier consults the
  positive allowlist before any signature work, and unauthorized codecs
  reject closed with `NonPqAuthorization`. The `compat` feature opens the
  six classic codecs for the authorization role.
- `GatePending` suites fail closed at both the prover and the verifier
  with `UnsupportedSuite`. The ML-KEM suites stay gate-pending after the
  failed G1 gate. FrodoKEM, sntrup, and hybrid suites are registration
  only. Classic McEliece is absent by scope decision.
- The XEdDSA family enforces point validity (non-canonical `u`, off-curve,
  small-order, mixed-order) and builds on the strict signature-component
  verification of the `multi-key` 2.3 dependency floor.
- The statement transcript binds the proof-free statement, and the proof
  bytes bind through the canonical re-encode rule, so a proof is
  meaningless outside the statement it signed.
- The decoder enforces the attribute-count, decoded-size, and per-suite
  proof caps before allocation (CWE-400 mitigation).
- The stateful signing-key guard fails closed without a guard, rejects
  leaf reuse, and rejects a leaf index below a consumed one.

#### multi-mpcith

- The engine validates circuit shape before any proof, commitment, or
  witness work and refuses circuits above the gate cap
  (`InvalidCircuit`). The gate report records the decision for the ML-KEM
  circuits.

### Dependencies

- Added the build dependencies `blake3 = "1.8"` and `sha2 = "0.11"`,
  resolved to 1.8.7 and 0.11.1. The `sha2` version line matches the
  `multi-hash` build, so both SHA2-256 implementations resolve the same
  crate version and the digest pins never diverge.
- Added the dev dependency `wasmtime = "49.0"`, resolved to 49.0.2, with the
  component model, cranelift, and std features.
- The guest build target resolves `wit-bindgen = "0.46.0"` and
  `dlmalloc = "0.2.14"`.

### Notes

- The root manifest resolves `multi-key` 2.3.0 from the published
  crates.io release; the manifest carries no `[patch.crates-io]` section
  and no sibling checkout drives resolution. `multi-key` 2.3.0 carries
  the strict XEdDSA signature-component verification that the XEdDSA
  proof family builds on, and it ships on the `multi-key` release
  cadence.
- The parent crates and the guest carry `license = "Apache-2.0"`, so the
  committed component bytes packaged with the root crate and every source
  file in the repository are license-covered with the workspace.
- The canonical relay bytes sit at `components/all-your-base.wasm`, one
  level above the guest package. Cargo excludes every sub-package
  directory (any directory with a `Cargo.toml` file) from a parent
  package's contents, so the guest directory cannot contribute the bytes
  that `src/component.rs` embeds. The guest source stays committed in the
  repository and enters no packaged `.crate` for the same reason.
- Publication support for ML-KEM, FrodoKEM, sntrup, and the hybrid KEM
  suites is registered but fail-closed (`GatePending`) in this release.
  See `SECURITY.md` and the gate report.

[0.4.0]: https://github.com/cryptidtech/multi-proof/releases/tag/v0.4.0
[0.3.0]: https://github.com/cryptidtech/multi-proof/releases/tag/v0.3.0
[0.2.0]: https://github.com/cryptidtech/multi-proof/releases/tag/v0.2.0
[0.1.0]: https://github.com/cryptidtech/multi-proof/releases/tag/v0.1.0