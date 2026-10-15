# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[0.2.0]: https://github.com/cryptidtech/multi-proof/releases/tag/v0.2.0
[0.1.0]: https://github.com/cryptidtech/multi-proof/releases/tag/v0.1.0