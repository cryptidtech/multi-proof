# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.3.x   | :white_check_mark: |
| 0.2.x   | :white_check_mark: |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

The `multi-proof` crate gives the evidence objects of the multiproof
protocol: the evidence container `Multiproof`, its attribute table and the
kinds it self-identifies, the scheme-suite registry, the codec allowlists,
the statement transcripts, and the prover and verifier entry points over the
implemented proof-system families. The uniform pipeline verifies an evidence
container of either kind over a caller-supplied `UpdateContext`. The script
machinery is part of the same surface: the wasm script containers, the host
operations of `src/host.rs`, and the key-path selection of `src/policy.rs`.
The `multi-transcript` companion crate gives the sponge duplex of the
derived challenges, and the `multi-mpcith` companion crate gives the
MPC-in-the-head proof engine of the KEM families. This document describes
the security properties of the workspace across that surface.

## Statement Validation

Every non-null container validates as a statement at decode. The
structurally null container is the zero placeholder: decode exempts it so
the zero value round-trips the wire, and validation reports its missing
proof payload. The decode and verify paths fail closed in a fixed order:

- A statement without a proof payload rejects before any other rule.
- The proof role, its canonical varuint encoding, and the reserved wire ids
  validate before any role work. Ids inside the reserved range reject.
- The mandatory attribute set depends on the proof role: the
  key-publication role requires the key algorithm, the public key, the
  application context, and the freshness digest. The authorization role
  requires the freshness digest.
- A public key must decode as a multikey whose codec matches a present
  key-algorithm attribute. A key-algorithm attribute or a scheme-suite
  attribute must carry its canonical encoding.
- A non-identity statement pairs its scheme suite with the registry
  fail-closed: an unknown suite rejects, a suite whose proof gate has not
  passed rejects, the suite proof codec must match the container codec, and
  the proof payload must fit the suite cap.
- The transcript mode attribute is mandatory, and a mode other than the
  active mode of the build rejects at validation. The active mode is
  Keccak-f1600 by default and SHAKE256 under the `fips` feature.
- Every authorization role proof first consults the build's codec
  allowlist: the post-quantum signature sigils authorize in every build, and
  the six classic signature codecs authorize only under the `compat`
  feature.

Every evidence container self-identifies its kind through the proof-role
attribute (attribute id 0x01). Raw id 0 is the authorization kind
(`ProofKind::Authorization`) and raw id 1 is the proof-of-possession kind
(`ProofKind::ProofOfPossession`). One pipeline verifies both kinds, and
every kind-consuming surface — the uniform pipeline, the script exports,
the script policy — rejects a raw id that names neither closed with
`MultiproofError::UnknownKind(u64)`.

Six position attributes carry the committed values of the log position the
proof binds: `SeqNo` (0x0C, `seq-no`), `PrevCid` (0x0D, `prev-cid`),
`LipmaaCid` (0x0E, `lipmaa-cid`), `GenesisCid` (0x0F, `genesis-cid`),
`EntryVersion` (0x10, `entry-version`), and `ProtocolVersion` (0x11,
`protocol-version`). Each carries the canonical binary encoding of the
value it names, so a decoded container is self-describing about its
position.

The uniform pipeline entry `verify_evidence` of `src/verifier.rs` verifies
either kind over a caller-supplied `UpdateContext` of `src/update.rs`: the
key path, published key, and position values of a proposed update event.
Two checks bind the evidence to the event:

- `check_path` requires the subject: the `subject` attribute is mandatory
  and rejects closed with `MultiproofError::MissingPositionAttribute(AttrId)`
  when the evidence carries none, and it must equal the event's subject.
  Every position attribute the evidence carries must equal the event's
  position value byte for byte in its canonical encoding, and a carried
  `context` attribute must equal the event's key path. Attributes the
  evidence does not carry compare not at all.
- `check_key` binds the published key: the authorization kind passes with
  no key binding, and the proof-of-possession kind must carry a
  `public-key` attribute equal to the published key byte for byte and a
  `key-algorithm` attribute naming the published key's codec.

`verify_evidence` opens with the shared freshness gate (`freshness_gate`):
the kind resolution, the statement rules above, the kind's codec allowlist
consult, and the freshness check against the event's position values. The
host's `evidence-validate` operation runs the same gate, so the native and
the script-driven paths cannot drift apart.

A statement verifier keeps a stateful signing key under a
`SignStateGuard`. A stateful codec fails closed with
`StatefulKeyUnguarded` when the caller carries no guard, and the guard
consumes the guard state before a statement accepts.

## Decoded-Size Caps

The decoder enforces these caps on untrusted wire data to mitigate CWE-400
(Uncontrolled Resource Consumption):

- `MAX_ATTRIBUTES = 256` — maximum attributes per `Multiproof`.
- `MAX_DECODED_SIZE = 16 MiB` — maximum total decoded size, tracked across
  the attribute decode loop.
- Per-suite proof caps from the scheme-suite registry: 256 KiB for the
  post-quantum signature suites, 4 KiB for the classic and XEdDSA suites,
  2 MiB for the ML-KEM suites, and 4 MiB for the FrodoKEM suites.

The decoder caps an attribute count or a length claim before allocation.
Exceeding any cap returns a named error (`TooManyAttributes`,
`InputTooLarge`, or `ProofTooLarge`). The decoder does not panic on
oversized input.

The scripts do no wire scanning: a script container wraps its component
bytes byte for byte. The host operations of `src/host.rs` carry the
fail-closed caps of the script surface, and every operation enforces its
cap before it does work — a capped call absorbs nothing:

- `LABEL_CAP` (128) — transcript label length.
- `SCRIPT_ABSORB_CAP` (1 MiB) — bytes of one transcript absorb.
- `SCRIPT_CHALLENGE_CAP` (1024) — length of one challenge squeeze.
- `TRANSCRIPT_NAME_CAP` (128) — transcript namespace name length.
- `KVP_KEY_CAP` (256) — key-value key length.
- `PSTACK_CAP` (256) — parameter stack depth.
- `CHECK_FAIL_CAP` (256) — check count. Past the cap every check fails, a
  passing check included.
- `LOG_CAP` (64 KiB) — the run's log buffer.

`MAX_ATTRIBUTES` (256) and `MAX_DECODED_SIZE` (16 MiB) stay the wire bounds
of the evidence container: every decode of untrusted evidence, native or
script-driven, runs the same caps. No lift of these caps is planned in this
release.

## Verifier-Derived Challenges

The prover API accepts no prover challenge. Prover and verifier replay one
absorb history over one `Multitranscript` object, and the verifier derives
the `sign-message` challenge over that history.

The transcript binds the proof-free statement. The two statement absorbs of
the transcript exclude the proof-data attribute, so a prover can sign the
challenge its verifier derives. The proof bytes bind at verification
through the canonical re-encode rule: the verifier decodes the proof
payload, re-encodes it, and rejects a mismatch.

A script-driven verification re-traces that history. The lock (verifier)
script opens the prover's sealed state and re-traces one append per labeled
step — the 14 canonical labels in order, then the two XEdDSA family
specialization steps when the family uses them — and derives the challenge
itself with one squeeze. It passes the challenge bytes to `check-sig`, and
the host cross-checks them against the pairing state of the named
transcript namespace: a challenge that is not 32 bytes, or one that does
not equal the namespace's last squeeze, fails. A challenge that pairs
verifies through the native `verify_proof`, and a mismatch fails. The
script, not the host, drives the transcript, so the re-trace is the
verification.

The seal/open handoff pairs the two scripts of one run. The prover seals
its state per namespace, and the host records the blake3 checkpoint digest
of the sealed state as the namespace's seal. A second seal rejects and
leaves the recorded seal pairable. An open pairs only a sealed blob equal
to the recorded checkpoint: it consumes the record and resets the
namespace to the fresh domain-seeded state where the lock script re-traces.
A failed open is a state handoff error, not a verification verdict.

Two bounds hold across the re-trace: a zero-length challenge squeeze
rejects, and a failed append absorbs nothing.

## Canonicalization Defenses

The container and the proof families reject non-canonical forms:

- Varuint attribute values decode canonically and totally. A non-canonical
  encoding rejects.
- Duplicate attribute ids reject. Unknown attribute ids reject.
- ECDSA proofs carry low-`s` signatures. The verifier bounds `s` below the
  group order and checks the exact `r || s` length. The prover normalizes
  high-`s` values.
- Ed25519 verification is strict. The dependency `multi-key` 3.0 rejects a
  non-canonical `R`, a non-canonical `S`, and small-order keys.
- XEdDSA proofs carry point rules on the published key: a non-canonical
  `u`, an off-curve point, a small-order point, and a mixed-order point
  reject before any signature check.

The `multi-key` dependency floor of `3.0` supplies the strict Ed25519 rules
above and the strict XEdDSA signature-component verification that the
XEdDSA proof family builds on. That strict verification lives on the 3.0
line.

During this release window the root manifest carries a temporary
`[patch.crates-io]` section that resolves `multi-cid` 0.4, `multi-hash`
4.0, `multi-key` 3.0, `multi-sig` 3.0, and `multi-util` 2.0 to sibling
checkouts, because those versions are not published to crates.io yet.
`multi-codec` 2.0.0 is published to crates.io and stays unpatched. The
section is removed before `cargo publish`: cargo rejects publishing a
manifest with a `[patch]` section, and the removal gate is the publish of
the sibling 2.0-graph crates, after which the requirements resolve to the
published releases directly.

## Freshness Split of Duty

The freshness digest is a blake3 digest over a caller-supplied
`PositionContext`: the log genesis, the previous and lipmaa entries, the
sequence number, the entry and protocol versions, and the subject bytes.
The caller supplies the position values. `multi-proof` defines the
derivation and checks the statement freshness attribute against it at
verification. A mismatch rejects with `FreshnessMismatch`. A later
provenance-log round binds those position values to committed log data.
These crates do not prove the position itself.

A script run supplies the values the same way: the host-supplied position
record of `update-position` carries the published key, the published path,
and the position fields, and every check of the run — the freshness gate
and the two binding checks — consumes the record's values. The run records
no position of its own, and the scripts cannot substitute the publication
values: the host composes them into the step data they feed, and no
transcript step absorbs them separately.

## Positive Allowlists

All policy consults explicit allowlists. No rule consults a denylist.

- Authorization accepts the 33 post-quantum signature codecs in every
  build. The six classic codecs authorize only under the `compat` feature.
  A codec the build does not authorize rejects closed with
  `NonPqAuthorization` before any signature work.
- Key publication consults `authorize_key_publication_role` at both the
  prover and the verifier. It accepts only registry-registered suites, and
  the registry pairs each suite one-to-one with its proof codec and its
  key codec. The `XeddsaMsig` codec, whose suite is `xeddsa-x25519-v1`,
  admits in every build: the XEdDSA family is key-publication only. The 33
  post-quantum signature sigils admit in every build. The six classic
  codecs admit only under the `compat` feature. Every other codec rejects
  closed with `NonPqKeyPublication(Codec)` before any signature work.

The `compat` feature is one build-wide boolean. Cargo feature unification
means any crate in the dependency graph that enables `multi-proof/compat`
authorizes the six classic codecs for the whole build, for both the
authorization role and the key-publication role. The flip is a deployment
decision, not a per-crate decision. Each role's allowlist predicate stays
the single gate that consults the build's policy.

## GatePending Suites Fail Closed

The scheme-suite registry carries 57 rows. A suite with status
`GatePending` rejects at statement validation with `UnsupportedSuite` at
both the prover and the verifier.

The ML-KEM suites `ml-kem-768-vg-v1` and `ml-kem-1024-vg-v1` stay
`GatePending` after the failed G1 gate. The report
`multi-mpcith/docs/gate-reports/ml-kem-g1.md` records the measured circuit
size and the fail-closed decision. The FrodoKEM, sntrup, and hybrid rows
are registration-only. Classic McEliece has no registry rows, no allowlist
membership, and no code in this workspace.

## The Script Components and Their Pins

The four canonical script components under `components/` carry no
cryptography. Each component imports the host operations of
`cryptid:wacc/host@2.0.0`, vendored in `wit/deps/wacc.wit`, and exports
exactly one function; the export name carries the kind the component
serves:

- `for-great-justice`, the authorization prover
- `move-every-zig`, the authorization verifier
- `all-your-base`, the proof-of-possession prover
- `are-belong-to-us`, the proof-of-possession verifier

Every cryptographic check runs in the host operations, and the host is the
trusted verifier of the integration: the scripts drive the pipeline's
steps through the host surface, and the host implements those steps over
the shared implementations of the native pipeline.

The component bytes are committed to the repository at
`components/<name>.wasm` and hash-pinned. The build script computes the
blake3-256 and SHA2-256 digests of the committed bytes into build
constants. `src/component.rs` exports the committed bytes, both companion
digests, and the active pin — blake3-256 by default and SHA2-256 under the
`fips` feature — through the `ScriptRole` and `ScriptArtifact` handles:
the four `CANONICAL_*` constants and the `canonical_script` dispatch over
them. The committed companion digests carry no secret inputs. A test in
`tests/component.rs` recomputes both digests of the committed bytes through
independent hash layers and asserts the pin constants. `make check` rebuilds
the components and byte-compares the rebuilt bytes against the committed
bytes, so byte drift fails the build.

The script containers wrap the component bytes byte for byte behind their
sigil, with no length framing: the wrapped component extends to the end of
the input. A container validates the sigil and the framing only, and the
identity of the component it carries is the caller's pin check. A
verifying host re-proves the active pin over the bytes before it
instantiates the component, so a component the verifier does not publish
cannot enter its verification path. A retired container sigil rejects
closed with `RemovedSigil(u64)`, and a sigil of another container kind
rejects closed with `UnknownSigil(Codec)`.

## The Publication-Record Trust Boundary

A script run verifies over a record the host supplies. The `update-position`
values — the published key, the published path, and the position fields of
the proposed update event — feed the binding checks directly, and the run
records no position of its own. A script cannot substitute any publication
value: the host composes them into the step data they feed, the
`sign-message` challenge step included, and no transcript step absorbs
them separately.

That boundary states what these crates prove and what they do not. They
prove the evidence is consistent with the caller-supplied record: the
freshness digest derives over the record's position values, the binding
checks compare the evidence against the record's path, key, and position
values, and the signature verifies over the transcript the re-trace
derives. They do not prove that the record itself is truthful about the
log — that the entry at the claimed sequence number carries the claimed
predecessor and genesis entries, or that the key at the claimed path is
the one committed there. Binding the record to the committed log data is a
later provenance-log responsibility (shared log state, completion-plan
item P-2), like the freshness note of the split of duty above.

## The Lock Scripts Do Not Run the Statement Gate

The lock (verifier) scripts run no `evidence-validate` statement gate. The
operation exists on the host surface, but no canonical lock-script flow
calls it: the re-trace derives the challenge, the binding checks run, and
the signature verifies, while the statement rules that `evidence-validate`
front-runs run only if the host calls that gate.

This is a known residual, and the paired-run structure is its defense in
depth:

- The seal-record precondition pairs the run: an open succeeds only
  against a namespace whose seal the host recorded, over a sealed blob
  equal to the recorded checkpoint. A run without a sealed prover state
  has nothing an open pairs.
- The transcript-namespace binding pairs the run: one namespace belongs to
  one paired script run, the host binds the name at the run's first
  transcript operation, and the lock script re-traces only the namespace
  state its paired prover sealed.
- The `check-sig` challenge cross-check pairs the run: the challenge must
  equal the namespace's last 32-byte squeeze, and the signature must
  verify over it through the native `verify_proof`.

The residual exposure requires a hostile or mis-sequencing host that skips
the statement gate and still pairs the run. Defense in depth against that
host sits with the caller: a caller that needs the statement rules
unconditionally runs `evidence-validate` itself or verifies through the
native pipeline.

## The Check-Evidence Surface

The `check-evidence` operation of `cryptid:wacc/host@2.0.0` runs the
multi-check evidence checks of a lock script, and the declaration of the
calling script is its coverage contract. The declaration names the
evidence slots the script accepts in check order: the slot at index `k`
is the declared check at check position `k`, each slot names the evidence
kinds and codec classes it admits, and the declaration is content the
site controls — a script is a pinned component artifact, so an attacker
controls only the entry evidence the script feeds, never the declaration
itself.

The operation can only reject, and it never admits. The `check-evidence`
semantics fail closed:

- A declared slot whose entry carries the evidence blob verifies through
  the native pipeline and the verdict rule of the script components: an
  evidence blob the pipeline backs never depends on the declaration. A
  false verdict consumes one from the run's check count.
- A declared slot whose entry carries no blob is a failed check, and it
  consumes one from the run's check count.
- Evidence that no declared slot admits, and a blob that does not decode,
  is undeclared: the check reports failure and consumes no count.

A verdict the pipeline backs ends the run at a succeeded check, and the
run's check count is the count the winner rules compare. The native
ordered run of the contract is `verify_declaration` in `src/verifier.rs`,
and the declaration type with its slot admission, root-pattern rules, and
canonical digest is `src/declaration.rs`. The root pattern orders the
governing declaration of the root key path: the recovery-threshold
evidence check at check position 0, the single-key authorization check at
position 1, and one-time codec admission in every slot.

The check binds against the position record's host-owned fields: the
`log-vlad` and `update-content` values of an `update-position` the caller
of a script export supplies belong to the host, which carries its own
copy, and a script-supplied record whose values differ rejects before any
check runs. The other record fields bind the evidence through the same
freshness and path and key checks the pipeline entries run, so an attacker
can only lower the count of a run by feeding evidence the pipeline
rejects, and rejects never admit.

## The `fips` Feature

The `fips` feature changes two algorithm selections, and the selections
must ship together:

- The four script pin hashes switch from blake3 to their SHA2-256
  companion values. The `fips` selections take both of their hash codecs
  (SHA2-256 for the pins, SHAKE256 for the sponge) from the
  `SAFE_FIPS_CODECS` list of `multi-hash`, and tests pin both memberships.
- The transcript sponge is SHAKE256 instead of Keccak-f1600
  (`TranscriptMode::ACTIVE`).

The challenge and checkpoint values differ between the two modes, so a
proof verifies only in the transcript mode it was built in. A statement
whose transcript mode does not match the active mode of the verifier build
rejects at container validation.

The freshness digests stay blake3 through `multi-hash` in every
configuration. Within the MPC-in-the-head engine, the engine commitments
and the Fiat-Shamir values stay blake3 by their domain tags under both
feature selections. The blake3 engine hashing is a known non-FIPS
component. A later round revisits it.

## Trait-Object Views

The view layer returns `Box<dyn AttrView>`, `Box<dyn DataView>`, and
`Box<dyn StatementView>` where the applicable style guidelines prescribe
enum dispatch. The view traits of the multi-key family set this precedent,
and it applies to views only. The rest of the crate uses enum dispatch.
Views carry no cryptography and no secret material.

## No Liveness Claim

The statement protocol proves possession of a key at a position. Nothing in
these crates guarantees delivery of a statement, availability of a log, or
acceptance of an entry. Verification is protocol machinery. The lock and
unlock scripts of a provenance log express policy above these protocol
checks.

## Host Support

The three crates are std-only native code, and no wasm host implementation
ships: the host operations of `src/host.rs` are native code a host binary
links and runs. The four script components are wasm guests with no
cryptography, and the test harness of `tests/component.rs` instantiates
the committed components under `wasmtime` and implements the host
operations over the native APIs in tests only.

`SignStateGuard` remains process-local. A script run carries no
leaf-consumption guard: the host's `check-signature` fails a stateful
codec closed in the script context, and the `check-sig` verification runs
the native `verify_proof` with no guard, a stateful codec included. A
stateful proof consumes its leaf only through the native pipeline a caller
drives with its own guard.

## Stateful-Key Consumption

XMSS and Lamport-Merkle signing keys consume one leaf per signature. The
prover returns the advanced key in `CreatedPop`. A caller that discards the
advanced key loses the consumed leaf and every later leaf of the tree.

Verification of a stateful statement requires a `SignStateGuard`. The
unguarded path fails closed with `StatefulKeyUnguarded` before any
cryptographic work. The guard keys its state by public-key bytes, rejects
leaf reuse, and rejects a leaf index below a consumed one. The guard is
process-local state. A second verifier session or process carries its own
fresh guard and accepts the same stateful leaf-index proof again; nothing
in this workspace reconciles or detects that double acceptance, and a
dispute layer inherits the conflicting claims. The provenance-log
integration replaces the process-local guard with shared log state across
the integration boundary, and that replacement is a required part of the
provenance-log round. The guard carries its record across sessions through
the export and import of the one-time state duties section; no automatic
persistence exists in this release.

## One-Time State Duties

The verification of a one-time-classified codec consumes a one-time state
position. For the stateful signature codecs the consumed position is the
leaf index the signature carries, and the native pipeline records it into
the caller's `SignStateGuard` while the verification holds, rolling the
record back when the verification fails. For the MPCitH key-generation
proofs the consumed positions are the checked repetitions of the proof,
and the `Kkw18::state_positions` read reports them from the proof bytes
alone after a verification succeeds.

The verifying site owns the persistence of these records: the
`record` and `rollback` operations are public site duties, one record per
declared key. The `export` operation serializes the consumed positions of
the whole guard into a canonical byte form, and the `import` operation
merges a serialized record into the guard, so a verification site that
restarts extends the consumption state its earlier process created instead
of starting fresh. An import never drops a position the guard holds, and
an import that does not decode reports `StatefulGuardInvalid` and leaves
the guard unchanged.

The consumption query `consumed_position` reports whether a declared key
already carries a consumed position. A site applies the query against the
declared public key of every competing evidence before any winner
comparison runs: a candidate whose declared key already carries its
consumed position is a one-time reuse, a reuse drops out of the selection,
and a selection whose every candidate dropped out reports `LadderExhausted`.
The reuse rejection runs before the winner rules compare anything, so no
rung ranks a candidate the site has already refused.

The governing declarations of the script surface admit one-time
classified codecs only, so every evidence a governing run verifies
consumes a position the site records. Governing declarations that run
over the script surface carry no guard: the script host's evidence
operations and `check-sig` verification run the native pipeline with no
guard, a stateful codec included, and the site-level reuse rejection and
record persistence run in the site's own native verification of the
selected evidence.

## Memory Safety

- No unsafe code. The manifests deny `unsafe_code` at compile time.
- Secrets never enter `Multiproof` values or logs. A statement carries
  public evidence: signatures over derived challenges, public keys, and
  position digests.
- `Multiproof` equality is not constant time. Proofs carry no secret
  material, so timing leakage over the comparison exposes nothing secret.
  Use `PartialEq` directly.