# Security Policy

> **Design note (2026-11-29):** the two-stage handoff sections of this policy describe
> the sealed-checkpoint pairing of the reviewed release. The current
> release replaces that pairing with the deposit-table handoff — a
> fail-closed `Open` loads the paired prover run's deposit table — and
> the transcript's checkpoint and sealing API is removed. The narrative
> here records the reviewed state of the named versions.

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
protocol: the evidence container `Multiproof` with its header, attribute
table, and family payload, the scheme-suite registry, the codec allowlists,
the statement transcripts, and the prover and verifier entry points over the
implemented proof-system families. The uniform pipeline verifies an evidence
container of either wire purpose over a caller-supplied `UpdateContext`. The
program machinery is part of the same surface: the two-stage program-run
executor of `src/host.rs`, and the program policy over program digests of
`src/policy.rs`.
The `multi-sponge` companion crate gives the sponge duplex of the
derived challenges, and the `multi-mpcith` companion crate gives the
MPC-in-the-head proof engine of the KEM families. This document describes
the security properties of the workspace across that surface.

## Statement Validation

Every non-null container validates as a statement at decode. The
structurally null container is the zero placeholder: decode exempts it so
the zero value round-trips the wire. The decode and verify paths fail
closed in a fixed order:

- The sponge-mode attribute is mandatory in every statement and validates
  first: a mode other than the active mode of the build rejects at
  validation. The active mode is Keccak-f1600 by default and SHAKE256 under
  the `fips` feature.
- The header purpose decides the mandatory attribute set: the
  key-publication-authorization purpose requires the key algorithm, the
  public key, the application context, and the freshness digest. The
  log-event-authorization purpose requires the freshness digest.
- A site-local family names its deployment role through the `role-name`
  attribute and its proof system through the `algorithm-name` attribute,
  and a scheme-suite attribute rejects. A built-in family rejects a carried
  role-name attribute instead.
- A public key must decode as a multikey whose codec matches a present
  key-algorithm attribute. A key-algorithm attribute, a scheme-suite
  attribute, or a position link attribute must carry its canonical encoding.
- A built-in statement pairs its scheme suite with the registry
  fail-closed: an unknown suite rejects, a suite whose proof gate has not
  passed rejects, the suite must serve the container's family, its
  registered purpose table must allow the header purpose, and the proof
  material in a prover container's family payload must fit the suite cap.
- Every authorization statement first consults the build's codec
  allowlist: the post-quantum signature codecs authorize in every build, and
  the six classic signature codecs authorize only under the `compat`
  feature.

Every evidence container carries its authorization semantics in the header
purpose (`Purpose`): `log-event-authorization` (wire id 0) and
`key-publication-authorization` (wire id 1) are the two wire purposes, and
the site-local band from 2^32 up carries site-local purposes. One pipeline
verifies both wire purposes, and a purpose the consulted suite's registered
purpose table does not serve rejects closed with
`MultiproofError::RoleNotAllowed`.

Six position attributes carry the committed values of the log position the
proof binds: `SeqNo` (0x0C, `seq-no`), `PrevLink` (0x0D, `prev-link`),
`LipmaaLink` (0x0E, `lipmaa-link`), `GenesisLink` (0x0F, `genesis-link`),
`EntryVersion` (0x10, `entry-version`), and `ProtocolVersion` (0x11,
`protocol-version`). A counter carries the canonical varuint of its value,
and a link carries the canonical multihash encoding that re-encodes to its
own bytes, so a decoded container is self-describing about its position.

The uniform pipeline entry `verify_evidence` of `src/verifier.rs` verifies
either wire purpose over a caller-supplied `UpdateContext` of
`src/update.rs`: the key path, published key, and position values of a
proposed update event. Two checks bind the evidence to the event:

- `check_path` requires the subject: the `subject` attribute is mandatory
  and rejects closed with `MultiproofError::MissingPositionAttribute(AttrId)`
  when the evidence carries none, and it must equal the event's subject.
  Every position attribute the evidence carries must equal the event's
  position value byte for byte in its canonical encoding, and a carried
  `context` attribute must equal the event's key path. Attributes the
  evidence does not carry compare not at all.
- `check_key` binds the published key: the log-event-authorization purpose
  passes with no key binding, and the key-publication-authorization purpose
  must carry a `public-key` attribute equal to the published key byte for
  byte and a `key-algorithm` attribute naming the published key's codec.

`verify_evidence` opens with the shared freshness gate (`freshness_gate`):
the purpose resolution, the statement rules above, the purpose's codec
allowlist consult, and the freshness check against the event's position
values. The host's `evidence-validate` operation runs the same gate, so
the native and the program-run paths cannot drift apart.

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

The executor does no wire scanning beyond the evidence decode it drives.
The host operations of `src/host.rs` carry the fail-closed caps of the run
surface, and every operation enforces its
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
program-run, runs the same caps. No lift of these caps is planned in this
release.

## Verifier-Derived Challenges

The prover API accepts no prover challenge. Prover and verifier replay one
absorb history over one `Multisponge` object, and the verifier derives
the `sign-message` challenge over that history.

The transcript binds the proof-free statement. The two statement absorbs of
the transcript exclude the family payload, so a prover can sign the
challenge its verifier derives. The payload bytes bind at verification
through the canonical re-encode rule: the verifier decodes the family
payload, re-encodes it, and rejects a mismatch.

A program-run verification re-traces that history. The verifier program
opens the prover's sealed state and re-traces one append per labeled
step — the 14 canonical labels in order, then the two XEdDSA family
specialization steps when the family uses them — and derives the challenge
itself with one squeeze. It passes the challenge bytes to `check-sig`, and
the host cross-checks them against the pairing state of the named
transcript namespace: a challenge that is not 32 bytes, or one that does
not equal the namespace's last squeeze, fails. A challenge that pairs
verifies through the native `verify_proof`, and a mismatch fails. The
run, not the host, drives the transcript, so the re-trace is the
verification.

The seal/open handoff pairs the two stages of one run. The prover seals
its state per namespace, and the host records the blake3 checkpoint digest
of the sealed state as the namespace's seal. A second seal rejects and
leaves the recorded seal pairable. An open pairs only a sealed blob equal
to the recorded checkpoint: it consumes the record and resets the
namespace to the fresh domain-seeded state where the verifier program
re-traces. A failed open is a state handoff error, not a verification
verdict.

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

The dependency graph resolves the sibling crates of the multiformats
stack to their 2.0-graph major lines: `multi-hash` 4.0, `multi-key` 3.0,
`multi-sig` 3.0, and `multi-util` 2.0. The root manifest carries no
`[patch.crates-io]` section: cargo rejects publishing a manifest with a
`[patch]` section, so the published crate resolves the requirements to
the published releases directly.

## Freshness Split of Duty

The freshness digest is a blake3 digest over a caller-supplied
`PositionContext`: the log genesis, the previous and lipmaa entries, the
sequence number, the entry and protocol versions, and the subject bytes.
The caller supplies the position values. `multi-proof` defines the
derivation and checks the statement freshness attribute against it at
verification. A mismatch rejects with `FreshnessMismatch`. A later
provenance-log round binds those position values to committed log data.
These crates do not prove the position itself.

A program run supplies the values the same way: the host-supplied position
record of `update-position` carries the published key, the published path,
and the position fields, and every check of the run — the freshness gate
and the two binding checks — consumes the record's values. The run records
no position of its own, and the run cannot substitute the publication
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

## The Verifier Programs and Their Pins

A verification run may drive a pinned verifier program beside the pipeline's native checks. The program is pinned content the caller controls: `multi_transcript::ProgramDescriptor` pairs the program with the digest its canonical bytes must hash to, and the descriptor's `check()` rejects a digest that does not match the program bytes before any run. The policy of `src/policy.rs` selects the descriptor for a key path: the delegated entries are keyed by key-path prefix, the longest matching prefix selects, and a consult that selects nothing drives the canonical default program (`default_program`).

Every cryptographic check runs in the host operations, and the host is the trusted verifier of the integration: the executor of `src/host.rs` implements the steps a program's run drives over the shared implementations of the native pipeline, and the evidence decode, the codec allowlists, the binding checks, and the signature family rules reject closed. The descriptor digests carry no secret inputs, and the digest rule is a build-time choice: blake3-256 by default and SHA2-256 under the `fips` feature.

The evidence decoder keeps the retired container sigils closed: a retired script container sigil rejects with `RemovedSigil(u64)` the same way the retired statement and relay codes reject, so old wire data cannot enter the verification path as evidence.

## The Publication-Record Trust Boundary

A program run verifies over a record the host supplies. The `update-position`
values — the published key, the published path, and the position fields of
the proposed update event — feed the binding checks directly, and the run
records no position of its own. A run cannot substitute any publication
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

## The Governing Run Does Not Run the Statement Gate

The verifier program of a governing run executes no `evidence-validate`
statement gate. The operation exists on the host surface, but the
canonical governing call order places no statement-gate call: the re-trace
derives the challenge, the binding checks run, and
the signature verifies, while the statement rules that `evidence-validate`
front-runs run only if the host calls that gate.

This is a known residual, and the paired-run structure is its defense in
depth:

- The seal-record precondition pairs the run: an open succeeds only
  against a namespace whose seal the host recorded, over a sealed blob
  equal to the recorded checkpoint. A run without a sealed prover state
  has nothing an open pairs.
- The transcript-namespace binding pairs the run: one namespace belongs to
  one paired run, the host binds the name at the run's first
  transcript operation, and the verifier program re-traces only the
  namespace state its paired prover sealed.
- The `check-sig` challenge cross-check pairs the run: the challenge must
  equal the namespace's last 32-byte squeeze, and the signature must
  verify over it through the native `verify_proof`.

The residual exposure requires a hostile or mis-sequencing host that skips
the statement gate and still pairs the run. Defense in depth against that
host sits with the caller: a caller that needs the statement rules
unconditionally runs `evidence-validate` itself or verifies through the
native pipeline.

## The Check-Evidence Surface

The `check-evidence` operation of the executor in `src/host.rs` runs the
multi-check evidence checks of a governing run, and the declaration the
run carries is its coverage contract. The declaration names the
evidence slots the run accepts in check order: the slot at index `k`
is the declared check at check position `k`, each slot names the evidence
purposes and codec classes it admits, and the declaration is content the
site controls — the site supplies it to the executor, so an attacker
controls only the entry evidence the run feeds, never the declaration
itself.

The operation can only reject, and it never admits. The `check-evidence`
semantics fail closed:

- A declared slot whose entry carries the evidence blob verifies through
  the native pipeline and the run's pairing verdict: an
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
of a run supplies belong to the host, which carries its own
copy, and a caller-supplied record whose values differ rejects before any
check runs. The other record fields bind the evidence through the same
freshness and path and key checks the pipeline entries run, so an attacker
can only lower the count of a run by feeding evidence the pipeline
rejects, and rejects never admit.

## The `fips` Feature

The `fips` feature changes two algorithm selections, and the selections
must ship together:

- The program digest rule switches from blake3-256 to its SHA2-256
  companion value. The `fips` selections take both of their hash codecs
  (SHA2-256 for the pin, SHAKE256 for the sponge) from the
  `SAFE_FIPS_CODECS` list of `multi-hash`, and tests pin both memberships.
- The transcript sponge is SHAKE256 instead of Keccak-f1600
  (`SpongeMode::ACTIVE`).

The challenge and checkpoint values differ between the two modes, so a
proof verifies only in the sponge mode it was built in. A statement
whose sponge mode does not match the active mode of the verifier build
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
acceptance of an entry. Verification is protocol machinery. The verifier
programs of a provenance log express policy above these protocol
checks.

## Host Support

The three crates are std-only native code. The host operations of
`src/host.rs` are native code a host binary links and runs, and the
two-stage program runs execute over the same operations — no guest or
component implementation ships.

`SignStateGuard` remains process-local. A program run carries no
leaf-consumption guard: the host's `check-signature` fails a stateful
codec closed in the run context, and the `check-sig` verification runs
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

The governing declarations admit one-time
classified codecs only, so every evidence a governing run verifies
consumes a position the site records. Governing runs carry no guard: the
run's evidence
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