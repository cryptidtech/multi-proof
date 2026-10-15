# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | :white_check_mark: |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

The `multi-proof` crate gives the statement objects of the multiproof
protocol: the statement container, its attribute table and proof roles, the
scheme-suite registry, the codec allowlists, the statement transcripts, and
the prover and verifier entry points over the implemented proof-system
families. The `multi-transcript` companion crate gives the sponge duplex of
the derived challenges, and the `multi-mpcith` companion crate gives the
MPC-in-the-head proof engine of the KEM families. This document describes
the security properties of the workspace.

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

The `MAX_ATTRIBUTES` and `MAX_DECODED_SIZE` caps bound every wire decode
of untrusted input. The relay guest performs only a fail-fast header scan
that re-checks the attribute count against the 256 bound; the full-cap
decode and enforcement are host-verifier work, so these constants remain
the effective bound on the container bytes that flow through the relay
path. No lift of these caps is planned in this release: lifting the
relay-path cap contract waits for relay productization.

## Verifier-Derived Challenges

The prover API accepts no prover challenge. Prover and verifier replay one
absorb history over one `Multitranscript` object, and the verifier derives
the `sign-message` challenge over that history.

The transcript binds the proof-free statement. The two statement absorbs of
the transcript exclude the proof-data attribute, so a prover can sign the
challenge its verifier derives. The proof bytes bind at verification
through the canonical re-encode rule: the verifier decodes the proof
payload, re-encodes it, and rejects a mismatch.

## Canonicalization Defenses

The container and the proof families reject non-canonical forms:

- Varuint attribute values decode canonically and totally. A non-canonical
  encoding rejects.
- Duplicate attribute ids reject. Unknown attribute ids reject.
- ECDSA proofs carry low-`s` signatures. The verifier bounds `s` below the
  group order and checks the exact `r || s` length. The prover normalizes
  high-`s` values.
- Ed25519 verification is strict. The dependency `multi-key` 2.3 rejects a
  non-canonical `R`, a non-canonical `S`, and small-order keys.
- XEdDSA proofs carry point rules on the published key: a non-canonical
  `u`, an off-curve point, a small-order point, and a mixed-order point
  reject before any signature check.

The `multi-key` dependency floor of `2.3` supplies the strict Ed25519
rules above and the strict XEdDSA signature-component verification that
the XEdDSA proof family builds on. The dependency resolves to the
published crates.io release of `multi-key` 2.3.0. The root manifest
carries no `[patch]` section, and no sibling checkout drives resolution.

## Freshness Split of Duty

The freshness digest is a blake3 digest over a caller-supplied
`PositionContext`: the log genesis, the previous and lipmaa entries, the
sequence number, the entry and protocol versions, and the subject bytes.
The caller supplies the position values. `multi-proof` defines the
derivation and checks the statement freshness attribute against it at
verification. A mismatch rejects with `FreshnessMismatch`. A later
provenance-log round binds those position values to committed log data.
These crates do not prove the position itself.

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

## The Relay Component and Its Pins

The canonical `all-your-base` relay under `components/` holds no
cryptography. The guest decodes only the statement header to check the
key-publication proof role, appends the published path and key to the
verification transcript, and delegates every cryptographic check to the
`pop` host imports. The host supplies the publication record values, so the
relay cannot substitute them.

The relay bytes are committed to the repository and hash-pinned. The build
script computes the blake3-256 and SHA2-256 digests of the committed bytes
into build constants. `src/component.rs` exports the committed bytes, both
companion digests, and the active pin: blake3-256 by default and SHA2-256
under the `fips` feature. The committed companion digests carry no secret
inputs. A KAT test pins their hex values. `make check` rebuilds the
component and byte-compares it against the committed bytes, so byte drift
fails the build.

A verifying host re-proves the active pin over the bytes before it
instantiates the component. The instantiating store carries its own host
state: the harness store carries no `SignStateGuard`, so the
component-mediated path accepts only stateless proofs there, and a caller
that needs a stateful proof wires the guard through its own host state.

The guest returns the host's verification verdict as is: the `verify-pop`
host import is a passthrough, and the relay adds no independent re-check.
The host is the trusted verifier of the integration, and a disputed
relayed verification has no independent replica to appeal to inside the
relay path.

Three hardening caps of the relay path live only in the test harness of
`tests/component.rs` today: the label cap (`LABEL_CAP`, 128), the
script-absorb cap (`SCRIPT_ABSORB_CAP`, 1 MiB), and the script-challenge
cap (`SCRIPT_CHALLENGE_CAP`, 1 KiB). Relay productization lifts them into
a shared contract the guest can enforce, together with a deliberate
decision on guest-side verdict echo, a second capped verification.

## The `fips` Feature

The `fips` feature changes two algorithm selections, and the selections
must ship together:

- The active relay pin hash switches from blake3 to the SHA2-256
  companion value. The `fips` selections take both of their hash codecs
  (SHA2-256 for the pin, SHAKE256 for the sponge) from the
  `SAFE_FIPS_CODECS` list of `multi-hash`, and tests pin both
  memberships.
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

The three crates are std-only native code. No wasm host implementation
ships. The relay guest is a `no_std` wasm component with no cryptography,
and the component test harness runs it under a native host through
`wasmtime` in tests only.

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
provenance-log round. No persistence API exists in this release.

## Memory Safety

- No unsafe code. The manifests deny `unsafe_code` at compile time.
- Secrets never enter `Multiproof` values or logs. A statement carries
  public evidence: signatures over derived challenges, public keys, and
  position digests.
- `Multiproof` equality is not constant time. Proofs carry no secret
  material, so timing leakage over the comparison exposes nothing secret.
  Use `PartialEq` directly.