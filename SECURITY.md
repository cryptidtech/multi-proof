# Security Policy

## Overview

The `multi-proof` crate gives the statement objects of the multiproof
protocol: the statement container, its attribute table and proof roles, the
scheme-suite registry, the codec allowlists, the statement transcriptions,
and the prover and verifier entry points over the implemented proof-system
families. The `multi-transcript` companion crate gives the sponge duplex of
the derived challenges, and the `multi-mpcith` companion crate gives the
MPC-in-the-head proof engine of the KEM families. This document describes
the security properties of the crate.

## Statement Validation

Every non-null container validates as a statement at decode. The decode and
verify paths fail closed in a fixed order:

- A statement without a proof payload rejects before any other rule.
- The proof role, its canonical varuint encoding, and the reserved wire ids
  validate before any role work. Ids inside the reserved range reject.
- The mandatory attribute set depends on the proof role: the
  key-publication role requires the key algorithm, the public key, the
  application context, and the freshness digest; the authorization role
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

The decode bounds reject work a crafted input can force: an attribute count
above `MAX_ATTRIBUTES` rejects before allocation, duplicate attributes
reject, and the consumed decode size enforces the `MAX_DECODED_SIZE` cap.

A statement verifier keeps a stateful signing key under a
`SignStateGuard`. A stateful codec fails closed with
`StatefulKeyUnguarded` when the caller carries no guard, and the guard
consumes the guard state before a statement accepts.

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
inputs; a KAT test pins their hex values. `make check` rebuilds the
component and byte-compares it against the committed bytes, so byte drift
fails the build.

A verifying host re-proves the active pin over the bytes before it
instantiates the component. The instantiating store carries its own host
state: the harness store carries no `SignStateGuard`, so the
component-mediated path accepts only stateless proofs there, and a caller
that needs a stateful proof wires the guard through its own host state.

## The `fips` feature

The `fips` feature changes two algorithm selections, and the selections
must ship together:

- The active relay pin hash selects SHA2-256 through
  `SAFE_FIPS_CODECS` instead of blake3.
- The transcript sponge is SHAKE256 instead of Keccak-f1600
  (`TranscriptMode::ACTIVE`).

The challenge and checkpoint values differ between the two modes, so a
proof verifies only in the transcript mode it was built in. A statement
whose transcript mode does not match the active mode of the verifier build
rejects at container validation.

Within the MPC-in-the-head engine, the engine commitments and the
Fiat-Shamir values stay blake3 by their domain tags under both feature
selections. The freshness digests and the statement transcriptions
continue to run through the selected sponge of each build.

## Reporting Vulnerabilities

Report security issues through the GitHub issue tracker. Report issues that
need private handling to the maintainers directly.