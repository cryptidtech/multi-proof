[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)][CRYPTID]
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)][PROVENANCE]
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)][MULTIFORMATS]
![](https://github.com/cryptidtech/multi-proof/actions/workflows/rust.yml/badge.svg)

# Multi-Proof

A Rust implementation of the multiformats multiproof container and the statement protocol for proofs of possession. The crate is **`multi-proof`**. Depend on it as `multi-proof = "0.2"` in `Cargo.toml` after its release, or as a path dependency meanwhile. Import it as `multi_proof` in Rust, for example `use multi_proof::Builder;`. The member crates `multi-transcript` and `multi-mpcith` share this file, because their package manifests name it (`readme = "../README.md"`).

## Table of Contents

- [Current Status](#current-status)
- [Introduction](#introduction)
- [Wire Format](#wire-format)
- [Attribute IDs](#attribute-ids)
- [Proof Roles](#proof-roles)
- [The Scheme-Suite Registry](#the-scheme-suite-registry)
- [Views on the Multiproof](#views-on-the-multiproof)
- [Creating Views](#creating-views)
- [Builder API](#builder-api)
- [Creating and Verifying PoPs](#creating-and-verifying-pops)
- [Site-Local Codecs](#site-local-codecs)
- [The Canonical Relay Component](#the-canonical-relay-component)
- [Workspace](#workspace)
- [Cargo Features](#cargo-features)
- [Links](#links)

## Current Status

This implementation supports the complete statement protocol surface: the `Multiproof` container, the attribute table, the proof roles, the scheme-suite registry, the codec allowlists, the typed views, the builder, and the statement prover and verifier.

The active proof families are:

- **Post-quantum signatures** — 33 registered suites. Per-suite proof cap 256 KiB (256 × 1024 bytes). Both protocol roles authorized in every build.
- **Classic signatures** — 6 registered suites. Per-suite proof cap 4 KiB. Both protocol roles require the `compat` feature: without it, key publication reports `NonPqKeyPublication` and authorization reports `NonPqAuthorization` before any proof work.
- **XEdDSA over X25519** — the suite `xeddsa-x25519-v1`. Per-suite proof cap 4 KiB. Key publication only.

ML-KEM is gate-pending. The suites `ml-kem-768-vg-v1` and `ml-kem-1024-vg-v1` stay registered with the `GatePending` status. Gate G1 measured the ML-KEM key-generation circuits and failed. The circuits do not fit the engine cap, and their framed proofs exceed the proof caps. Creation and verification of these suites fail closed with `UnsupportedSuite` until a future gate passes. See [The MPC-in-the-Head KEM Family](#the-mpc-in-the-head-kem-family).

FrodoKEM, sntrup, and the X25519 hybrid KEM suites carry the same `GatePending` status. Publication support for them stays deferred. Each family exists only as registered registry rows in this version. Classic McEliece has no registry rows at all: the scope decision removes the scheme from the statement protocol, and no gate plans it.

The complete registry table with caps and statuses is in [The Scheme-Suite Registry](#the-scheme-suite-registry).

## Introduction

Multiproofs are the evidence objects a key publishing system attaches to publication entries. A `Multiproof` carries a proof-system codec, a comment, and an ordered attribute table. The attributes hold the statement facts: the proof payload, the proof role, the published key, the subject, and the position-derived freshness digest.

A provenance log uses a multiproof as part of the evidence set for a publication entry. The protocol evidence proves possession of the published key at the committed position of the entry. The log scripts decide what the log accepts and what it publishes. The layering is fixed: verification is protocol machinery, and log scripts are policy. This crate owns the machinery. Sites express policy through the proof roles, the allowlists, and the relay component script.

The container carries public evidence only. No secret material enters a `Multiproof`.

## Wire Format

The wire production of a `Multiproof` is:

```text
<multiproof> ::= 0xd01330 <varuint proof-system codec> <varbytes comment>
                 <varuint num attributes> (<varuint attribute id> <varbytes attribute value>)+
```

The sigil `0xd01330` is the multicodec `Codec::Multiproof`, re-exported as the constant `SIGIL`. The proof-system codec names the proof family that produced the proof payload. `<varuint>` and `<varbytes>` are the `Varuint` and `Varbytes` primitives of `multi-util`. Attributes sort by id in the encoding, so the bytes are a canonical form of the content. The decoder accepts at most `MAX_ATTRIBUTES` (256) attributes and at most `MAX_DECODED_SIZE` (16 MiB) in total.

## Attribute IDs

Every attribute id, its value encoding, and its meaning:

| id | attribute | value encoding | meaning |
|----|-----------|----------------|---------|
| `0x00` | `AttrId::ProofData` | varbytes, capped per proof suite | proof payload bytes |
| `0x01` | `AttrId::ProofRole` | varuint role id | self-identifying role |
| `0x02` | `AttrId::RoleName` | varbytes UTF-8 | site-local role name |
| `0x03` | `AttrId::KeyAlgorithm` | varuint codec | key codec of the proven public key |
| `0x04` | `AttrId::PublicKey` | varbytes | canonical `Multikey` wire bytes |
| `0x05` | `AttrId::Subject` | varbytes | identity bytes |
| `0x06` | `AttrId::KeyPurpose` | varuint | 0 signing, 1 dh, 2 kem, 3 encryption |
| `0x07` | `AttrId::Context` | varbytes | application context, for example a publication path |
| `0x08` | `AttrId::Freshness` | 32 raw bytes | position-derived freshness |
| `0x09` | `AttrId::SchemeSuite` | varbytes ASCII | registry-registered suite string |
| `0x0A` | `AttrId::AlgorithmName` | varbytes UTF-8 | site-local proof-system name for `Codec::Identity` |
| `0x0B` | `AttrId::TranscriptMode` | varuint | 0 Keccak default, 1 Shake256 fips |

## Proof Roles

A statement names the role its proof plays through the `proof-role` attribute. The attribute carries the varuint of the role id.

| Role | Wire id | Mandatory attributes | Notes |
|------|---------|----------------------|-------|
| `ProofRole::Authorization` | 0 | freshness | the codec allowlist gates the proof-system codec |
| `ProofRole::KeyPublication` | 1 | key-algorithm, public-key, context, freshness | publishes a key in an application context |
| reserved | 2 to 4294967295 | — | every id in this range rejects with `ReservedRole` |
| `ProofRole::SiteLocal(id)` | 4294967296 and above | role-name | the role name is non-empty UTF-8 of at most `ROLE_NAME_MAX` (64) bytes |

The protocol roles are the two fixed ids. A site-local role identifies itself from `ROLE_SITE_LOCAL_BASE` (`1 << 32` = 4294967296) upward and carries its human-readable name in the `role-name` attribute. A protocol role forbids that attribute. Every statement also binds a scheme-suite string, or an algorithm name when the proof-system codec is `Codec::Identity`, and a transcript mode.

## The Scheme-Suite Registry

The registry `SCHEME_SUITES` holds 57 rows. Each row names the suite string, the key codec it publishes, the proof-system codec of its family, the authorized roles, the per-suite proof cap, and the activation status. The accessors are `suite_for_name`, `suite_for_key_codec`, and `suite_for_proof_codec`. The registry constrains the two protocol roles only. A site-local role does not consult it.

The fail-closed rule binds everything: statement validation and the prover resolve the suite through the registry first. An unknown suite and a `GatePending` suite report `UnsupportedSuite` before any proof work.

### Active suites

| Family | Suites | Cap | Roles |
|--------|--------|-----|-------|
| XMSS | `xmss-2-10-256-v1`, `xmss-2-16-256-v1`, `xmss-2-20-256-v1` | 256 KiB | all |
| ML-DSA | `ml-dsa-65-v1`, `ml-dsa-87-v1` | 256 KiB | all |
| SLH-DSA | `slh-dsa-sha2-128f-v1`, `slh-dsa-sha2-128s-v1`, `slh-dsa-sha2-192f-v1`, `slh-dsa-sha2-192s-v1`, `slh-dsa-sha2-256f-v1`, `slh-dsa-sha2-256s-v1`, `slh-dsa-shake-128f-v1`, `slh-dsa-shake-128s-v1`, `slh-dsa-shake-192f-v1`, `slh-dsa-shake-192s-v1`, `slh-dsa-shake-256f-v1`, `slh-dsa-shake-256s-v1` | 256 KiB | all |
| MAYO | `mayo-1-v1`, `mayo-3-v1`, `mayo-5-v1` | 256 KiB | all |
| FN-DSA | `fn-dsa-512-v1`, `fn-dsa-1024-v1` | 256 KiB | all |
| Lamport-Merkle | `lamport-merkle-sha3-512-v1`, `lamport-merkle-sha3-384-v1`, `lamport-merkle-sha3-256-v1`, `lamport-merkle-sha2-512-v1`, `lamport-merkle-sha2-384-v1`, `lamport-merkle-sha2-256-v1`, `lamport-merkle-blake2b-512-v1`, `lamport-merkle-blake2s-256-v1`, `lamport-merkle-blake3-256-v1`, `lamport-merkle-shake-128-v1`, `lamport-merkle-shake-256-v1` | 256 KiB | all |
| Classic signatures | `eddsa-msig-v1`, `es256k-msig-v1`, `es256-msig-v1`, `es384-msig-v1`, `es521-msig-v1`, `rs256-msig-v1` | 4 KiB | key publication and authorization under `compat` |
| XEdDSA | `xeddsa-x25519-v1` | 4 KiB | key publication only |

"all" means both protocol roles. The authorization role consults the build allowlist on top of the registry: `PQ_ONLY_SIGIL_CODECS` (33 post-quantum codecs) authorizes in every build, and `COMPAT_SIG_CODECS` (6 classic codecs) joins under the `compat` feature. `authorize_authorization_role(codec)` reports `NonPqAuthorization` for every codec outside the active list. The key-publication role consults `authorize_key_publication_role(codec)`: it admits the XEdDSA codec (`Codec::XeddsaMsig`, suite `xeddsa-x25519-v1`) and the post-quantum list in every build, admits the classic list only under the `compat` feature, and reports `NonPqKeyPublication` for every other codec.

### Gate-pending suites

| Family | Suites | Cap |
|--------|--------|-----|
| ML-KEM | `ml-kem-768-vg-v1`, `ml-kem-1024-vg-v1` | 2 MiB |
| FrodoKEM | `frodokem-640-aes-vg-v1`, `frodokem-640-shake-vg-v1`, `frodokem-976-aes-vg-v1`, `frodokem-976-shake-vg-v1`, `frodokem-1344-aes-vg-v1`, `frodokem-1344-shake-vg-v1` | 4 MiB |
| sntrup | `sntrup-761-vg-v1`, `sntrup-857-vg-v1`, `sntrup-953-vg-v1`, `sntrup-1013-vg-v1`, `sntrup-1277-vg-v1` | unset (`CAP_UNSET`) |
| X25519 hybrids | `x25519-sntrup761-vg-v1`, `x25519-mlkem768-vg-v1`, `x25519-frodokem640aes-vg-v1`, `x25519-frodokem640shake-vg-v1` | unset (`CAP_UNSET`) |

These rows publish their key codecs and carry no proof system in this version. `KEM_POP_CODECS` holds their 17 KEM public-key codecs. The caps of the sntrup and hybrid rows remain unset until their gates decide them (`CAP_UNSET` = 0).

## Views on the Multiproof

Views are abstract interfaces over the attributes and statement facts of a `Multiproof`. The crate carries three view traits:

- `AttrView` reads the statement facts: the proof role, the key algorithm, the scheme suite, the subject, the key purpose, the context, the freshness digest, raw attribute values, and the attribute count.
- `DataView` reads the proof payload and returns the public key decoded from its canonical `Multikey` wire form.
- `StatementView` mutates a statement into a new `Multiproof`. Every method returns a new container with the single change, and the result revalidates against the complete statement rules. The mutation is evidence-neutral: the original proof does not speak for the mutated container until a prover signs it again.

Built-in implementations serve the codecs of `PROOF_CODECS` (40 proof-system codecs: the 33 post-quantum signature codecs, the six classic codecs, and the XEdDSA codec). Every other codec dispatches to the caller factories registered for its kind.

## Creating Views

The type-state builder `ViewBuilder<'mp, K: ViewKind>` creates the views. The kind selectors `.attr()`, `.data()`, and `.statement()` select the view kind. The built view borrows its `Multiproof`, so keep the container alive while the view is in use:

```rust
use multi_codec::Codec;
use multi_proof::{Builder, ProofRole, ViewBuilder};
use multi_transcript::TranscriptMode;

let mp = Builder::new(Codec::MlDsa65Msig)
    .with_proof_data(b"proof payload")
    .with_proof_role(0)
    .with_freshness(&[0u8; 32])
    .with_subject(b"subject identity")
    .with_context(b"/published/path")
    .with_scheme_suite("ml-dsa-65-v1")
    .with_transcript_mode(TranscriptMode::ACTIVE)
    .try_build()
    .unwrap();

let attrs = ViewBuilder::new(&mp).attr().build().unwrap();
assert_eq!(attrs.role().unwrap(), ProofRole::Authorization);
assert_eq!(attrs.subject().unwrap(), b"subject identity");
assert_eq!(attrs.context().unwrap(), b"/published/path");
```

Built-in dispatch wins over factories. A codec outside `PROOF_CODECS` consults the caller factories registered through `with_local_codec`. See [Site-Local Codecs](#site-local-codecs) for the factory contract.

## Builder API

`Builder::new(codec)` returns a consuming builder for a proof-system codec. Each typed setter maps one attribute:

| Setter | Wire target |
|--------|-------------|
| `with_comment` | the container comment |
| `with_proof_data` | `AttrId::ProofData` |
| `with_proof_role` | `AttrId::ProofRole` |
| `with_role_name` | `AttrId::RoleName` |
| `with_key_algorithm` | `AttrId::KeyAlgorithm` |
| `with_public_key` | `AttrId::PublicKey` |
| `with_subject` | `AttrId::Subject` |
| `with_key_purpose` | `AttrId::KeyPurpose` |
| `with_context` | `AttrId::Context` |
| `with_freshness` | `AttrId::Freshness` |
| `with_scheme_suite` | `AttrId::SchemeSuite` |
| `with_algorithm_name` | `AttrId::AlgorithmName` |
| `with_transcript_mode` | `AttrId::TranscriptMode` |
| `with_attribute` | any id, the generic form for site-local facts |
| `with_base_encoding` | the string encoding of `try_build_encoded` |

`try_build()` validates the statement rules and returns the `Multiproof`. `try_build_encoded()` additionally encodes into an `EncodedMultiproof` string. Setting an id twice keeps the last value. Decode from wire bytes rejects duplicate ids.

```rust
use multi_codec::Codec;
use multi_proof::Builder;
use multi_transcript::TranscriptMode;

let mp = Builder::new(Codec::MlDsa65Msig)
    .with_comment("example")
    .with_proof_data(&[0u8; 64])
    .with_proof_role(0)
    .with_freshness(&[0u8; 32])
    .with_scheme_suite("ml-dsa-65-v1")
    .with_transcript_mode(TranscriptMode::ACTIVE)
    .try_build()
    .unwrap();

let bytes: Vec<u8> = mp.clone().into();
let decoded = multi_proof::Multiproof::try_from(bytes.as_ref()).unwrap();
assert_eq!(mp, decoded);
```

## Creating and Verifying PoPs

A proof of possession (PoP) is a statement whose proof payload demonstrates that the caller holds the secret key of the statement's public key. The prover carries three entry points:

- `create_key_publication_pop(secret_key, suite, context, position)` builds a key-publication statement.
- `create_authorization_pop(secret_key, suite, position)` builds an authorization statement.
- `create_site_local_pop(statement, factory)` builds a statement of a site-local proof system. See [Site-Local Codecs](#site-local-codecs).

Every entry point returns `CreatedPop { proof, advanced_key }`. The flow runs in a fixed order. The scheme-suite resolution fails closed first. The authorization role consults the build allowlist next. Key derivation, freshness derivation, and the signature follow. The prover derives the `sign-message` challenge from a placeholder statement. The placeholder carries a one-byte proof payload. A proof payload never enters the absorb history, so the placeholder and the final statement derive one identical challenge. The final statement rebuilds around the signature and re-runs the full statement validation, so a constructed proof is valid by construction.

The verifier carries two matching entry points: `verify_key_publication_pop(mp, position, guard)` and `verify_authorization_pop(mp, position, guard)`. The `guard` argument is `Option<&mut SignStateGuard>`. Both entry points validate the statement rules first, check the freshness attribute against the caller position, derive the challenge, and apply the proof rules of the statement family.

### The Position Context

The caller supplies the position values of the freshness derivation through `PositionContext`:

| Field | Meaning |
|-------|---------|
| `log_genesis_cid` | the CID of the genesis entry of the log |
| `prev_cid` | the CID of the predecessor entry |
| `seqno` | the entry sequence number |
| `lipmaa_cid` | the CID of the lipmaa link, or the null CID |
| `entry_version` | the entry version |
| `protocol_version` | the protocol version |
| `subject` | the identity bytes of the log's subject |

`derive_freshness()` computes the blake3 digest over the domain `b"wacc-pop-freshness-v1"` and the length-framed field values. `check_freshness(mp, ctx)` requires the statement's freshness attribute to equal the derived digest. The derivation reads the position as supplied. A genesis entry has no
genesis CID and no predecessor CID, and a non-lipmaa position carries no
lipmaa link, so callers supply `Cid::null()` for those fields. The `fips`
feature does not change this digest. The examples below reuse this helper:

```rust
use multi_codec::Codec;
use multi_hash::Builder as MultihashBuilder;
use multi_proof::freshness::PositionContext;
use multi_trait::Null as _;

fn fixed_cid(data: &[u8]) -> multi_cid::Cid {
    let mut builder = MultihashBuilder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    let hash = builder.try_build().unwrap();
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::Multiproof)
        .with_hash(&hash)
        .try_build()
        .unwrap()
}

fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"genesis entry"),
        prev_cid: fixed_cid(b"previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"log subject".to_vec(),
    }
}
```

### The Post-Quantum Signature Family

The 33 registered post-quantum suites sign the `sign-message` challenge that the statement transcript derives. Each suite caps a proof at 256 KiB and authorizes both protocol roles. This example round-trips the `ml-dsa-65-v1` suite through both roles:

```rust
use multi_key::Builder as MultikeyBuilder;
use multi_proof::{SignStateGuard, create_authorization_pop, create_key_publication_pop};
use multi_proof::{verify_authorization_pop, verify_key_publication_pop};

let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
    .with_key_bytes(&[0x07u8; 32])
    .try_build()
    .unwrap();

// an authorization statement
let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position()).unwrap();
verify_authorization_pop(&pop.proof, &position(), None).unwrap();
assert!(pop.advanced_key.is_none());

// a key-publication statement for the same key
let publication =
    create_key_publication_pop(&secret, "ml-dsa-65-v1", b"published/path", &position())
        .unwrap();
let mut guard = SignStateGuard::new();
verify_key_publication_pop(&publication.proof, &position(), Some(&mut guard)).unwrap();
```

### Stateful Keys and the Guard

The XMSS and Lamport-Merkle codecs consume one leaf per signature. The prover returns the successor key state in `CreatedPop::advanced_key`. The caller must persist the advanced key before the next signature with the same key. The verifier tracks consumed leaf indexes per public-key material through `SignStateGuard::new()`. Its rules reject a leaf the guard already recorded (`StatefulLeafReuse`), a leaf below the highest recorded index (`StatefulLeafRegression`), and a stateful statement that arrives without a guard (`StatefulKeyUnguarded`). A failed verification rolls its recorded entry back:

```rust
use multi_key::Builder as MultikeyBuilder;
use multi_proof::{Error, MultiproofError, SignStateGuard, create_key_publication_pop};
use multi_proof::verify_key_publication_pop;

let mut rng = rand::rng();
let secret = MultikeyBuilder::new_from_random_bytes(
    Codec::LamportMerkleBlake3256Priv,
    &mut rng,
)
.unwrap()
.try_build()
.unwrap();

let context = b"published/path";
let pop = create_key_publication_pop(
    &secret,
    "lamport-merkle-blake3-256-v1",
    context,
    &position(),
)
.unwrap();

// a stateful prover returns the advanced key. Persist it before the
// next signature with the same key.
let _advanced = pop.advanced_key.expect("a stateful prover advances its key");

// a stateful statement verifies only through a guard
let mut guard = SignStateGuard::new();
verify_key_publication_pop(&pop.proof, &position(), Some(&mut guard)).unwrap();

// an unguarded stateful verification fails closed
let err = verify_key_publication_pop(&pop.proof, &position(), None).unwrap_err();
assert!(matches!(
    err,
    Error::Multiproof(MultiproofError::StatefulKeyUnguarded(_))
));
```

### Classic Signatures under `compat`

The six classic suites hold both protocol roles behind the `compat` feature. Without the feature, the prover and the verifier report `NonPqKeyPublication` for key publication and `NonPqAuthorization` for authorization before any proof work. The example below shows the authorization flow the feature enables:

```rust
use multi_key::Builder as MultikeyBuilder;
use multi_proof::{create_authorization_pop, verify_authorization_pop};

let secret = MultikeyBuilder::new(Codec::Ed25519Priv)
    .with_key_bytes(&[0x42u8; 32])
    .try_build()
    .unwrap();

let pop = create_authorization_pop(&secret, "eddsa-msig-v1", &position()).unwrap();
verify_authorization_pop(&pop.proof, &position(), None).unwrap();
```

### The XEdDSA Family

The suite `xeddsa-x25519-v1` publishes an X25519 key and carries the XEdDSA proof codec. Its cap is 4 KiB, and it authorizes key publication only. The verifier absorbs two specialization steps into the statement transcript after the fourteen protocol steps, so the transcript binds the published key in its Montgomery and Edwards forms. This example publishes the RFC 7748 Alice key:

```rust
// the fixed RFC 7748 Alice private key
const ALICE_SEED: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];

use multi_key::Builder as MultikeyBuilder;
use multi_proof::{create_key_publication_pop, verify_key_publication_pop};

let secret = MultikeyBuilder::new(Codec::X25519Priv)
    .with_key_bytes(&ALICE_SEED)
    .try_build()
    .unwrap();

let pop = create_key_publication_pop(&secret, "xeddsa-x25519-v1", b"published/path", &position())
    .unwrap();
assert!(pop.advanced_key.is_none());
verify_key_publication_pop(&pop.proof, &position(), None).unwrap();
```

### The MPC-in-the-Head KEM Family

The `multi-mpcith` crate hosts the KKW18 MPC-in-the-head engine for key-generation proofs. The engine proves a Boolean circuit relation. A prover supplies the witness bits and the statement bits. The constructor `Kkw18::new(params, circuit, fs_seed, statement_digest)` requires two external Fiat-Shamir binding inputs: the 32-byte FS seed and the 32-byte statement digest. `prove(witness_bits, statement_bits)` returns the proof bytes, and `verify(proof_bytes, statement_bits)` checks them under the same binding inputs.

The two ML-KEM suites of this family are gate-pending today. Creation and verification of `ml-kem-768-vg-v1` and `ml-kem-1024-vg-v1` fail closed with `UnsupportedSuite` until a future gate passes. The reason is the circuit size. Gate G1 measured the FIPS 203 `ML-KEM.KeyGen_internal` circuits over the 64-byte seed witness:

| Suite | Total gates | Engine cap `CAP_GATES` |
|-------|------------:|-----------------------:|
| ML-KEM-768 | 80,258,276 | 1,048,576 |
| ML-KEM-1024 | 133,813,224 | 1,048,576 |

The shape validation of the engine refuses both circuits at installation with `InvalidCircuit`, before any proof work runs. The framed proofs need roughly 146 MiB for ML-KEM-768 and 246 MiB for ML-KEM-1024 at minimum. The 16 MiB family proof cap and the 2 MiB suite cap reject those sizes. The slow known-answer tests pin the gate counts, so the numbers move before any code change hides them. The decision changes only when a proof framework fits this circuit size under the caps, and a future gate re-measures it.

This example shows the fail-closed behavior a caller sees today:

```rust
use multi_key::Builder as MultikeyBuilder;
use multi_proof::multi_mpcith::{CAP_GATES, GateStats, MlKemSuite, circuit_gate_stats};
use multi_proof::{Error, MultiproofError, create_key_publication_pop};

// the measured circuit size of the ML-KEM-768 key-generation relation
let GateStats { total_gates, .. } = circuit_gate_stats(MlKemSuite::MlKem768);
assert!(u64::from(CAP_GATES) < total_gates);

// a gate-pending suite fails closed at the registry, before any proof
// work: creation and verification report UnsupportedSuite
let secret = MultikeyBuilder::new(Codec::Mlkem768Priv)
    .with_key_bytes(&[0x07u8; 64])
    .try_build()
    .unwrap();
let err = create_key_publication_pop(
    &secret,
    "ml-kem-768-vg-v1",
    b"published/path",
    &position(),
)
.expect_err("a gate-pending suite fails closed");
assert!(matches!(
    err,
    Error::Multiproof(MultiproofError::UnsupportedSuite(_))
));
```

## Site-Local Codecs

A site-local proof system stores `Codec::Identity` as its proof-system codec and names itself through the `algorithm-name` attribute, as the custom-protocol keys of `multi-key` do. A site-local proof role adds the `role-name` attribute. See [Proof Roles](#proof-roles).

`create_site_local_pop` builds a site-local statement. The caller supplies the statement facts through `SiteLocalInputs` and a factory. The factory receives the placeholder statement and the 32-byte `sign-message` challenge, produces the proof payload, and acts as the proof-system view of that system:

```rust
use multi_codec::Codec;
use multi_proof::{ProofRole, SiteLocalInputs, create_site_local_pop};
use multi_util::CodecInfo as _;

let pop = create_site_local_pop(
    SiteLocalInputs {
        role: ProofRole::SiteLocal(1u64 << 32),
        role_name: Some("published-attestation"),
        comment: Some("example"),
        key_algorithm: None,
        public_key: None,
        subject: Some(b"subject identity"),
        key_purpose: None,
        context: None,
        freshness: Some([0u8; 32]),
        algorithm_name: "example-proof-v1",
    },
    |_statement, challenge| {
        // a real site-local proof system signs the challenge with its
        // own scheme. The payload binds as the proof-data attribute
        Ok(challenge.to_vec())
    },
)
.unwrap();

assert_eq!(pop.proof.codec(), Codec::Identity);
assert!(pop.advanced_key.is_none());
```

The built-in verifiers reject the identity codec closed with `UnsupportedProofCodec`. A site-local statement verifies through the caller's own registered local-codec views, not through `verify_authorization_pop` and `verify_key_publication_pop`.

The view layer dispatches site-local systems through caller factories. The factory shape is `for<'a> Fn(&'a Multiproof) -> Result<Box<dyn Trait + 'a>, Error>`, bound to the lifetime of the viewed container:

```rust
use multi_codec::Codec;
use multi_proof::{
    AttrId, AttrView, Builder, Error, MultiproofError, ProofRole, ROLE_SITE_LOCAL_BASE, ViewBuilder,
};
use multi_transcript::TranscriptMode;

let mp = Builder::new(Codec::Identity)
    .with_proof_data(b"site-local proof payload")
    .with_proof_role(ROLE_SITE_LOCAL_BASE)
    .with_role_name("example")
    .with_algorithm_name("example-protocol")
    .with_transcript_mode(TranscriptMode::ACTIVE)
    .try_build()
    .unwrap();

struct SiteLocalAttr {
    algorithm_name: Vec<u8>,
}

impl AttrView for SiteLocalAttr {
    fn role(&self) -> Result<ProofRole, Error> {
        Ok(ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE))
    }

    fn key_algorithm(&self) -> Result<Codec, Error> {
        Err(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm).into())
    }

    fn scheme_suite(&self) -> Result<String, Error> {
        Err(MultiproofError::MissingAttribute(AttrId::SchemeSuite).into())
    }

    fn subject(&self) -> Result<&[u8], Error> {
        Ok(&self.algorithm_name)
    }

    fn key_purpose(&self) -> Result<u8, Error> {
        Err(MultiproofError::MissingAttribute(AttrId::KeyPurpose).into())
    }

    fn context(&self) -> Result<&[u8], Error> {
        Err(MultiproofError::MissingAttribute(AttrId::Context).into())
    }

    fn freshness(&self) -> Result<&[u8], Error> {
        Err(MultiproofError::MissingAttribute(AttrId::Freshness).into())
    }

    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], Error> {
        if attr == AttrId::AlgorithmName {
            Ok(&self.algorithm_name)
        } else {
            Err(MultiproofError::MissingAttribute(attr).into())
        }
    }

    fn attribute_count(&self) -> usize {
        1
    }
}

let view = ViewBuilder::new(&mp)
    .attr()
    .with_local_codec(Codec::Identity, |mp| {
        let algorithm_name = mp
            .attributes
            .get(&AttrId::AlgorithmName)
            .ok_or(MultiproofError::MissingAttribute(AttrId::AlgorithmName))?;
        Ok(Box::new(SiteLocalAttr {
            algorithm_name: algorithm_name.to_vec(),
        }))
    })
    .build()
    .unwrap();

assert_eq!(view.role().unwrap(), ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE));
assert_eq!(view.subject().unwrap(), b"example-protocol");
```

Several site-local protocols share the `Codec::Identity` codec. The protocol of a container is the `algorithm-name` attribute, not the codec. A factory reads that attribute from the passed-in `Multiproof` and branches on it. Built-in dispatch consults a factory only when it reports `UnsupportedProofCodec` for the container's codec, so a factory never overrides a built-in view. A repeat `with_local_codec` call for the same kind and codec replaces the earlier factory, and factory errors propagate unchanged.

## The Canonical Relay Component

The relay component packages the key-publishing script a provenance log runs at publication. The guest source lives in `components/all-your-base/`, a cargo project outside the workspace membership. It builds a no_std cdylib for the `wasm32-wasip2` target. The committed bytes at `components/all-your-base.wasm` are content: a byte change takes a crate release and a pass of `make check`. `make check` rebuilds the guest and byte-compares the rebuilt component against the committed bytes.

The build script pins two digests of the committed bytes in the crate: `ALL_YOUR_BASE_BLAKE3` (blake3-256) and `ALL_YOUR_BASE_SHA2_256` (SHA2-256). The constant `ALL_YOUR_BASE_WASM` is the committed bytes, and the active pin `ALL_YOUR_BASE_HASH` selects blake3 in the default build and SHA2-256 under the `fips` feature. Both companion constants remain available in every configuration. A verifying implementation computes the digest of the bytes it is about to instantiate and compares against `ALL_YOUR_BASE_HASH` before instantiation, so a component the verifier does not publish cannot enter its verification path.

The WIT package `cryptid:multiproof@1.0.0` defines the interface `pop` and the world `all-your-base-script` in `wit/pop.wit`. The guest imports the host services of `pop`: `verify-pop`, `transcript-append`, `transcript-challenge`, `decode-multiproof`, `pq-only-codecs`, `kem-pop-codecs`, and `scheme-suite-registry`. The world exports `all-your-base(published-key, published-path, multiproof)`. The guest carries no cryptography. It self-identifies a container header as a key-publication multiproof and delegates the verification to the host.

## Workspace

The workspace covers three crates and one excluded guest package:

| Crate | Responsibility |
|-------|----------------|
| `multi-proof` | the `Multiproof` container, the attribute table, the proof roles, the scheme-suite registry, the allowlists, the views, the builder, the statement transcript, the statement prover and verifier, and the relay component constants. The framing and the policy machinery live here. |
| `multi-transcript` | the `Multitranscript` absorb-challenge transcript, the `TranscriptMode` sponge modes, and the checkpoints. No framing and no policy. |
| `multi-mpcith` | the KKW18 MPC-in-the-head engine, the GGM seed tree, the circuit trait, and the ML-KEM-768/1024 key-generation circuits. No framing and no policy. |
| `all-your-base` | the canonical relay guest at `components/all-your-base`. Excluded from workspace membership. Builds for `wasm32-wasip2`. |

The transcript crate exposes `Multitranscript::new(domain: &[u8])`, `append_label(&mut self, label, data)`, `challenge_bytes(&mut self, label, &mut out)`, and `checkpoint(&mut self, codec) -> Multihash`. `TranscriptMode::Keccak` is the mode id 0 and `TranscriptMode::Shake256` the mode id 1. `TranscriptMode::ACTIVE` names the mode of the running build: Keccak-f1600 by default, SHAKE256 under `fips`.

The engine crate binds every proof to the caller-supplied `fs_seed` and `statement_digest` inputs. Its engine caps limit the installed circuits, `CAP_GATES` = 1,048,576 among them.

## Cargo Features

| Feature | Default | Description |
|---------|---------|-------------|
| `serde` | yes | serde serialization. Human-readable formats use named fields, and binary formats use the canonical wire bytes. |
| `mpcith` | yes | the MPC-in-the-head proof engine through `multi-mpcith`. |
| `fips` | no | the SHA2-256 relay pin hash and the SHAKE256 transcript duplex replace the blake3 and Keccak-f1600 defaults. Challenge and checkpoint values differ between modes, so a proof verifies only in the mode it was built in. |
| `compat` | no | the six classic signature codecs join the authorization and key-publication allowlists beside the post-quantum default set. Enabling the feature on any crate in the build authorizes the classic codecs build-wide (Cargo feature unification), so the switch is a deployment decision. |
| `slow-tests` | no | the tests that take over 60 seconds in debug builds. The default `cargo test` run excludes them. |

## Links

- [Cryptid Technologies][CRYPTID]
- [Provenance Specifications][PROVENANCE]
- [Multiformats][MULTIFORMATS]
- [Multicodec][MULTICODEC]
- [Multikey Specification][MULTIKEY]
- [Multisig Specification][MULTISIG]

[CRYPTID]: https://cryptid.tech
[PROVENANCE]: https://github.com/cryptidtech/provenance-specifications/
[MULTIFORMATS]: https://github.com/multiformats/multiformats
[MULTICODEC]: https://github.com/multiformats/multicodec
[MULTIKEY]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multikey.md
[MULTISIG]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multisig.md