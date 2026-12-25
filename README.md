[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)][CRYPTID]
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)][PROVENANCE]
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)][MULTIFORMATS]
![](https://github.com/cryptidtech/multi-proof/actions/workflows/rust.yml/badge.svg)

# Multi-Proof

A Rust implementation of the multiformats `Multiproof` container: a generic, self-describing proof object that carries stack-machine transcripts. The crate is **`multi-proof`**. Depend on it as `multi-proof = "0.10"` in `Cargo.toml`. Import it as `multi_proof` in Rust. Depend on the member crates as `multi-transcript = "0.7"` and `multi-sponge = "0.8"`. Depend on `multi-mpcith` never: the engine crate is unsupported, and `crates/multi-mpcith/README.md` carries the notice and the open audit findings it lists. The member crates `multi-transcript`, `multi-sponge`, and `multi-mpcith` share this file, because their package manifests name it (`readme = "../../README.md"`).

## Table of Contents

- [Current Status](#current-status)
- [Introduction](#introduction)
- [Wire Format](#wire-format)
- [The Sealed VBARE Form](#the-sealed-vbare-form)
- [Public Values and References](#public-values-and-references)
- [The Instruction Set](#the-instruction-set)
- [Transcript Rules](#transcript-rules)
- [Language Properties](#language-properties)
- [Traits](#traits)
- [Check Results](#check-results)
- [Workspace](#workspace)
- [Cargo Features](#cargo-features)
- [Links](#links)

## Current Status

This document describes the 0.10.0 design of `multi-proof`. The 0.7.0
redesign of the container (container version 66, the two transcripts,
and the engine type parameter) carries over this release, and the 0.5.0
attribute table, the statement rules, the typed views, the suite
registry, the program policy, and the executor left the crate with the
0.6.0 release.

The 0.10.0 release is the security audit release, and no wire form
changes: the decode and builder paths enforce every count and every
length cap before untrusted input materializes, `Transcript::validate`
carries the instruction cap, the mock possession generator serves only
its own codec, and the multi-mpcith member is documented as unsupported
in `crates/multi-mpcith/README.md`. The security policy
(`SECURITY.md`) carries the full rule set, and the run semantics are
`crates/multi-transcript/SEMANTICS.md`.

The 0.9.0 release folds the workspace, and every wire form moves into the owner crate:

- the workspace covers four members, and the BARE wire crate and its unpublished test crate are gone: the schemas of the transcript sit in `crates/multi-transcript/schemas/vbare/`, and the schemas of the container sit in `crates/multi-proof/schemas/vbare/`, each owner crate compiling its own schema with one `build.rs`
- the `multiformats` feature (default) selects the multiformats wire, and a build compiles the container with no wire form, with one form, or with both
- the `vbare` feature selects the sealed VBARE form: the versioned BARE schemas of the owner crates, `Multiproof::seal()`, and `Multiproof::open()`
- the `serde` feature is separate from the form features, and in a serde build it takes exactly one wire form: `multiformats` or `vbare`, never both
- every engine selects the instructions its decoder accepts, and the engine type is not on the wire

The crate is the minimal generic core:

- the `Multiproof` container, its public values, and its verifier and prover transcripts
- the `Stack` of the stack machine
- the `Context` trait, which evaluates a transcript
- the `CryptoProvider` and `Verdict` traits, which supply the cryptographic operations

`provenance-log` is the host of the log-specific logic: that crate implements `Context` and `CryptoProvider`, and it owns the codec allowlists, the one-time key state, the winner ladder, and the position binding. Its 6.0.0 release requires `multi-proof` = "0.7" and rides the member paths of the pre-0.8 workspace layout, so it does not build against these crates until its update lands.

The 0.7.0 wire does not decode 0.6.0 bytes, and no compatibility path exists. The two wire forms of this release carry one container design, and the open of a sealed form equals the container it came from.

## Introduction

A `Multiproof` holds six parts:

1. the sigil
2. the purpose
3. the proof family
4. the ordered public values
5. the verifier transcript
6. the prover transcript

The purpose and the proof family are generic type parameters. The crate user supplies them, for example as enums. `provenance-log` uses the purposes `EventAuthorization` and `KeyPublication`, and the families `Signature` and `Mpcith`.

A transcript is a list of stack instructions. The container holds a verifier transcript and a prover transcript, and the two transcripts share one table of public values:

- A **verifier** transcript checks proof data. It holds at least one check. It pushes the proof data and the public keys onto the stack through references, then it runs the checks.
- A **prover** transcript generates proof data. It holds at least one generation instruction, and its run ends with 1 to `E::MAX_PROOF_VALUES` values, the proof data. The producer stores the proof data where its verifier can reach it, for example in the proofs map of a proposed log entry. A container for an object that needs no proof data holds an empty prover transcript.

A prover and its verifier repeat the same absorb and squeeze steps. Both derive the same challenge. The prover signs the challenge, and the verifier checks the signature over the challenge it derives itself.

The container carries no secret material. A transcript names a secret key only through a key handle, and the `CryptoProvider` resolves the handle.

## Wire Format

The wire production of a `Multiproof` is:

```text
<multiproof>   ::= 0xd04001 <varuint version = 66> <purpose> <family>
                   <varuint n values> <public value>*
                   <verifier transcript> <prover transcript>
<public value> ::= <varuint 0> <varbytes bytes> | <varuint 1> <varbytes reference>
<transcript>   ::= <varuint n instructions> (<varuint tag> [<varuint index> | <varuint minimum> <varuint signers>])*
```

1. The sigil is the `multiproof-evidence` multicodec `0xd04001`.
2. The container version is `66`. Version `65` and every other version reject with `UnknownContainerVersion`.
3. An empty verifier transcript does not decode. An empty prover transcript decodes; it marks an object that needs no proof data. Bytes after the prover transcript reject.
4. `<purpose>` and `<family>` are the `EncodeInto` output of the generic types.
5. The `push` instruction carries the immediate operand of a `ValueIndex`. The two threshold instructions, `check_threshold(k, n)` and `check_threshold_verify(k, n)`, carry the immediate operand pair of `k` and `n`, each one canonical varuint.
6. The encoding is canonical:
   - Every varuint is minimal.
   - Trailing bytes reject.
   - An unknown instruction tag rejects.
   - Every cap is checked at decode.
7. The retired container sigils reject with `RemovedSigil`. A 0.5.0 container carries the same sigil with version `64`, so it rejects with `UnknownContainerVersion`.

### The Sealed VBARE Form

The `vbare` feature gives the container a second wire form: the sealed message of the versioned BARE schemas under `schemas/vbare/` of the owner crates, `crates/multi-proof/schemas/vbare/multiproof/` for the container, and `crates/multi-transcript/schemas/vbare/transcript/` for the transcripts. The form replaces no part of the multiformats form.

1. The header is the schema version `1` of the envelope, as a little-endian `u16`. The form carries no container sigil and no container version: the schema is the version.
2. The purpose and the family are the sealed values of the consumer's types through the `VbareValue` trait; the consumer's own schema carries them.
3. The public values are one list, and each value rides its union member: tag `0` carries the value bytes and tag `1` carries the reference name, each under its length prefix. Value 0 is the varuint bytes of the hash codec, as in the multiformats form.
4. The two transcripts ride the transcript schema of `multi-transcript`: each transcript carries its instructions as one BARE union list, and each instruction rides the member its table tag names. An absent prover transcript is the empty list.
5. The framing rejects the truncated, trailing, non-shortest, above-64-bit, unknown-version, and unknown-union-tag inputs. `Multiproof::open()` runs the validation of the container parts on top: the caps, the value-0 rule, the push indexes, and the set of the engine.

The two forms are content-equal: a container decoded from the multiformats form seals to the same VBARE bytes, and the open of that seal equals the container.

The Rust type is:

```rust
pub struct Multiproof<P, F, E: Engine = FullSet> {
    purpose: P,
    family: F,
    public_values: Vec<PublicValue>,
    verifier_transcript: Transcript,
    prover_transcript: Transcript,
}
pub enum PublicValue { Bytes(Vec<u8>), Reference(Reference) }
```

The fields are private. `Builder` is the one constructor, and decode runs the same validation. A container whose verifier transcript breaks the verifier rules, or whose prover transcript breaks the prover rules, cannot exist. The bounds of `P` and `F` follow the wire build: the multiformats wire carries the canonical varuint form of the value through the `EncodeInto` and `TryDecodeFrom` impls and the serde forms, and the sealed VBARE wire carries the sealed bytes of the value through the `VbareValue` impl. A build with both wire forms adds the serde bounds to the one-form rule of the graph.

The engine type is not on the wire. `Multiproof<P, F>` without an engine argument means `Multiproof<P, F, FullSet>`. `Builder` and `EncodedMultiproof` carry the same engine parameter. The default engine is `FullSet`, the tooling engine: it accepts the full instruction table, its `MAX_PROOF_VALUES` is 16, and it has no interpreter. A tool that reads, writes, or moves containers uses it. `Multiproof::rebind` converts a container to another engine. The rebind fails when an instruction leaves the new engine's set, or when the prover transcript exceeds the new engine's maximum. A decoder rejects any container with an instruction outside its engine's set. `Multiproof` implements `Clone`, `Debug`, `PartialEq`, and `Eq` by hand, with no bound on `E`. Two containers with the same bytes and different engines encode to the same bytes and have the same content address.

The serialization follows the `multi-key` and `multi-sig` pattern:

- A human-readable serde serializer gets a struct of encoded strings with exactly the fields `purpose`, `family`, `public_values`, `verifier`, and `prover`. A round trip passes with and without a prover transcript.
- A binary serde serializer gets the canonical wire bytes.
- `EncodedMultiproof<P, F, E>` is `BaseEncoded<Multiproof<P, F, E>>`, the `multi-base` string form.

## Public Values and References

The public values are an ordered list. `push(i)` pushes the value at index `i`.

- A `Bytes` value pushes its bytes unchanged.
- A `Reference` value names a value that the `Context` holds. The `Context` resolves the name to bytes when the instruction runs. A name that does not resolve is an evaluation error.

Public value 0, the first value in the table, is the sigil of the transcript hash function: a canonical varuint that names a hash function with the `multihash` tag in the `multi-codec` table. `Builder::hash(sigil)` sets it, and the default is SHA2-512, the `0x13` sigil. The SHA2-256 sigil in value 0 still decodes, and each engine decides its acceptance. A container with no public value 0, or a value 0 that is not a known multihash sigil, does not decode. The content address is the digest of the canonical bytes.

A `Reference` is validated UTF-8 with a 256-byte cap. The crate gives a reference no meaning. Each `Context` implementation defines its name space.

The `provenance-log` `Context` implementations define these names, for example:

| Name | Value |
|------|-------|
| `/keys/primary`, and any plain name-path | the committed value at the name-path |
| `/version`, `/vlad`, `/prev`, `/lipmaa`, `/seqno` | the reserved files that hold the fields of the proposed entry |
| `/ops`, `/locks`, `/proofs` | the reserved folders that hold the ops (`/ops/<index>`), the locks (`/locks/<address>`), and the proof data of the proposed entry |
| `/proofs/entry` | the entry-authorization proof data |
| `/entry` | the serialized proposed entry, except `/proofs/entry` |
| `/ctx/vlad/multisig`, `/ctx/container` | the inner Multisig of the VLAD, and the bytes of the executing container (genesis validation) |
| `/ctx/proposed/<path>`, `/ctx/entry/body` | the proposed value at the path, and the proposed entry without its proofs map (key-publication validation) |
| `key`, `proof` | `/ctx/proposed<context path>` and `/proofs<context path>` |
| a folder path | a varuint count, then each child path as varbytes: `/ops` in entry order, the other folders in ascending byte order |

A plain name-path resolves against the committed state. An entry therefore cannot replace the key that authorizes it. A name under `/ctx` is not a name-path: one `Context` implementation binds it, and no op can create a node there.

In `provenance-log`, each name-path is a node with a kind (folder or file), a value for a file, and a lock binding. The lock binding is the 64-byte content address of a Multiproof. The reserved nodes map the fields of the entry, and no op can change them. The one exception is the reserved file `/entry`: a lock-only update changes the entry-authorization lock that it binds. That lock checks the single proof at `/proofs/entry`, and the proof covers the whole entry. A key-publication lock runs only for an op that publishes a key. It absorbs `/ctx/entry/body`, because `/entry` contains the key-publication proof itself.

## The Instruction Set

The instruction set is defined in `multi-transcript`. An instruction takes its operands from the stack. In each stack effect, the top of the stack is on the right. A verifier pushes the proof data first, so the proof data is always the deepest operand of a check.

| Instruction | Stack effect | Allowed in |
|---------|--------------|------------|
| `push(i)` | `-- v` | both |
| `pop` | `v --` | both |
| `dup` | `v -- v v` | both |
| `over` | `a b -- a b a` | both |
| `swap` | `a b -- b a` | both |
| `absorb` | `label data --` | both |
| `squeeze` | `label -- challenge` | both |
| `hash` | `data codec -- digest` | both |
| `sign` | `challenge key-handle -- signature` | prover |
| `encapsulate` | `plaintext public-key -- sealed` | prover |
| `check_decapsulate[_verify]` | `sealed expected key-handle -- result` | verifier |
| `check_combined_signature[_verify]` | `signature expected-msg public-key -- result` | verifier |
| `check_detached_signature[_verify]` | `signature msg public-key -- result` | verifier |
| `check_preimage[_verify]` | `preimage digest -- result` | verifier |
| `check_mpcith[_verify]` | `proof seed public-key circuit-steps -- result` | verifier |
| `check_eq_verify` | `a b --` | verifier |
| `check_ne_verify` | `a b --` | verifier |
| `check_range_verify` | `value low high --` | verifier |
| `check_prefix_verify` | `list prefix --` | verifier |
| `check_in_set_verify` | `value set --` | verifier |
| `check_member_verify` | `member group --` | verifier |
| `check_threshold(k, n)` | `message sig_1 key_1 ... sig_n key_n -- result` | verifier |
| `check_threshold_verify(k, n)` | same, result form dropped | verifier |
| `check_group_threshold_verify` | `signatures message group key-name minimum --` | verifier |
| `prove_possession` | `challenge key-handle -- proof` | prover |
| `check_possession_verify` | `message proof public-key --` | verifier |

Notes on the instructions:

1. `absorb` and `squeeze` drive one `multi-sponge` digest transcript for each run. The `Context` sets the transcript domain.
2. `codec` is canonical varuint bytes.
3. `sign` and `prove_possession` accept only a value that `squeeze` produced in the same run. A prover transcript therefore cannot make the producer sign arbitrary bytes.
4. `sign` and `check_decapsulate` name a key through a key handle. No secret enters the stack.
5. Each check of tags 10 to 19 has a plain form and a verify form. `check_threshold(k, n)` of tag 26 is the one plain form below tag 20, and its verify form is `check_threshold_verify(k, n)`. The equality, difference, range, prefix, set, membership, and possession checks exist as verify forms only. The [Check Results](#check-results) section gives the semantics of the plain and verify forms.
6. In the KEM flow, a prover runs `encapsulate` to the verifier's public key. The verifier runs `check_decapsulate` with its own key handle.
7. `check_threshold(k, n)` checks each of the `n` signature and key pairs that carries a signature; an absent signature is an empty byte string and does not verify. Two equal keys among the `n` keys fail the run with an error. A minimum of `k` verified signatures passes the check. The immediate operands are `k` and `n` with `1 <= k <= n <= 32`.
8. `check_member_verify`, `check_group_threshold_verify`, and `check_possession_verify` ask the `Context` provider: the membership source states who is in a group and which keys a member holds, and the possession generator proves and checks a proof of possession. The provider holds the generators that it accepts, a proof names the generator that made it, and a generator the provider does not accept fails the check.

## Transcript Rules

The transcript rules:

- A verifier transcript holds at least one check instruction. An empty verifier transcript does not decode.
- A prover transcript holds at least one generation instruction, `sign`, `encapsulate`, or `prove_possession`.
- A prover transcript ends with 1 to `E::MAX_PROOF_VALUES` values on the stack, and those values are the proof data.
- An empty prover transcript is valid, and it is for an object that needs no proof data.
- The instructions can occur in any order.

The static stack-shape check:

- Each transcript starts from an empty stack.
- Decode rejects a transcript that underflows from an empty stack.
- A plain check pushes one value whether it passes or fails, and a pass stops the run. The shape of the stack is therefore known at decode time.

The caps:

| Item | Cap |
|------|-----|
| instructions in a transcript | 256 |
| public values | 256 |
| bytes in one value | 1 MiB |
| bytes in one reference | 256 |
| stack depth | 256 |
| total decoded size | `MAX_DECODED_SIZE` |

The `Instruction` enum is `#[non_exhaustive]`. An unknown tag rejects at decode, an instruction outside the engine's set rejects at decode, and an interpreter fails closed on an instruction it does not know. `MAX_DECODED_SIZE` is checked before the decoder allocates, and the `Builder` checks it.

## Language Properties

The transcript language is not Turing complete:

- It has no jump, loop, call, or recursion. Each instruction runs at most once, in order.
- The only data-dependent control flow is the early stop of a passed plain check. This stop can only make a run shorter.
- A run executes at most 256 instructions, so every run halts. No gas or fuel metering is necessary.
- The stack shape after each instruction is known at decode time, so the static analysis is exact.

A verifier transcript is a bounded predicate over the stack, not a general program. A sequence of plain checks is an ordered disjunction: the first check that passes ends the run. A verify form is a conjunction term: its failure ends the run with an error.

Termination does not mean low cost. The worst-case cost of a run is bounded, and it is the sum of the maximum cost of each instruction. Instructions such as `check_mpcith`, and `hash` over large values, are the expensive terms.

## Traits

```rust
pub trait Context<E: Engine> {
    type Name; type Value; type Output; type Error;
    fn resolve(&self, name: &Self::Name) -> Option<Self::Value>;
    fn evaluate(&mut self) -> Result<Self::Output, Self::Error>;
}
pub trait Verdict { fn passed(&self) -> bool; }
pub trait CryptoProvider {
    type Check: Verdict;
    type Error: std::error::Error + 'static;
    // hash, sign, encapsulate, and one method for each check
}
```

- `Context<E>` is generic over the engine `E`. `resolve` maps a reference name to a value. `evaluate` runs the transcript instruction by instruction. It returns `Ok` when no instruction errors and no stack violation occurs.
- `CryptoProvider` supplies the hash, sign, encapsulate, and check operations. Its methods take byte slices. A method with more than three inputs takes an input struct. The provider resolves key handles to the secret keys it holds. Four calls take an opaque `context` byte string of 0 to 255 bytes that the engine selects: `check_detached_signature`, `sign`, `prove_possession`, and `check_possession`. A context above 255 bytes is a typed error.
- `Verdict` tells a `Context` whether a provider check passed.
- `Stack<V>` is the bounded stack of a run. It has `push`, `pop`, `dup`, `over`, `swap`, `peek`, and `len`. A pop on an empty stack returns `StackError::Underflow`. A push above the depth cap returns `StackError::Overflow`.

`multi-proof` does not depend on `multi-key`, `multi-sig`, `multi-hash`, `multi-sponge`, or `multi-mpcith`. A `Context` implementation brings those dependencies.

## Check Results

A check gets its result type from the `CryptoProvider`. The `Context` decides what the result does to the run. `provenance-log` is the reference implementation:

1. A failed plain check pushes `Failed`, increments the check count, and the run continues.
2. A passed plain check pushes `Success(CheckCount)`, and the run stops at once.
3. A failed verify form is an evaluation error.
4. A passed verify form pushes nothing, and the run continues.
5. A check count above 256 is an error.

A verifier run passes only when it stops with `Success`. The check count of the success orders competing proofs: a lower count wins. In `provenance-log`, the standing entry-authorization lock, bound to `/entry`, checks the recovery threshold key first and the primary key second. A threshold recovery proof therefore gets `Success(0)`, and a primary-key proof gets `Success(1)`. The recovery proof wins over an event that a stolen primary key authorized.

## Workspace

The workspace covers four crates:

| Crate | Responsibility |
|-------|----------------|
| `multi-proof` | the generic `Multiproof` container, its wire and serde forms, the `Stack`, and the `Context`, `CryptoProvider`, and `Verdict` traits. |
| `multi-transcript` | the `Instruction` set, the `Transcript` type, the `ValueIndex`, the prover and verifier transcript rules, the static stack-shape check, the wire, and serde. No evaluation. |
| `multi-sponge` | the `DigestTranscript` digest transcript and the `AnyTranscript` digest-function selection. No framing and no policy. |
| `multi-mpcith` | the KKW18 MPC-in-the-head engine, the GGM seed tree, the circuit trait, and the ML-KEM-768/1024 key-generation circuits. No framing and no policy. The cross-form tests of the two wire forms live with the owners of the forms. |

`multi-mpcith` is unsupported: the December 2026 audit carries open
findings against the crate, and no release of the crate fixes them.
`crates/multi-mpcith/README.md` carries the notice and the findings,
and the workspace ships the crate to no registry.

The sponge crate exposes `DigestTranscript<D>`: `new(domain)`, `absorb(label, data)`, and `squeeze(label)`. One squeeze returns one digest of 64 bytes. `AnyTranscript::from_codec(codec, domain)` builds the transcript over the hash function one `Codec` of the multi-codec table names: SHA2-512 (`Codec::Sha2512`) in every build, and SHA3-512 or BLAKE2b-512 (`Codec::Sha3512`, `Codec::Blake2B512`) when the build compiles them.

The engine crate binds every proof to the caller-supplied `fs_seed` and `statement_digest` inputs. Its engine caps limit the installed circuits, `CAP_GATES` = 1,048,576 among them.

Under the `pqc` feature, the engine digests double to 64 octets: the Fiat-Shamir digest, the Cv values and the fold root, the commitments, the seed-tree nodes, and the challenge expansion key all squeeze BLAKE3 over 64 octets through the `pqc` rule of `multi-hash`, while the default build keeps 32-octet digests. A multi-sponge transcript squeezes 64 challenge bytes in every build, so the sponge crate carries the `pqc` feature only as the profile marker with its pinned codec-list test. The two engine profiles do not interoperate. The proof framing is not self-describing: a verifier of one profile consumes the first half of a doubled digest field, desyncs at the first digest-sized field of a proof of the other, and rejects with the structured framing errors — `MalformedProof`, `OpeningMismatch`, or `ChallengeMismatch` — never a panic. A proof suite pins one profile across every engine it installs.

## Cargo Features

Three features of `multi-proof` select the serialization form. The `multiformats` feature (the default) selects the multiformats wire, the `vbare` feature selects the sealed VBARE form, and the `serde` feature is separate from the form features. In a build with the `serde` feature, the form rule of the graph takes exactly one wire form: enable `multiformats` or `vbare`, never both, and not neither. The `fips`, `compat`, and `mpcith` features live in `provenance-log`, which owns the provider that they configure.

| Crate | Feature | Default | Description |
|-------|---------|---------|-------------|
| `multi-proof` | `mock-possession` | no | the mock generator of the private-use `mock-kem-pop` codec only, for tests and development networks; a build with the feature on without debug assertions is a compile error, and the real ML-KEM public key codecs reject. |
| `multi-proof` | `multiformats` | yes | the multiformats wire of the container and the transcripts: the sigil frame, the value table, and the multibase string form. |
| `multi-proof` | `serde` | yes | the serde traits of the container. Takes exactly one wire form. |
| `multi-proof` | `vbare` | no | the sealed VBARE form: `Multiproof::seal()` and `Multiproof::open()`, with the schemas of the owner crates. |
| `multi-transcript` | `serde` | yes | serde serialization of `Instruction` and `Transcript`. Takes exactly one wire form. |
| `multi-transcript` | `multiformats` | yes | the multiformats wire of the transcripts. |
| `multi-transcript` | `vbare` | no | the sealed VBARE framing of the transcripts: `Transcript::seal()` and the `TryFrom` conversions. |
| `multi-sponge` | `sha3` | yes | the SHA3-512 function of `AnyTranscript`. |
| `multi-sponge` | `blake2` | yes | the BLAKE2b-512 function of `AnyTranscript`. |
| `multi-sponge` | `pqc` | no | the profile marker of the family: a test pins the 512-bit codec list of `AnyTranscript::from_codec`, and the transcript digests stay 64 bytes in every build. |
| `multi-mpcith` | `slow-tests` | no | the tests that take over 60 seconds in debug builds. The default `cargo test` run excludes them. |
| `multi-mpcith` | `serde` | no | forward-only: forwards the serde traits to `multi-codec` and `multi-hash`. |
| `multi-mpcith` | `multiformats` | no | forward-only: forwards the multiformats form to `multi-codec` and `multi-hash`. |
| `multi-mpcith` | `vbare` | no | forward-only: forwards the sealed VBARE form to `multi-codec` and `multi-hash`. |
| `multi-mpcith` | `pqc` | no | the digest profile of the engine: every engine digest squeezes BLAKE3 over 64 octets, and proofs do not interoperate across the profiles. |

The `serde` feature takes exactly one wire form. To use serde over the sealed VBARE form, turn off the default features — of the workspace crates AND of the family crates `multi-codec`, `multi-util`, and `multi-hash` — and enable `vbare`:

```toml
[dependencies]
multi-proof = { version = "0.10", default-features = false, features = ["std", "serde", "vbare"] }
```

The form features of every workspace crate forward to the same features of the family crates, so the graph unifies on one wire form.

`multi-mpcith` serializes nothing and carries no form module of its own: its `std`, `serde`, `multiformats`, and `vbare` features are forward-only to `multi-codec` and `multi-hash`. Selecting a form through `multi-mpcith` unifies the form of the family graph behind the engine crate.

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
[MULTIKEY]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multi-key.md
[MULTISIG]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multi-sig.md
