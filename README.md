[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)][CRYPTID]
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)][PROVENANCE]
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)][MULTIFORMATS]
![](https://github.com/cryptidtech/multi-proof/actions/workflows/rust.yml/badge.svg)

# Multi-Proof

A Rust implementation of the multiformats `Multiproof` container: a generic, self-describing proof object that carries a stack-machine transcript. The crate is **`multi-proof`**. Depend on it as `multi-proof = "0.6"` in `Cargo.toml`. Import it as `multi_proof` in Rust. The member crates `multi-transcript`, `multi-sponge`, and `multi-mpcith` share this file, because their package manifests name it (`readme = "../README.md"`).

## Table of Contents

- [Current Status](#current-status)
- [Introduction](#introduction)
- [Wire Format](#wire-format)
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

This document describes the 0.6.0 design of `multi-proof`. The 0.6.0 design replaces the 0.5.0 evidence container. The 0.5.0 attribute table, the statement rules, the typed views, the suite registry, the program policy, and the executor leave the crate.

The crate is the minimal generic core:

- the `Multiproof` container, its `Role`, its public values, and its transcript
- the `Stack` of the stack machine
- the `Context` trait, which evaluates a transcript
- the `CryptoProvider` and `Verdict` traits, which supply the cryptographic operations

Log-specific logic lives in `provenance-log`. That crate implements `Context` and `CryptoProvider`, and it owns the codec allowlists, the one-time key state, the winner ladder, and the position binding.

The 0.6.0 wire does not decode 0.5.0 bytes, and 0.5.0 code does not decode 0.6.0 bytes. No compatibility path exists.

## Introduction

A `Multiproof` holds six parts:

1. the sigil
2. the role
3. the purpose
4. the proof family
5. the ordered public values
6. exactly one transcript

The purpose and the proof family are generic type parameters. The crate user supplies them, for example as enums. `provenance-log` uses the purposes `EventAuthorization` and `KeyPublication`, and the families `Signature` and `Mpcith`.

A transcript is a list of stack instructions. The role sets what the transcript does:

- A **prover** transcript generates proof data. The run ends with exactly one value on the stack, and that value is the proof data. The producer stores the proof data where its verifier can reach it, for example in the proofs map of a proposed log entry.
- A **verifier** transcript checks proof data. It pushes the proof data and the public keys onto the stack through references, then it runs the checks.

A prover and its verifier repeat the same absorb and squeeze steps. Both derive the same challenge. The prover signs the challenge, and the verifier checks the signature over the challenge it derives itself.

The container carries no secret material. A transcript names a secret key only through a key handle, and the `CryptoProvider` resolves the handle.

## Wire Format

The wire production of a `Multiproof` is:

```text
<multiproof>   ::= 0xd04001 <varuint version = 65> <varuint role>
                   <purpose> <family>
                   <varuint n values> <public value>*
                   <transcript>
<public value> ::= <varuint 0> <varbytes bytes> | <varuint 1> <varbytes reference>
<transcript>   ::= <varuint n instructions> (<varuint tag> [<varuint index> | <varuint minimum> <varuint signers>])*
```

1. The sigil is the `multiproof-evidence` multicodec `0xd04001`.
2. The container version is `65`. Any other version rejects with `UnknownContainerVersion`.
3. The role ids are `Verifier = 0` and `Prover = 1`. Any other id rejects with `ReservedRole`.
4. `<purpose>` and `<family>` are the `EncodeInto` output of the generic types.
5. The `push` instruction carries the immediate operand of a `ValueIndex`. The two threshold instructions, `check_threshold(k, n)` and `check_threshold_verify(k, n)`, carry the immediate operand pair of `k` and `n`, each one canonical varuint.
6. The encoding is canonical:
   - Every varuint is minimal.
   - Trailing bytes reject.
   - An unknown instruction tag rejects.
   - Every cap is checked at decode.
7. The retired container sigils reject with `RemovedSigil`. A 0.5.0 container carries the same sigil with version `64`, so it rejects with `UnknownContainerVersion`.

The Rust type is:

```rust
pub struct Multiproof<P, F> {
    role: Role,
    purpose: P,
    family: F,
    public_values: Vec<PublicValue>,
    transcript: Transcript,
}
pub enum Role { Verifier, Prover }
pub enum PublicValue { Bytes(Vec<u8>), Reference(Reference) }
```

The fields are private. `Builder` is the one constructor, and decode runs the same validation. A container whose transcript does not fit its role cannot exist. `P` and `F` have the bounds `Clone + Debug + Eq + EncodeInto + for<'a> TryDecodeFrom<'a> + Serialize + DeserializeOwned`.

The serialization follows the `multi-key` and `multi-sig` pattern:

- A human-readable serde serializer gets a struct of encoded strings.
- A binary serde serializer gets the canonical wire bytes.
- `EncodedMultiproof<P, F>` is `BaseEncoded<Multiproof<P, F>>`, the `multi-base` string form.

## Public Values and References

The public values are an ordered list. `push(i)` pushes the value at index `i`.

- A `Bytes` value pushes its bytes unchanged.
- A `Reference` value names a value that the `Context` holds. The `Context` resolves the name to bytes when the instruction runs. A name that does not resolve is an evaluation error.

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

In `provenance-log`, each name-path is a node with a kind (folder or file), a value for a file, and a lock binding. The lock binding is the 64-byte content address of a verifier Multiproof. The reserved nodes map the fields of the entry, and no op can change them. The one exception is the reserved file `/entry`: a lock-only update changes the entry-authorization lock that it binds. That lock checks the single proof at `/proofs/entry`, and the proof covers the whole entry. A key-publication lock runs only for an op that publishes a key. It absorbs `/ctx/entry/body`, because `/entry` contains the key-publication proof itself.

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
| `squeeze` | `label len -- challenge` | both |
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

1. `absorb` and `squeeze` drive one `multi-sponge` sponge for each run. The `Context` sets the sponge domain.
2. `len` and `codec` are canonical varuint bytes. `len` is capped at 1024.
3. `sign` and `prove_possession` accept only a value that `squeeze` produced in the same run. A prover transcript therefore cannot make the producer sign arbitrary bytes.
4. `sign` and `check_decapsulate` name a key through a key handle. No secret enters the stack.
5. Each check of tags 10 to 19 has a plain form and a verify form. `check_threshold(k, n)` of tag 26 is the one plain form below tag 20, and its verify form is `check_threshold_verify(k, n)`. The equality, difference, range, prefix, set, membership, and possession checks exist as verify forms only. The [Check Results](#check-results) section gives the semantics of the plain and verify forms.
6. In the KEM flow, a prover runs `encapsulate` to the verifier's public key. The verifier runs `check_decapsulate` with its own key handle.
7. `check_threshold(k, n)` checks each of the `n` signature and key pairs that carries a signature; an absent signature is an empty byte string and does not verify. Two equal keys among the `n` keys fail the run with an error. A minimum of `k` verified signatures passes the check. The immediate operands are `k` and `n` with `1 <= k <= n <= 32`.
8. `check_member_verify`, `check_group_threshold_verify`, and `check_possession_verify` ask the `Context` provider: the membership source states who is in a group and which keys a member holds, and the possession generator proves and checks a proof of possession.

## Transcript Rules

The role rules:

- A prover transcript holds at least one generation instruction, `sign` or `encapsulate`.
- A verifier transcript holds at least one check instruction.
- The instructions can occur in any order.

The static stack-shape check:

- Both roles start from an empty stack.
- Decode rejects a transcript that underflows from an empty stack.
- A prover transcript must end with exactly one value on the stack.
- A plain check pushes one value whether it passes or fails, and a pass stops the run. The shape of the stack is therefore known at decode time.

The caps:

| Item | Cap |
|------|-----|
| instructions in a transcript | 256 |
| public values | 256 |
| bytes in one value | 1 MiB |
| bytes in one reference | 256 |
| stack depth | 256 |
| `squeeze` length | 1024 |

The `Instruction` enum is `#[non_exhaustive]`. An unknown tag rejects at decode, and an interpreter fails closed on an instruction it does not know.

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
pub trait Context<M, C> {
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

- `Context<M, C>` is generic over the concrete `Multiproof` type `M` and the provider type `C`. `resolve` maps a reference name to a value. `evaluate` runs the transcript instruction by instruction. It returns `Ok` when no instruction errors and no stack violation occurs.
- `CryptoProvider` supplies the hash, sign, encapsulate, and check operations. Its methods take byte slices. A method with more than three inputs takes an input struct. The provider resolves key handles to the secret keys it holds.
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
| `multi-transcript` | the `Instruction` set, the `Transcript` type, the `ValueIndex`, the role rules, the static stack-shape check, the wire, and serde. No evaluation. |
| `multi-sponge` | the `Multisponge` absorb-challenge sponge and the `SpongeMode` sponge modes. No framing and no policy. |
| `multi-mpcith` | the KKW18 MPC-in-the-head engine, the GGM seed tree, the circuit trait, and the ML-KEM-768/1024 key-generation circuits. No framing and no policy. |

The sponge crate exposes `Multisponge::new(domain: &[u8])`, `append_label(&mut self, label, data)`, and `challenge_bytes(&mut self, label, &mut out)`. `SpongeMode::Keccak` is the mode id 0 and `SpongeMode::Shake256` the mode id 1. `SpongeMode::ACTIVE` names the mode of the running build: Keccak-f1600 by default, SHAKE256 under `fips`.

The engine crate binds every proof to the caller-supplied `fs_seed` and `statement_digest` inputs. Its engine caps limit the installed circuits, `CAP_GATES` = 1,048,576 among them.

## Cargo Features

The `multi-proof` crate has no protocol features. The `fips`, `compat`, and `mpcith` features move to `provenance-log`, which owns the provider that they configure.

| Crate | Feature | Default | Description |
|-------|---------|---------|-------------|
| `multi-transcript` | `serde` | no | serde serialization of `Instruction` and `Transcript`. |
| `multi-sponge` | `fips` | no | the SHAKE256 duplex replaces the Keccak-f1600 default. Challenge values differ between modes, so a proof verifies only in the mode it was built in. |
| `multi-mpcith` | `slow-tests` | no | the tests that take over 60 seconds in debug builds. The default `cargo test` run excludes them. |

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
