// SPDX-License-Identifier: Apache-2.0

//! The conformance vectors of the run semantics.
//!
//! The crate executes nothing: it carries the instruction wire, the role
//! rules, the caps, and the static shape check. The conformance module
//! adds pure data: each [`Vector`] is the data of one run case that pins
//! the run semantics, so every interpreter of the stack instruction set
//! proves the case by producing the outcome the vector scripts. Each
//! vector names its case, and [`vectors`] returns every case in one
//! order with unique names.
//!
//! A vector carries the public value table the `push` immediates index,
//! the reference bindings the run resolves names through, the scripted
//! results of the checks, the scripted results of the membership
//! lookups, the scripted member keys, the scripted results of the
//! possession checks, and the scripted outputs of the generation
//! instructions. The vectors use only the two permitted reference names
//! `"/conformance/value-0"` and `"/conformance/absent"`, and
//! `/conformance/absent` is referenced and never bound. The scripts
//! consume lazily: a run that stops before an instruction consumes
//! nothing from its script.

use crate::instruction::{Instruction, ThresholdMinimum, ThresholdSigners, ValueIndex};
use crate::role::TranscriptRole;

/// One conformance case: the data of one run and the outcome the run
/// must produce.
///
/// A harness of an interpreter binds [`Vector::bindings`], builds the
/// transcript from [`Vector::role`] and [`Vector::instructions`], builds
/// the public value table from [`Vector::values`], runs the transcript
/// with a provider that returns the entries of [`Vector::checks`] and
/// [`Vector::generation`] in instruction order, and compares the outcome
/// with the entry [`Vector::expected`] holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Vector {
    /// The name of the case the vector covers. Each vector names its
    /// case and each name is unique across [`vectors`].
    pub name: &'static str,
    /// The role of the transcript.
    pub role: TranscriptRole,
    /// The public value table. A `push` instruction with immediate `i`
    /// pushes `values[i]`.
    pub values: Vec<VectorValue>,
    /// The instructions in run order.
    pub instructions: Vec<Instruction>,
    /// The reference bindings of the run. The harness binds each name to
    /// its byte string.
    pub bindings: Vec<Binding>,
    /// The scripted result of each check instruction, consumed in
    /// instruction order. The script is consumed as the run reaches each
    /// check; a run that stops before a check consumes nothing from it.
    /// A [`ScriptedCheck::ProviderError`] entry makes the provider call
    /// fail. A threshold check of tags 26 and 27 consumes one entry per
    /// non-absent signature slot, in slot order, and a group-threshold
    /// check consumes one entry per pair of its pair list, in pair
    /// order.
    pub checks: Vec<ScriptedCheck>,
    /// The scripted result of each membership lookup, consumed in
    /// instruction order. A `check_member_verify` consumes one entry, and
    /// a `check_group_threshold_verify` consumes one entry per pair of
    /// its pair list, in pair order. An `Unavailable` membership result
    /// makes the membership source unable to answer.
    pub memberships: Vec<ScriptedMembership>,
    /// The scripted key table of the run: each entry gives the public
    /// keys of one member under one key name. A key lookup with no entry
    /// for its member and name finds no keys.
    pub keys: Vec<MemberKeys>,
    /// The scripted result of each possession check, consumed in
    /// instruction order. The script is consumed as the run reaches each
    /// possession check; a run that stops before one consumes nothing
    /// from it. A `ProviderError` possession result makes the provider
    /// call fail.
    pub possessions: Vec<ScriptedPossession>,
    /// The scripted byte-string output of each generation instruction in
    /// instruction order (`sign`, `encapsulate`, `prove_possession`). The
    /// script is consumed as the run reaches each call.
    pub generation: Vec<Vec<u8>>,
    /// The outcome the run must produce.
    pub expected: ExpectedOutcome,
}

/// One binding of a reference name to one byte string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Binding {
    /// The reference name.
    pub name: String,
    /// The bytes the name binds to.
    pub bytes: Vec<u8>,
}

/// One entry of the public value table of a vector.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VectorValue {
    /// Literal bytes of the public value.
    Bytes(Vec<u8>),
    /// The public value is a reference: the run resolves the name
    /// through the reference bindings. A name with no binding stops the
    /// run with the unresolved-reference error.
    Reference(String),
}

/// One scripted result of one check instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptedCheck {
    /// The check passes.
    Pass,
    /// The check fails.
    Fail,
    /// The provider call fails with a provider error.
    ProviderError,
}

/// One scripted result of one membership lookup of the membership
/// source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptedMembership {
    /// The source states the member is in the group.
    Member,
    /// The source states the member is not in the group.
    NotMember,
    /// The source cannot answer the lookup.
    Unavailable,
}

/// The public keys of one member under one key name.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberKeys {
    /// The member of the entry.
    pub member: Vec<u8>,
    /// The key name of the entry.
    pub name: Vec<u8>,
    /// The public keys the entry holds under the name.
    pub keys: Vec<Vec<u8>>,
}

/// One scripted result of one possession check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptedPossession {
    /// The possession proof verifies under its generator.
    Verified,
    /// The possession proof does not verify under its generator.
    Invalid,
    /// The provider call fails with a provider error.
    ProviderError,
}

/// One kind of the runtime error a run stops with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A verify form failed.
    VerifyFailed,
    /// A `push` resolved a reference the bindings do not name.
    UnresolvedReference,
    /// An operand of a run needs bytes and the value holds a check
    /// result.
    OperandNotBytes,
    /// The `sign` challenge operand is not a challenge value.
    OperandNotChallenge,
    /// The length operand of `squeeze` does not decode as one canonical
    /// varuint.
    InvalidSqueezeLength,
    /// The length operand of `squeeze` exceeds the squeeze cap.
    SqueezeTooLarge,
    /// The codec operand of `hash` does not decode as one canonical
    /// varuint.
    InvalidCodec,
    /// An operand the run reads in a canonical form is not in that form:
    /// a canonical varuint, a canonical list, a canonical ascending set,
    /// a canonical pair list inside its cap, or a canonical sigil.
    InvalidOperand,
    /// Two slots of one threshold check carry the same key.
    DuplicateKey,
    /// A run reaches the stack cap or an empty stack through a runtime
    /// path.
    StackViolation,
    /// A plain check makes the count pass the cap of 256.
    CheckCountCap,
    /// A provider call failed.
    Provider,
    /// A prover run reached a pass, so it has no plain proof data.
    ProofData,
    /// A prover run ends without exactly one value.
    ProofShape,
    /// The run of one run object ran a second time.
    AlreadyRun,
    /// A `push` immediate names a public value the table does not hold.
    PublicValueIndex,
    /// An instruction tag the interpreter does not know.
    UnknownInstruction,
}

/// The outcome the run of one vector must produce.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpectedOutcome {
    /// The run stops on the first passing plain check with its check
    /// count. The count is the number of plain checks that failed before
    /// the pass.
    Pass {
        /// The check count: the number of plain checks that failed
        /// before the pass.
        count: u32,
    },
    /// The verifier run reaches its end without a pass.
    NoPass,
    /// The run stops with an error of this kind.
    Error {
        /// The kind of the runtime error.
        kind: ErrorKind,
    },
    /// The prover run ends with exactly one byte string value.
    Proof(Vec<u8>),
    /// The transcript rejects before any run, with an error whose
    /// [`crate::Error::kind`] string is this value.
    Reject {
        /// The `kind()` string of the decode-time rejection.
        kind: &'static str,
    },
}

/// The one-octet byte-string public value.
fn single(octet: u8) -> VectorValue {
    VectorValue::Bytes(vec![octet])
}

/// The byte string of one canonical minimal-length varuint.
fn varu(value: u64) -> Vec<u8> {
    use multi_trait::EncodeInto;
    value.encode_into()
}

/// The byte string of one canonical list: the item count as one
/// varuint, then each item as one length-prefixed byte string.
fn list_bytes(items: &[&[u8]]) -> Vec<u8> {
    let mut bytes = varu(items.len() as u64);
    for item in items {
        bytes.extend(varu(item.len() as u64));
        bytes.extend_from_slice(item);
    }
    bytes
}

/// The canonical list value of the items.
fn list(items: &[&[u8]]) -> VectorValue {
    VectorValue::Bytes(list_bytes(items))
}

/// The canonical list value of one list of single-octet items.
fn octet_list(octets: &[u8]) -> VectorValue {
    let items: Vec<&[u8]> = octets.iter().map(core::slice::from_ref).collect();
    list(&items)
}

/// The group-threshold pair-list value of the pairs: the pair count as
/// one varuint, then each pair as one length-prefixed member and one
/// length-prefixed canonical list of its signatures. The list of each
/// pair carries one signature per item.
fn pair_list(pairs: &[(&[u8], &[u8])]) -> VectorValue {
    let mut bytes = varu(pairs.len() as u64);
    for (member, signatures) in pairs {
        bytes.extend(varu(member.len() as u64));
        bytes.extend_from_slice(member);
        bytes.extend(varu(signatures.len() as u64));
        bytes.extend_from_slice(signatures);
    }
    VectorValue::Bytes(bytes)
}

/// The canonical-list byte string of one list of single-octet
/// signatures.
fn sig_list(signatures: &[u8]) -> Vec<u8> {
    let items: Vec<&[u8]> = signatures.iter().map(core::slice::from_ref).collect();
    list_bytes(&items)
}

/// The oversized pair list of the cap case: 33 pairs, each member one
/// ascending octet with one signature byte.
fn oversized_pair_list() -> VectorValue {
    let mut bytes = varu(33);
    for member in 1u8..=33 {
        bytes.extend(varu(1));
        bytes.push(member);
        let list = sig_list(&[0x5a]);
        bytes.extend(varu(list.len() as u64));
        bytes.extend_from_slice(&list);
    }
    VectorValue::Bytes(bytes)
}

/// The threshold operand pair of the vectors. Every pair the vectors
/// build satisfies the rule `1 <= k <= n <= 32`, so the constructor
/// accepts it.
fn threshold_pair(minimum: u64, signers: u64) -> (ThresholdMinimum, ThresholdSigners) {
    ThresholdMinimum::pair(minimum, signers).expect("the vectors carry accepted threshold pairs")
}

/// The empty byte string of one absent signature slot.
fn absent() -> VectorValue {
    VectorValue::Bytes(Vec::new())
}

/// Every conformance vector, in the order below. Each name is unique.
#[must_use]
pub fn vectors() -> Vec<Vector> {
    // The shared octets of the vectors of the tags 20 to 30: the two
    // members, their signatures, and the three threshold operand pairs.
    let member_a = [0xaau8];
    let member_b = [0xbbu8];
    let sig_a = [0x5au8];
    let sig_b = [0x5cu8];
    let t11 = threshold_pair(1, 1);
    let t12 = threshold_pair(1, 2);
    let t22 = threshold_pair(2, 2);
    vec![
        Vector {
            name: "first-plain-check-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0x51), single(0x52), single(0x53)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckDetachedSignature,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        Vector {
            name: "second-plain-check-passes",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x51),
                single(0x52),
                single(0x53),
                single(0xa0),
                single(0xa1),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckDetachedSignature,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail, ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 1 },
        },
        Vector {
            name: "verify-form-passes-before-plain-check",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1), single(0xa2), single(0xa3)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimageVerify,
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass, ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        Vector {
            name: "verify-form-fails",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimageVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "no-plain-check-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0x51), single(0x52), single(0x53)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckDetachedSignature,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "verifier-with-only-verify-forms",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimageVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "sign-without-challenge",
            role: TranscriptRole::Prover,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Sign,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::OperandNotChallenge,
            },
        },
        Vector {
            name: "prover-ends-with-two-values",
            role: TranscriptRole::Prover,
            values: vec![single(0x71), single(0x72)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Sign,
                Instruction::Dup,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Reject {
                kind: "ProverEndDepth",
            },
        },
        Vector {
            name: "static-stack-underflow",
            role: TranscriptRole::Prover,
            values: Vec::new(),
            instructions: vec![Instruction::Pop],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Reject {
                kind: "StackUnderflow",
            },
        },
        Vector {
            name: "unresolved-reference",
            role: TranscriptRole::Verifier,
            values: vec![
                VectorValue::Reference(String::from("/conformance/absent")),
                single(0xa0),
                single(0xa1),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::UnresolvedReference,
            },
        },
        // The preimage sits under the digest: the second squeeze produces
        // the digest the check pops off the top.
        Vector {
            name: "two-squeezes",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x01),
                single(0x40),
                single(0x02),
                single(0x40),
                single(0xa0),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(4)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Squeeze,
                Instruction::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        Vector {
            name: "provider-error",
            role: TranscriptRole::Verifier,
            values: vec![single(0x51), single(0x52), single(0x53)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckDetachedSignature,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::ProviderError],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::Provider,
            },
        },
        Vector {
            name: "prover-signs-challenge",
            role: TranscriptRole::Prover,
            values: vec![
                single(0x71),
                single(0x40),
                single(0x72),
                single(0x40),
                single(0x73),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Absorb,
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(4)),
                Instruction::Sign,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: vec![vec![0x5a]],
            expected: ExpectedOutcome::Proof(vec![0x5a]),
        },
        Vector {
            name: "bound-reference-pushes",
            role: TranscriptRole::Verifier,
            values: vec![
                VectorValue::Reference(String::from("/conformance/value-0")),
                single(0xa0),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimage,
            ],
            bindings: vec![Binding {
                name: String::from("/conformance/value-0"),
                bytes: vec![0xb0],
            }],
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        // The tags 20 to 30: the operand checks of tags 20 to 24, the
        // membership check, the threshold and group-threshold checks,
        // and the possession pair.
        Vector {
            name: "check-eq-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa0)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckEqVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-eq-verify-fails",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckEqVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-ne-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckNeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-ne-verify-fails",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa0)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckNeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-range-verify-passes-at-low",
            role: TranscriptRole::Verifier,
            values: vec![single(0x05), single(0x05), single(0x09)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckRangeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-range-verify-passes-at-high",
            role: TranscriptRole::Verifier,
            values: vec![single(0x09), single(0x05), single(0x09)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckRangeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-range-verify-fails-below-low",
            role: TranscriptRole::Verifier,
            values: vec![single(0x04), single(0x05), single(0x09)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckRangeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-range-verify-fails-above-high",
            role: TranscriptRole::Verifier,
            values: vec![single(0x0a), single(0x05), single(0x09)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckRangeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-range-verify-noncanonical-value",
            role: TranscriptRole::Verifier,
            values: vec![
                VectorValue::Bytes(vec![0x80, 0x00]),
                single(0x05),
                single(0x09),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckRangeVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-prefix-verify-passes-equal-lists",
            role: TranscriptRole::Verifier,
            values: vec![list(&[&[0xa0u8], &[0xa1u8]]), list(&[&[0xa0u8], &[0xa1u8]])],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPrefixVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-prefix-verify-passes-longer-list",
            role: TranscriptRole::Verifier,
            values: vec![
                list(&[&[0xa0u8], &[0xa1u8], &[0xa2u8]]),
                list(&[&[0xa0u8], &[0xa1u8]]),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPrefixVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-prefix-verify-passes-empty-prefix",
            role: TranscriptRole::Verifier,
            values: vec![list(&[&[0xa0u8], &[0xa1u8]]), list(&[])],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPrefixVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-prefix-verify-fails-shorter-list",
            role: TranscriptRole::Verifier,
            values: vec![list(&[&[0xa0u8]]), list(&[&[0xa0u8], &[0xa1u8]])],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPrefixVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-prefix-verify-fails-differing-item",
            role: TranscriptRole::Verifier,
            values: vec![list(&[&[0xa0u8], &[0xa1u8]]), list(&[&[0xa0u8], &[0xa2u8]])],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPrefixVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-prefix-verify-noncanonical-operand",
            role: TranscriptRole::Verifier,
            values: vec![
                VectorValue::Bytes(vec![0x02, 0x01, 0xa0]),
                list(&[&[0xa0u8]]),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPrefixVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-in-set-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0x05), octet_list(&[0x05, 0x10])],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckInSetVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-in-set-verify-fails",
            role: TranscriptRole::Verifier,
            values: vec![single(0x07), octet_list(&[0x05, 0x10])],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckInSetVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-in-set-verify-unordered-set",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x05),
                VectorValue::Bytes(vec![0x02, 0x01, 0x10, 0x01, 0x05]),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckInSetVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-in-set-verify-duplicate-item",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x05),
                VectorValue::Bytes(vec![0x02, 0x01, 0x05, 0x01, 0x05]),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckInSetVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-member-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0xaa), single(0x01)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckMemberVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: vec![ScriptedMembership::Member],
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-member-verify-fails",
            role: TranscriptRole::Verifier,
            values: vec![single(0xaa), single(0x01)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckMemberVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: vec![ScriptedMembership::NotMember],
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "membership-source-unavailable",
            role: TranscriptRole::Verifier,
            values: vec![single(0xaa), single(0x01)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckMemberVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: vec![ScriptedMembership::Unavailable],
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::Provider,
            },
        },
        Vector {
            name: "check-threshold-plain-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0x91), single(0x5a), single(0x81)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckThreshold(t11.0, t11.1),
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        Vector {
            name: "check-threshold-plain-under-minimum",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                absent(),
                single(0x81),
                absent(),
                single(0x82),
                single(0xf0),
                single(0xf1),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckThreshold(t12.0, t12.1),
                Instruction::Push(ValueIndex::new(5)),
                Instruction::Push(ValueIndex::new(6)),
                Instruction::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 1 },
        },
        Vector {
            name: "check-threshold-plain-duplicate-keys",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                single(0x5a),
                single(0x81),
                single(0x5c),
                single(0x81),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckThreshold(t12.0, t12.1),
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::DuplicateKey,
            },
        },
        Vector {
            name: "check-threshold-plain-provider-error",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                single(0x5a),
                single(0x81),
                single(0x5c),
                single(0x82),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckThreshold(t22.0, t22.1),
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass, ScriptedCheck::ProviderError],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::Provider,
            },
        },
        Vector {
            name: "check-threshold-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                single(0x5a),
                single(0x81),
                single(0x5c),
                single(0x82),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckThresholdVerify(t22.0, t22.1),
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass, ScriptedCheck::Pass],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-threshold-verify-fails",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                absent(),
                single(0x81),
                single(0x5a),
                single(0x82),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckThresholdVerify(t22.0, t22.1),
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail],
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-group-threshold-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[
                    (&member_a, &sig_list(&sig_a)),
                    (&member_b, &sig_list(&sig_b)),
                ]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(2)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass, ScriptedCheck::Pass],
            memberships: vec![ScriptedMembership::Member, ScriptedMembership::Member],
            keys: vec![
                MemberKeys {
                    member: member_a.to_vec(),
                    name: vec![0x9b],
                    keys: vec![vec![0x81]],
                },
                MemberKeys {
                    member: member_b.to_vec(),
                    name: vec![0x9b],
                    keys: vec![vec![0x82]],
                },
            ],
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-group-threshold-verify-fails-minimum-unmet",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[(&member_a, &sig_list(&sig_a))]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(2)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            memberships: vec![ScriptedMembership::Member],
            keys: vec![MemberKeys {
                member: member_a.to_vec(),
                name: vec![0x9b],
                keys: vec![vec![0x81]],
            }],
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-group-threshold-verify-fails-nonmember",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[(&member_a, &sig_list(&sig_a))]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(1)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: vec![ScriptedMembership::NotMember],
            keys: vec![MemberKeys {
                member: member_a.to_vec(),
                name: vec![0x9b],
                keys: vec![vec![0x81]],
            }],
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-group-threshold-verify-fails-member-without-key",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[(&member_a, &sig_list(&sig_a))]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(1)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: vec![ScriptedMembership::Member],
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-group-threshold-verify-fails-signature",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[(&member_a, &sig_list(&sig_a))]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(1)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail],
            memberships: vec![ScriptedMembership::Member],
            keys: vec![MemberKeys {
                member: member_a.to_vec(),
                name: vec![0x9b],
                keys: vec![vec![0x81]],
            }],
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-group-threshold-verify-unordered-pairs",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[
                    (&member_b, &sig_list(&sig_b)),
                    (&member_a, &sig_list(&sig_a)),
                ]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(1)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-group-threshold-verify-duplicate-member",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[
                    (&member_a, &sig_list(&sig_a)),
                    (&member_a, &sig_list(&sig_a)),
                ]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(1)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-group-threshold-verify-too-many-pairs",
            role: TranscriptRole::Verifier,
            values: vec![
                oversized_pair_list(),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(varu(1)),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "check-group-threshold-verify-zero-minimum",
            role: TranscriptRole::Verifier,
            values: vec![
                pair_list(&[(&member_a, &sig_list(&sig_a))]),
                single(0x91),
                single(0x01),
                single(0x9b),
                VectorValue::Bytes(vec![0x00]),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckGroupThresholdVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
        Vector {
            name: "prove-possession-without-challenge",
            role: TranscriptRole::Prover,
            values: vec![single(0xa0), single(0x9b)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::ProvePossession,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::OperandNotChallenge,
            },
        },
        Vector {
            name: "prover-proves-possession",
            role: TranscriptRole::Prover,
            values: vec![single(0x99), single(0x01), single(0x9b)],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(2)),
                Instruction::ProvePossession,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: vec![vec![0x5b]],
            expected: ExpectedOutcome::Proof(vec![0x5b]),
        },
        Vector {
            name: "check-possession-verify-passes",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                VectorValue::Bytes(vec![0x01, 0x77]),
                single(0x81),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckPossessionVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: vec![ScriptedPossession::Verified],
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "check-possession-verify-fails",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                VectorValue::Bytes(vec![0x01, 0x77]),
                single(0x81),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckPossessionVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: vec![ScriptedPossession::Invalid],
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::VerifyFailed,
            },
        },
        Vector {
            name: "check-possession-verify-undecodable-sigil",
            role: TranscriptRole::Verifier,
            values: vec![
                single(0x91),
                VectorValue::Bytes(vec![0x80, 0x00]),
                single(0x81),
            ],
            instructions: vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckPossessionVerify,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            memberships: Vec::new(),
            keys: Vec::new(),
            possessions: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Error {
                kind: ErrorKind::InvalidOperand,
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::{ExpectedOutcome, Instruction, VectorValue, vectors};
    use crate::transcript::Transcript;

    /// every vector names its case once and the set holds fifty-six
    /// vectors
    #[test]
    fn test_vector_names_unique_and_count() {
        let list = vectors();
        assert_eq!(list.len(), 56);
        for (at, vector) in list.iter().enumerate() {
            for other in list.iter().skip(at + 1) {
                assert_ne!(vector.name, other.name);
            }
        }
    }

    /// every `push` immediate of every vector indexes its value table
    #[test]
    fn test_push_immediates_index_their_value_table() {
        for vector in vectors() {
            let count = u32::try_from(vector.values.len()).unwrap();
            for instruction in &vector.instructions {
                if let Instruction::Push(index) = *instruction {
                    assert!(
                        index.get() < count,
                        "vector {} pushes index {}",
                        vector.name,
                        index.get()
                    );
                }
            }
        }
    }

    /// every reference of every vector names a permitted name, and every
    /// reference but the unbound case has a binding
    #[test]
    fn test_reference_names_are_permitted_and_bound() {
        const PERMITTED: [&str; 2] = ["/conformance/value-0", "/conformance/absent"];
        for vector in vectors() {
            for value in &vector.values {
                if let VectorValue::Reference(name) = value {
                    assert!(PERMITTED.contains(&name.as_str()), "vector {}", vector.name);
                    if name.as_str() != "/conformance/absent" {
                        assert!(
                            vector.bindings.iter().any(|binding| binding.name == *name),
                            "vector {} carries no binding for {name}",
                            vector.name
                        );
                    }
                }
            }
            for binding in &vector.bindings {
                assert_eq!(
                    binding.name, "/conformance/value-0",
                    "vector {}",
                    vector.name
                );
            }
        }
    }

    /// each reject vector rejects at transcript construction with its
    /// exact `kind()` string
    #[test]
    fn test_reject_vectors_reject() {
        let mut rejects = 0usize;
        for vector in vectors() {
            let ExpectedOutcome::Reject { kind } = vector.expected else {
                continue;
            };
            rejects += 1;
            let err = Transcript::<Instruction>::new(vector.role, vector.instructions).unwrap_err();
            assert_eq!(err.kind(), kind, "vector {}", vector.name);
        }
        assert_eq!(rejects, 2);
    }

    /// every vector name is unique, and every case of the tags 20 to 30
    /// has at least one vector whose name carries its fragment, so the
    /// names audit the coverage
    #[test]
    fn test_vector_names_cover_the_tags_20_to_30() {
        let fragments = [
            "check-eq-verify-passes",
            "check-eq-verify-fails",
            "check-ne-verify-passes",
            "check-ne-verify-fails",
            "check-range-verify-passes-at-low",
            "check-range-verify-passes-at-high",
            "check-range-verify-fails-below-low",
            "check-range-verify-fails-above-high",
            "check-range-verify-noncanonical-value",
            "check-prefix-verify-passes",
            "check-prefix-verify-fails",
            "check-prefix-verify-noncanonical-operand",
            "check-in-set-verify-passes",
            "check-in-set-verify-fails",
            "check-in-set-verify-unordered-set",
            "check-in-set-verify-duplicate-item",
            "check-member-verify-passes",
            "check-member-verify-fails",
            "membership-source-unavailable",
            "check-threshold-plain-passes",
            "check-threshold-plain-under-minimum",
            "check-threshold-plain-duplicate-keys",
            "check-threshold-plain-provider-error",
            "check-threshold-verify-passes",
            "check-threshold-verify-fails",
            "check-group-threshold-verify-passes",
            "check-group-threshold-verify-fails-minimum-unmet",
            "check-group-threshold-verify-fails-nonmember",
            "check-group-threshold-verify-fails-member-without-key",
            "check-group-threshold-verify-fails-signature",
            "check-group-threshold-verify-unordered-pairs",
            "check-group-threshold-verify-duplicate-member",
            "check-group-threshold-verify-too-many-pairs",
            "check-group-threshold-verify-zero-minimum",
            "prove-possession-without-challenge",
            "prover-proves-possession",
            "check-possession-verify-passes",
            "check-possession-verify-fails",
            "check-possession-verify-undecodable-sigil",
        ];
        let list = vectors();
        for fragment in fragments {
            assert!(
                list.iter().any(|vector| vector.name.contains(fragment)),
                "no vector name carries the fragment {fragment}"
            );
        }
    }

    /// every non-reject vector builds a transcript under its role
    #[test]
    fn test_non_reject_vectors_construct() {
        for vector in vectors() {
            if matches!(vector.expected, ExpectedOutcome::Reject { .. }) {
                continue;
            }
            Transcript::<Instruction>::new(vector.role, vector.instructions)
                .unwrap_or_else(|err| panic!("vector {} must construct: {err:?}", vector.name));
        }
    }
}
