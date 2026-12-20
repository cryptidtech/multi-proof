// SPDX-License-Identifier: Apache-2.0

//! The conformance vectors of the run semantics.
//!
//! The crate executes nothing: it carries the instruction wire, the role
//! rules, the caps, and the static shape check. The conformance module
//! adds pure data: each [`Vector`] is the data of one run case that pins
//! the run semantics, so every interpreter of the stack command set
//! proves the case by producing the outcome the vector scripts. Each
//! vector names its case, and [`vectors`] returns every case in one
//! order with unique names.
//!
//! A vector carries the public value table the `push` immediates index,
//! the reference bindings the run resolves names through, the scripted
//! results of the checks, and the scripted outputs of the generation
//! instructions. The vectors use only the two permitted reference names
//! `"/conformance/value-0"` and `"/conformance/absent"`, and
//! `/conformance/absent` is referenced and never bound. The scripts
//! consume lazily: a run that stops before an instruction consumes
//! nothing from its script.

use crate::command::{Command, ValueIndex};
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
    pub instructions: Vec<Command>,
    /// The reference bindings of the run. The harness binds each name to
    /// its byte string.
    pub bindings: Vec<Binding>,
    /// The scripted result of each check instruction, consumed in
    /// instruction order. The script is consumed as the run reaches each
    /// check; a run that stops before a check consumes nothing from it.
    /// A [`ScriptedCheck::ProviderError`] entry makes the provider call
    /// fail.
    pub checks: Vec<ScriptedCheck>,
    /// The scripted byte-string output of each generation instruction in
    /// instruction order (`sign`, `encapsulate`). The script is consumed
    /// as the run reaches each call.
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

/// Every conformance vector, in the order below. Each name is unique.
#[must_use]
pub fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "first-plain-check-passes",
            role: TranscriptRole::Verifier,
            values: vec![single(0x51), single(0x52), single(0x53)],
            instructions: vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Push(ValueIndex::new(2)),
                Command::CheckDetachedSignature,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Push(ValueIndex::new(2)),
                Command::CheckDetachedSignature,
                Command::Push(ValueIndex::new(3)),
                Command::Push(ValueIndex::new(4)),
                Command::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail, ScriptedCheck::Pass],
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 1 },
        },
        Vector {
            name: "verify-form-passes-before-plain-check",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1), single(0xa2), single(0xa3)],
            instructions: vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::CheckPreimageVerify,
                Command::Push(ValueIndex::new(2)),
                Command::Push(ValueIndex::new(3)),
                Command::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass, ScriptedCheck::Pass],
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        Vector {
            name: "verify-form-fails",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::CheckPreimageVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail],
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Push(ValueIndex::new(2)),
                Command::CheckDetachedSignature,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Fail],
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "verifier-with-only-verify-forms",
            role: TranscriptRole::Verifier,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::CheckPreimageVerify,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            generation: Vec::new(),
            expected: ExpectedOutcome::NoPass,
        },
        Vector {
            name: "sign-without-challenge",
            role: TranscriptRole::Prover,
            values: vec![single(0xa0), single(0xa1)],
            instructions: vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Sign,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Sign,
                Command::Dup,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
            generation: Vec::new(),
            expected: ExpectedOutcome::Reject {
                kind: "ProverEndDepth",
            },
        },
        Vector {
            name: "static-stack-underflow",
            role: TranscriptRole::Prover,
            values: Vec::new(),
            instructions: vec![Command::Pop],
            bindings: Vec::new(),
            checks: Vec::new(),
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Push(ValueIndex::new(2)),
                Command::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Squeeze,
                Command::Push(ValueIndex::new(4)),
                Command::Push(ValueIndex::new(2)),
                Command::Push(ValueIndex::new(3)),
                Command::Squeeze,
                Command::CheckPreimage,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::Pass],
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
        Vector {
            name: "provider-error",
            role: TranscriptRole::Verifier,
            values: vec![single(0x51), single(0x52), single(0x53)],
            instructions: vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Push(ValueIndex::new(2)),
                Command::CheckDetachedSignature,
            ],
            bindings: Vec::new(),
            checks: vec![ScriptedCheck::ProviderError],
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Absorb,
                Command::Push(ValueIndex::new(2)),
                Command::Push(ValueIndex::new(3)),
                Command::Squeeze,
                Command::Push(ValueIndex::new(4)),
                Command::Sign,
            ],
            bindings: Vec::new(),
            checks: Vec::new(),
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
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::CheckPreimage,
            ],
            bindings: vec![Binding {
                name: String::from("/conformance/value-0"),
                bytes: vec![0xb0],
            }],
            checks: vec![ScriptedCheck::Pass],
            generation: Vec::new(),
            expected: ExpectedOutcome::Pass { count: 0 },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::{ExpectedOutcome, VectorValue, vectors};
    use crate::command::Command;
    use crate::transcript::Transcript;

    /// every vector names its case once and the set holds fourteen
    /// vectors
    #[test]
    fn test_vector_names_unique_and_count() {
        let list = vectors();
        assert_eq!(list.len(), 14);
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
            for instruction in &vector.instructions {
                if let Command::Push(index) = *instruction {
                    assert!(
                        index.get() < u32::try_from(vector.values.len()).unwrap_or(u32::MAX),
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
            let err = Transcript::new(vector.role, vector.instructions).unwrap_err();
            assert_eq!(err.kind(), kind, "vector {}", vector.name);
        }
        assert_eq!(rejects, 2);
    }

    /// every non-reject vector builds a transcript under its role
    #[test]
    fn test_non_reject_vectors_construct() {
        for vector in vectors() {
            if matches!(vector.expected, ExpectedOutcome::Reject { .. }) {
                continue;
            }
            Transcript::new(vector.role, vector.instructions)
                .unwrap_or_else(|err| panic!("vector {} must construct: {err:?}", vector.name));
        }
    }
}
