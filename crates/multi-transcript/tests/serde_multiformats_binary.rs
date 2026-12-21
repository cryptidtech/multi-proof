// SPDX-License-Identifier: Apache-2.0

//! The serde pass of the multiformats wire form: the binary formats
//!
//! Binary formats carry one byte string: the varuint role id, then the
//! canonical varuint wire of the transcript. The payload carries the
//! role, because the transcript wire alone names no role. One serialized
//! value is one transcript, so the role prefix and the strict decode of
//! the form reject every foreign byte string. This target needs the
//! `serde` and `multiformats` features.

use multi_transcript::{Instruction, InstructionSet, Transcript, TranscriptRole, ValueIndex};

/// the restricted set of the round-trip tests below: the stack
/// members one prover build needs, the sign member, and the
/// preimage check
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SampleSet {
    /// the `push` instruction with its immediate
    Push(ValueIndex),
    /// the `squeeze` instruction
    Squeeze,
    /// the `sign` instruction
    Sign,
    /// the `check_preimage` instruction
    CheckPreimage,
}

impl InstructionSet for SampleSet {
    fn from_instruction(instruction: Instruction) -> Option<Self> {
        match instruction {
            Instruction::Push(index) => Some(Self::Push(index)),
            Instruction::Squeeze => Some(Self::Squeeze),
            Instruction::Sign => Some(Self::Sign),
            Instruction::CheckPreimage => Some(Self::CheckPreimage),
            _ => None,
        }
    }

    fn to_instruction(self) -> Instruction {
        match self {
            Self::Push(index) => Instruction::Push(index),
            Self::Squeeze => Instruction::Squeeze,
            Self::Sign => Instruction::Sign,
            Self::CheckPreimage => Instruction::CheckPreimage,
        }
    }
}

/// one prover transcript of the restricted set
fn sample_set() -> Transcript<SampleSet> {
    let instructions = vec![
        SampleSet::Push(ValueIndex::new(0)),
        SampleSet::Squeeze,
        SampleSet::Push(ValueIndex::new(1)),
        SampleSet::Sign,
    ];
    Transcript::<SampleSet>::new(TranscriptRole::Prover, instructions).unwrap()
}

/// one verifier transcript of the restricted set
fn verifier_set() -> Transcript<SampleSet> {
    let instructions = vec![
        SampleSet::Push(ValueIndex::new(0)),
        SampleSet::Push(ValueIndex::new(1)),
        SampleSet::CheckPreimage,
    ];
    Transcript::<SampleSet>::new(TranscriptRole::Verifier, instructions).unwrap()
}

/// one detached-signature prover transcript under round-trip
fn sample() -> Transcript {
    let instructions = vec![
        Instruction::Push(ValueIndex::new(0)),
        Instruction::Push(ValueIndex::new(1)),
        Instruction::Absorb,
        Instruction::Push(ValueIndex::new(2)),
        Instruction::Squeeze,
        Instruction::Push(ValueIndex::new(3)),
        Instruction::Sign,
    ];
    Transcript::new(TranscriptRole::Prover, instructions).unwrap()
}

/// one verifier transcript under round-trip
fn verifier() -> Transcript {
    let instructions = vec![
        Instruction::Push(ValueIndex::new(0)),
        Instruction::Push(ValueIndex::new(1)),
        Instruction::CheckPreimage,
    ];
    Transcript::new(TranscriptRole::Verifier, instructions).unwrap()
}

#[test]
fn test_serde_cborium() {
    for transcript in [sample(), verifier()] {
        let mut bytes = Vec::new();
        ciborium::into_writer(&transcript, &mut bytes).unwrap();
        assert_eq!(
            ciborium::from_reader::<Transcript, _>(bytes.as_slice()).unwrap(),
            transcript
        );
    }
}

#[test]
fn test_serde_bare() {
    for transcript in [sample(), verifier()] {
        let bytes = serde_bare::to_vec(&transcript).unwrap();
        assert_eq!(
            serde_bare::from_slice::<Transcript>(&bytes).unwrap(),
            transcript
        );
    }
}

#[test]
fn test_serde_postcard() {
    for transcript in [sample(), verifier()] {
        let bytes = postcard::to_stdvec(&transcript).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            postcard::from_bytes::<Transcript>(&bytes).unwrap(),
            transcript
        );
    }
}

/// the restricted set round-trips over each binary serde format of the
/// crate: a transcript of one set serializes through the forms of
/// the transcript of the full table
#[test]
fn test_serde_cborium_restricted_set() {
    for transcript in [sample_set(), verifier_set()] {
        let mut bytes = Vec::new();
        ciborium::into_writer(&transcript, &mut bytes).unwrap();
        assert_eq!(
            ciborium::from_reader::<Transcript<SampleSet>, _>(bytes.as_slice()).unwrap(),
            transcript
        );
    }
}

#[test]
fn test_serde_bare_restricted_set() {
    for transcript in [sample_set(), verifier_set()] {
        let bytes = serde_bare::to_vec(&transcript).unwrap();
        assert_eq!(
            serde_bare::from_slice::<Transcript<SampleSet>>(&bytes).unwrap(),
            transcript
        );
    }
}

#[test]
fn test_serde_postcard_restricted_set() {
    for transcript in [sample_set(), verifier_set()] {
        let bytes = postcard::to_stdvec(&transcript).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            postcard::from_bytes::<Transcript<SampleSet>>(&bytes).unwrap(),
            transcript
        );
    }
}

/// the binary payload carries the role, so the role varuint prefixes
/// the transcript wire behind the byte string of the sample verifier
#[test]
fn test_binary_wire_carries_the_role_prefix() {
    let transcript = verifier();
    let wire = transcript.encode();
    let bytes = postcard::to_stdvec(&transcript).unwrap();
    assert!(bytes.ends_with(&wire));
    let decoded: Transcript = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, transcript);
    assert_eq!(decoded.role(), transcript.role());
}
