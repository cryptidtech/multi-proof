// SPDX-License-Identifier: Apache-2.0

//! Cross-form tests: one build carries the multiformats byte form and
//! the sealed VBARE form, and each form keeps its own bytes
//!
//! This target needs the `multiformats` and `vbare` features. The two
//! forms can share a build only without the `serde` feature, which takes
//! exactly one wire form.
//!
//! The invariant of the two wire forms of a transcript holds on the
//! instruction list: the multiformats bytes are the item-count varuint
//! and one tagged instruction per entry, and the sealed bytes are the
//! two-byte version header, and the same body behind it, because the
//! BARE list of the schema carries the same item count and the same
//! union tags the instruction table names. Both forms decode to
//! instructions that compare equal, and the tests reject the bytes of
//! one form through the decode of the other.

use ::vbare::Bytes;
use multi_transcript::serde::vbare::{
    SCHEMA_VERSION, TranscriptVersioned, Versioned, transcript_v1,
};
use multi_transcript::{Instruction, InstructionSet, Transcript, TranscriptRole, ValueIndex};

/// the restricted set of the round-trip tests below: the stack members
/// one prover build needs, the sign member, and the equality check
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SampleSet {
    /// the `push` instruction with its immediate
    Push(ValueIndex),
    /// the `squeeze` instruction
    Squeeze,
    /// the `sign` instruction
    Sign,
    /// the `check_eq_verify` instruction
    CheckEqVerify,
}

impl InstructionSet for SampleSet {
    fn from_instruction(instruction: Instruction) -> Option<Self> {
        match instruction {
            Instruction::Push(index) => Some(Self::Push(index)),
            Instruction::Squeeze => Some(Self::Squeeze),
            Instruction::Sign => Some(Self::Sign),
            Instruction::CheckEqVerify => Some(Self::CheckEqVerify),
            _ => None,
        }
    }

    fn to_instruction(self) -> Instruction {
        match self {
            Self::Push(index) => Instruction::Push(index),
            Self::Squeeze => Instruction::Squeeze,
            Self::Sign => Instruction::Sign,
            Self::CheckEqVerify => Instruction::CheckEqVerify,
        }
    }
}

/// one verifier transcript of the restricted set
fn verifier() -> Transcript<SampleSet> {
    let instructions = vec![
        SampleSet::Push(ValueIndex::new(0)),
        SampleSet::Push(ValueIndex::new(0)),
        SampleSet::CheckEqVerify,
    ];
    Transcript::<SampleSet>::new(TranscriptRole::Verifier, instructions).unwrap()
}

/// one prover transcript of the restricted set
fn prover() -> Transcript<SampleSet> {
    let instructions = vec![
        SampleSet::Push(ValueIndex::new(0)),
        SampleSet::Squeeze,
        SampleSet::Push(ValueIndex::new(1)),
        SampleSet::Sign,
    ];
    Transcript::<SampleSet>::new(TranscriptRole::Prover, instructions).unwrap()
}

// both forms in one build

#[test]
fn test_both_forms_round_trip_in_one_build() {
    for expected in [verifier(), prover()] {
        // the multiformats form keeps its bytes and only its bytes
        let multiformats = expected.encode();
        let (decoded, remaining) =
            Transcript::<SampleSet>::decode(&multiformats, expected.role()).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(remaining, &[]);

        // the sealed form keeps its bytes and only its bytes
        let sealed = expected.seal();
        let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
        let opened: Transcript<SampleSet> =
            Transcript::<SampleSet>::try_from((body, expected.role(), 16)).unwrap();
        assert_eq!(opened, expected);
    }
}

#[test]
fn test_each_form_pins_its_own_bytes() {
    // the multiformats bytes: the item-count varuint, then one tagged
    // instruction per entry, over the tags the instruction table names
    let multiformats = verifier().encode();
    assert_eq!(multiformats, [0x03, 0x00, 0x00, 0x00, 0x00, 0x14]);

    // the sealed bytes: the version header, and the same body behind it,
    // because the BARE list carries the same item count and the same
    // union tags
    assert_eq!(SCHEMA_VERSION, 1);
    let sealed = verifier().seal();
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    assert_eq!(
        &sealed[2..],
        &multiformats,
        "the body of the sealed form is the multiformats form"
    );
}

#[test]
fn test_the_instructions_ride_unchanged() {
    let expected = prover();

    // the multiformats decode carries the instruction list
    let (from_multiformats, _) =
        Transcript::<SampleSet>::decode(&expected.encode(), TranscriptRole::Prover).unwrap();
    assert_eq!(from_multiformats.instructions(), expected.instructions());

    // the sealed decode carries the same instruction list
    let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&expected.seal())).unwrap();
    let from_sealed: Transcript<SampleSet> =
        Transcript::<SampleSet>::try_from((body, TranscriptRole::Prover, 16)).unwrap();
    assert_eq!(from_sealed.instructions(), expected.instructions());

    // so both decodes compare equal to the build
    assert_eq!(from_multiformats, expected);
    assert_eq!(from_sealed, expected);
}

#[test]
fn test_each_form_keeps_its_own_framing() {
    let sample = verifier();
    let multiformats = sample.encode();
    let sealed = sample.seal();

    // the sealed form rejects the multiformats bytes: the item-count
    // varuint of the sample names the schema version of three, which
    // the envelope never carried
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&multiformats)).is_err());

    // the multiformats form rejects the sealed bytes: the header varuint
    // of `1` names one instruction, whose union tag of `0` is a `push`
    // with its operand, and the rest of the body then rides behind the
    // list as trailing bytes under a role that rejects the shape
    assert!(Transcript::<SampleSet>::decode(&sealed, TranscriptRole::Verifier).is_err());
}

#[test]
fn test_the_sealed_body_is_the_versioned_body() {
    let expected = verifier();
    let multiformats = expected.encode();

    // the whole body of the sealed form decodes as the versioned
    // envelope value, and its union list matches the conversion of the
    // crate
    let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&expected.seal())).unwrap();
    assert_eq!(
        body.instructions,
        transcript_v1::Transcript::from(&expected).instructions
    );

    // and the count varuint of the multiformats form opens the same
    // union list: the body behind the schema header
    assert_eq!(&expected.seal()[2..], &multiformats);
}
