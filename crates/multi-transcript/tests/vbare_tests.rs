// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form without serde: `seal` and `open`, the
//! versioned envelope, the conversion of the body, and the rejection
//! rules
//!
//! One sealed transcript is the schema version as a little-endian `u16`
//! of two bytes, and then the BARE body: the item-count varuint of the
//! `list<Instruction>`, and one tagged union per entry. The two-byte
//! header is the only framing of the crate's own form; the item count,
//! the union tags, and the operand varuints ride inside the body decode.
//! The conversions of the body apply the same rules the multiformats
//! decoder applies, through [`crate::Transcript::from_table`]. This
//! target needs the `vbare` feature.

use ::vbare::{Bytes, DecodeErrorKind};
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

// the seal and the open

#[test]
fn test_seal_and_open_round_trip() {
    // the verifier fixture opens through the shorthand
    let sealed = verifier().seal();
    let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
    let opened: Transcript<SampleSet> =
        Transcript::<SampleSet>::try_from((body, TranscriptRole::Verifier)).unwrap();
    assert_eq!(opened, verifier());

    // the prover fixture opens through the explicit limit
    let sealed = prover().seal();
    let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
    let opened: Transcript<SampleSet> =
        Transcript::<SampleSet>::try_from((body, TranscriptRole::Prover, 16)).unwrap();
    assert_eq!(opened, prover());
}

#[test]
fn test_the_sealed_form_carries_the_version_header_and_the_list() {
    let sealed = verifier().seal();

    // the header of the transcript schema, little-endian in the first
    // two bytes
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(&sealed[..2], &[0x01, 0x00]);

    // the body carries the item count of the list, then one tagged union
    // per instruction: `push(0)`, `push(0)`, `check_eq_verify`, over the
    // union tags `0`, `0`, `20`
    assert_eq!(sealed, [0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x14]);
}

#[test]
fn test_the_seal_matches_the_versioned_envelope() {
    for expected in [verifier(), prover()] {
        let sealed = expected.seal();

        // the envelope of the body at the schema version carries the
        // same bytes
        let wire = transcript_v1::Transcript::from(&expected);
        let en_sealed = TranscriptVersioned::seal_to_vec(&wire, SCHEMA_VERSION).unwrap();
        assert_eq!(en_sealed, sealed);
    }
}

#[test]
fn test_the_envelope_decodes_the_seal() {
    for expected in [verifier(), prover()] {
        let sealed = expected.seal();
        let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();

        // the body carries the same union list the conversion of the
        // crate writes
        assert_eq!(
            body.instructions,
            transcript_v1::Transcript::from(&expected).instructions
        );
        assert_eq!(body.instructions.len(), expected.instructions().len());
    }
}

#[test]
fn test_the_body_conversions_apply_the_role_rules() {
    let verifier = verifier();

    // the verifier body converts through the shorthand
    let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&verifier.seal())).unwrap();
    let _converted: Transcript<SampleSet> =
        Transcript::<SampleSet>::try_from((body, TranscriptRole::Verifier)).unwrap();

    // and the same body under the prover role rejects: the prover rule
    // wants a final prover instruction, and `check_eq_verify` is a
    // verifier check
    let body = TranscriptVersioned::decode(Bytes::copy_from_slice(&verifier.seal())).unwrap();
    assert!(Transcript::<SampleSet>::try_from((body, TranscriptRole::Prover, 16)).is_err());
}

#[test]
fn test_the_body_conversion_rejects_a_foreign_instruction() {
    // the wire body of one `absorb` instruction, which the restricted
    // set carries no member of
    let instructions: Vec<transcript_v1::Instruction> = vec![transcript_v1::Instruction::Absorb];
    let wire = transcript_v1::Transcript { instructions };
    assert!(Transcript::<SampleSet>::try_from((wire, TranscriptRole::Verifier, 16)).is_err());
}

#[test]
fn test_the_prover_limit_bounds_the_final_depth() {
    // the prover fixture ends in one value, so the limit of one accepts
    let wire = transcript_v1::Transcript::from(&prover());
    let _converted: Transcript<SampleSet> =
        Transcript::<SampleSet>::try_from((wire, TranscriptRole::Prover, 1)).unwrap();
}

// the rejection rules of the sealed framing

#[test]
fn test_open_rejects_a_truncated_header() {
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&[0x01])).is_err());
}

#[test]
fn test_open_rejects_version_zero() {
    // the two-byte header of a schema version zero never sealed
    let error = TranscriptVersioned::decode(Bytes::copy_from_slice(&[0x00, 0x00])).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::UnsupportedVersion);

    // the known-answer body of the verifier under a version-zero header
    let mut zero = verifier().seal();
    zero[0] = 0x00;
    let error = TranscriptVersioned::decode(Bytes::copy_from_slice(&zero)).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::UnsupportedVersion);
}

#[test]
fn test_open_rejects_an_unknown_version() {
    let sealed = verifier().seal();

    // an unsupported version of two
    let mut unknown = sealed;
    unknown[0] = 0x02;
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&unknown)).is_err());

    // version zero never existed
    let mut zero = unknown;
    zero[0] = 0x00;
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&zero)).is_err());
}

#[test]
fn test_open_rejects_trailing_bytes_behind_the_body() {
    let sealed = verifier().seal();
    let mut trailing = sealed;
    trailing.push(0xff);
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&trailing)).is_err());
}

#[test]
fn test_open_rejects_a_count_varuint_above_64_bits() {
    // an item-count varuint of eleven bytes cannot fit 64 bits: the
    // eleventh byte of a 64-bit BARE varint carries two high bits at
    // most
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xff; 11]);
    sealed.extend_from_slice(&[0x00]);
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&sealed)).is_err());
}

#[test]
fn test_open_rejects_a_non_shortest_count_varuint() {
    // the item count of three carries shortest form `0x03`, so the
    // padded two-byte form of the same count rejects
    let mut padded = vec![0x01, 0x00, 0x83, 0x00];
    padded.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x14]);
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&padded)).is_err());
}

#[test]
fn test_open_rejects_an_empty_body() {
    // the body carries the item count, so a truncated body of no bytes
    // rejects
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&[0x01, 0x00])).is_err());
}

#[test]
fn test_open_rejects_an_operand_longer_than_the_input() {
    // the first union claims the `push` operand, and the body stops
    // before the operand byte
    let truncated = [0x01, 0x00, 0x01, 0x00];
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&truncated)).is_err());
}

#[test]
fn test_open_rejects_a_foreign_union_tag() {
    // the union tags run to 30, so the tag of 31 rejects before any
    // operand decode
    let foreign = [0x01, 0x00, 0x01, 0x1f];
    assert!(TranscriptVersioned::decode(Bytes::copy_from_slice(&foreign)).is_err());
}
