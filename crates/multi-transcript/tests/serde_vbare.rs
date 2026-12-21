// SPDX-License-Identifier: Apache-2.0

//! The serde pass of the sealed VBARE wire form
//!
//! Binary formats carry one byte string: the varuint role id, then the
//! sealed bytes of the transcript, which carry their own two-byte schema
//! version header. One serialized value is one transcript: trailing
//! bytes, an unsupported version, a varuint that is not in its shortest
//! form, a varuint above 64 bits, and a truncated body reject. A
//! human-readable format carries the struct of the role name and the
//! multibase string of the sealed bytes. This target needs the `serde`
//! and `vbare` features.

use multi_base::Base;
use multi_trait::TryDecodeFrom;
use multi_transcript::serde::vbare::SCHEMA_VERSION;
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

/// the two-byte schema header of the sealed bytes
fn header(sealed: &[u8]) {
    assert_eq!(&sealed[..2], &SCHEMA_VERSION.to_le_bytes());
}

// the binary formats carry the sealed bytes

#[test]
fn test_binary_carries_the_sealed_bytes() {
    let transcript = verifier();
    let sealed = transcript.seal();

    // the header of the transcript schema sits at the start of the
    // sealed bytes, and the body is the item-count varuint of the list
    // and one tagged union per instruction
    header(&sealed);
    assert_eq!(sealed, [0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x14]);

    // postcard carries the role varuint, then the sealed bytes
    let bytes = postcard::to_stdvec(&transcript).unwrap();
    assert!(bytes.ends_with(&sealed));
    assert_eq!(
        postcard::from_bytes::<Transcript<SampleSet>>(&bytes).unwrap(),
        transcript,
        "the binary serde form round-trips the sealed bytes"
    );
}

#[test]
fn test_binary_body_is_the_list() {
    // the body behind the schema header is the item count, and one
    // tagged union per entry: the count varuint, then the union tags
    let sealed = verifier().seal();
    let body_bytes = &sealed[2..];
    let (count, unions) = u64::try_decode_from(body_bytes).unwrap();
    assert_eq!(count, 3);
    assert_eq!(unions.len(), 5, "three tags and the two `push` operands");
    assert_eq!(
        &unions[0..2],
        &[0x00, 0x00],
        "the tag and operand of `push(0)`"
    );
    assert_eq!(unions[4], 0x14, "the tag of `check_eq_verify`");
}

// the readable form stays the same shape

#[test]
fn test_readable_json_round_trip() {
    for transcript in [prover(), verifier()] {
        let s = serde_json::to_string(&transcript).unwrap();
        assert_eq!(
            serde_json::from_str::<Transcript<SampleSet>>(&s).unwrap(),
            transcript,
            "the readable form does not depend on the wire form"
        );

        // the struct carries the role field
        let json: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(json.get("role").is_some(), "the struct carries the role");
    }
}

#[test]
fn test_readable_carries_the_sealed_bytes_multibase() {
    let transcript = verifier();

    // the transcript field carries the multibase string of the varbytes
    // wire of the sealed bytes: the multibase strips to the varint
    // length of the payload, then the sealed bytes
    let s = serde_json::to_string(&transcript).unwrap();
    let json: serde_json::Value = serde_json::from_str(&s).unwrap();
    let encoded = json["transcript"].as_str().unwrap();
    let (base, varbytes) = multi_base::decode(encoded, false).unwrap();
    assert_eq!(base, Base::Base58Btc);
    let (len, sealed) = u64::try_decode_from(varbytes.as_slice()).unwrap();
    assert_eq!(usize::try_from(len).unwrap(), sealed.len());
    assert_eq!(sealed, transcript.seal().as_slice());
}

// the rejection rules of the sealed framing through the serde path

#[test]
fn test_serde_rejects_the_bare_body() {
    // the body without the schema version header is truncated input
    let sealed = verifier().seal();
    assert!(serdes_bytes(&sealed[2..]).is_err());
}

/// the binary `Transcript` of the postcard-wrapped `bytes`
fn serdes_bytes(bytes: &[u8]) -> Result<Transcript<SampleSet>, postcard::Error> {
    let wrapped = postcard::to_stdvec(&bytes).unwrap();
    postcard::from_bytes::<Transcript<SampleSet>>(&wrapped)
}

#[test]
fn test_serde_rejects_an_unknown_version() {
    let sealed = verifier().seal();

    // an unsupported version of two, and version zero never existed
    let mut two = sealed;
    two[0] = 0x02;
    assert!(serdes_bytes(&two).is_err());
    let mut zero = two;
    zero[0] = 0x00;
    assert!(serdes_bytes(&zero).is_err());
}

#[test]
fn test_serde_rejects_a_count_varuint_above_64_bits() {
    // an eleven-byte item-count varuint cannot fit 64 bits
    let mut sealed = verifier().seal();
    sealed.truncate(2);
    sealed.extend_from_slice(&[0xff; 11]);
    sealed.extend_from_slice(&[0x00]);
    assert!(serdes_bytes(&sealed).is_err());
}

#[test]
fn test_serde_rejects_a_non_shortest_count_varuint() {
    // the item count of three carries shortest form `0x03`, so the
    // padded two-byte form of the same count rejects
    let sealed = verifier().seal();
    let mut padded = sealed[..2].to_vec();
    padded.extend_from_slice(&[0x83, 0x00]);
    padded.extend_from_slice(&sealed[3..]);
    assert!(serdes_bytes(&padded).is_err());
}

#[test]
fn test_serde_rejects_a_body_longer_than_the_input() {
    // the item count claims three unions, and the byte string stops one
    // byte early
    let mut truncated = verifier().seal();
    truncated.pop();
    assert!(serdes_bytes(&truncated).is_err());
}

#[test]
fn test_serde_rejects_trailing_bytes_behind_the_body() {
    let sealed = verifier().seal();
    let mut trailing = sealed;
    trailing.push(0xff);
    assert!(serdes_bytes(&trailing).is_err());
}

#[test]
fn test_serde_rejects_a_foreign_union_tag() {
    // the union tags run to 30, so the tag of 31 rejects before any
    // operand decode
    let foreign = [0x01, 0x00, 0x01, 0x1f];
    assert!(serdes_bytes(&foreign).is_err());
}
