// SPDX-License-Identifier: Apache-2.0

//! The cross-form tests of multi-proof: the multiformats form and the
//! sealed VBARE form in one build.
//!
//! The known-answer tests pin the sealed VBARE bytes of one transcript
//! and two containers. The rejection tests cover the framing of the
//! sealed envelope: a truncated input, trailing bytes, a non-shortest
//! varint, a varint above 64 bits, an unknown schema version, an unknown
//! union tag, an instruction outside the engine set, a value 0 that is
//! not a multihash codec, and a purpose that does not open. One test
//! checks that the content of one container stays the same across a
//! multiformats round trip and a VBARE round trip.

use ::vbare::{DecodeError, DecodeErrorKind};
use multi_codec::Codec;
use multi_proof::serde::vbare::VbareValue;
use multi_proof::{Builder, Multiproof, PublicValue, Reference};
use multi_transcript::serde::vbare::{TranscriptVersioned, Versioned as _, transcript_v1};
use multi_transcript::{Instruction, Transcript, TranscriptRole, ValueIndex};
use multi_util::serde::vbare::WireError;

/// The purpose or family value of the test containers.
///
/// The value seals to the schema version `1` as a little-endian `u16`
/// of two bytes, and one value octet. The multiformats impls carry the
/// canonical varint form, and the serde derivations carry the form that
/// the multiformats module of multi-proof moves through serde.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Id(u8);

impl VbareValue for Id {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        Ok(vec![0x01, 0x00, self.0])
    }

    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        match bytes {
            [0x01, 0x00, value] => Ok(Self(*value)),
            _ => Err(WireError::Decode(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                "the value is not the sealed bytes of an Id",
            ))),
        }
    }
}

impl multi_trait::EncodeInto for Id {
    fn encode_into(&self) -> Vec<u8> {
        self.0.encode_into()
    }
}

impl<'a> multi_trait::TryDecodeFrom<'a> for Id {
    type Error = multi_trait::Error;

    fn try_decode_from(input: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (value, rest) = u8::try_decode_from(input)?;
        Ok((Self(value), rest))
    }
}

/// The two-instruction engine of the test container: `push` and the
/// check of equality. The engine rejects every other instruction of the
/// full table through its instruction set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmallSet {
    Push(ValueIndex),
    CheckEqVerify,
}

impl multi_transcript::InstructionSet for SmallSet {
    fn from_instruction(instruction: Instruction) -> Option<Self> {
        match instruction {
            Instruction::Push(index) => Some(Self::Push(index)),
            Instruction::CheckEqVerify => Some(Self::CheckEqVerify),
            _ => None,
        }
    }

    fn to_instruction(self) -> Instruction {
        match self {
            Self::Push(index) => Instruction::Push(index),
            Self::CheckEqVerify => Instruction::CheckEqVerify,
        }
    }
}

/// The engine of the two-instruction set, with a proof-value limit of
/// four.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SmallEngine;

impl multi_proof::Engine for SmallEngine {
    type Instructions = SmallSet;

    type Output = ();

    type Error = core::convert::Infallible;

    const MAX_PROOF_VALUES: usize = 4;
}

/// The sealed bytes of the verifier transcript of the known-answer
/// containers: the schema version `1`, and the instruction list of
/// `push 0`, `push 0`, and the check of equality at tag 20.
const TRANSCRIPT_KAT: [u8; 8] = [0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x14];

/// The sealed bytes of the first known-answer container: the purpose
/// `Id(1)`, the family `Id(0)`, one value 0 of the sha2-512 codec, the
/// verifier transcript, and an empty prover list.
///
/// The body carries the schema members in order: the purpose `data` of
/// three octets, the family `data` of three octets, the value list of
/// one `data` entry whose content is the varint octet of the code 19,
/// the instruction list of three instructions, and the empty prover
/// list.
const KAT_CONTAINER_1: [u8; 21] = [
    0x01, 0x00, 0x03, 0x01, 0x00, 0x01, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x13, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x14, 0x00,
];

/// The sealed bytes of the second known-answer container: the purpose
/// `Id(2)`, the family `Id(0)`, one value 0 of the sha2-512 codec, one
/// value of one octet, one reference of the name `sign-message`, the
/// verifier transcript that compares the two values, and the prover
/// transcript that signs and squeezes.
const KAT_CONTAINER_2: [u8; 44] = [
    0x01, 0x00, 0x03, 0x01, 0x00, 0x02, 0x03, 0x01, 0x00, 0x00, 0x03, 0x00, 0x01, 0x13, 0x00, 0x01,
    0x01, 0x01, 0x0C, 0x73, 0x69, 0x67, 0x6E, 0x2D, 0x6D, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x03,
    0x00, 0x00, 0x00, 0x02, 0x15, 0x04, 0x00, 0x01, 0x00, 0x02, 0x08, 0x06,
];

/// the sealed bytes of the purpose `Id(1)`: the schema version `1` and
/// one value octet
const PURPOSE_1: [u8; 3] = [0x01, 0x00, 0x01];

/// the sealed bytes of the family `Id(0)`
const FAMILY_0: [u8; 3] = [0x01, 0x00, 0x00];

/// the empty instruction list of an absent prover transcript
const EMPTY_LIST: [u8; 1] = [0x00];

/// one instruction part of the verifier: the union tag and no payload
const CHECK_NE_VERIFY: [u8; 1] = [0x15];

/// one instruction part of the verifier: tag 127, inside no union
/// member of the schema
const UNKNOWN_TAG: [u8; 1] = [0x7F];

/// the `data` member entry of the equality check part
const CHECK_EQ: [u8; 1] = [0x14];

/// assembles the sealed bytes of a container of the given parts: the
/// schema version of the header, the purpose `data` and the family
/// `data` of the lengths of the slices, the value list of the count
/// prefix and the entries, and the two instruction lists of the count
/// prefixes and the parts
fn sealed(
    version: u8,
    purpose: &[u8],
    family: &[u8],
    values: &[u8],
    verifier: &[u8],
    prover: &[u8],
) -> Vec<u8> {
    let mut sealed = vec![version, 0x00];
    for data in [purpose, family] {
        sealed.push(u8::try_from(data.len()).unwrap_or(0));
        sealed.extend_from_slice(data);
    }
    sealed.extend_from_slice(values);
    sealed.extend_from_slice(verifier);
    sealed.extend_from_slice(prover);
    sealed
}

/// the `data` entry of the value union: the union tag `0`, the length
/// prefix, and the content
fn value_bytes(content: &[u8]) -> Vec<u8> {
    let mut entry = vec![0x00, u8::try_from(content.len()).unwrap_or(0)];
    entry.extend_from_slice(content);
    entry
}

/// the value list of one entry: the count prefix and the entry
fn one_value(entry: &[u8]) -> Vec<u8> {
    let mut values = vec![0x01];
    values.extend_from_slice(entry);
    values
}

/// the instruction list of the count prefix and the parts
fn list(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![u8::try_from(parts.len()).unwrap_or(0)];
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// assembles the parts of one rejection container: the purpose `Id(1)`,
/// the family `Id(0)`, the given value table, the given verifier
/// instruction list, and an empty prover list
fn container_1_parts(verifier: &[u8], values: &[u8]) -> Vec<u8> {
    sealed(0x01, &PURPOSE_1, &FAMILY_0, values, verifier, &EMPTY_LIST)
}

/// the verifier transcript of the containers: `push 0`, `push 0`, and
/// the check of equality
fn container_verifier() -> Transcript<Instruction> {
    Transcript::with_proof_values(
        TranscriptRole::Verifier,
        vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::CheckEqVerify,
        ],
        1,
    )
    .unwrap_or_else(|error| panic!("the verifier transcript builds: {error}"))
}

/// The known-answer bytes of the sealed transcript: the seal of the
/// verifier transcript equals the pinned bytes, and the re-seal of the
/// round trip equals them.
#[test]
fn transcript_known_answer() {
    let transcript = container_verifier();
    let wire = transcript_v1::Transcript::from(&transcript);
    let sealed = TranscriptVersioned::seal_to_vec(&wire, TranscriptVersioned::LATEST)
        .unwrap_or_else(|error| panic!("the transcript seals: {error}"));
    assert_eq!(sealed, TRANSCRIPT_KAT);
}

/// The transcript round trip: the body of the pinned seal converts back
/// to the transcript under the verifier role, and the converted
/// transcript seals to the pinned bytes again.
#[test]
fn transcript_round_trips() {
    let transcript = container_verifier();
    let sealed = TranscriptVersioned::decode(::vbare::Bytes::copy_from_slice(&TRANSCRIPT_KAT))
        .unwrap_or_else(|error| panic!("the seal decodes: {error}"));
    let roundtrip =
        Transcript::<Instruction>::try_from((sealed, TranscriptRole::Verifier)).unwrap();
    assert_eq!(roundtrip, transcript);
    let wire = transcript_v1::Transcript::from(&roundtrip);
    let resealed = TranscriptVersioned::seal_to_vec(&wire, TranscriptVersioned::LATEST)
        .unwrap_or_else(|error| panic!("the transcript seals: {error}"));
    assert_eq!(resealed, TRANSCRIPT_KAT);
}

/// A transcript envelope with trailing bytes rejects its framing.
#[test]
fn transcript_rejects_trailing_bytes() {
    let mut sealed = TRANSCRIPT_KAT.to_vec();
    sealed.push(0xFF);
    let error = TranscriptVersioned::decode(::vbare::Bytes::copy_from_slice(&sealed)).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::TrailingBytes);
}

/// A transcript envelope of an unknown schema version rejects its
/// framing.
#[test]
fn transcript_rejects_unknown_version() {
    let mut sealed = vec![0x02u8, 0x00];
    sealed.extend_from_slice(&TRANSCRIPT_KAT[2..]);
    let error = TranscriptVersioned::decode(::vbare::Bytes::copy_from_slice(&sealed)).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::UnsupportedVersion);
}

/// The first known-answer container: the seal of the built container
/// equals the pinned bytes, and its open equals the built container.
#[test]
fn container_1_known_answer() {
    let container: Multiproof<Id, Id> = Builder::new(Id(1), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::CheckEqVerify,
        ])
        .try_build()
        .unwrap_or_else(|error| panic!("the container builds: {error}"));
    assert_eq!(
        container.seal().unwrap_or_else(|e| panic!("seals: {e}")),
        KAT_CONTAINER_1
    );
    let opened = Multiproof::<Id, Id>::open(&KAT_CONTAINER_1)
        .unwrap_or_else(|error| panic!("the seal opens: {error}"));
    assert_eq!(opened, container);
}

/// The second known-answer container: the seal of the built container
/// equals the pinned bytes, and its open equals the built container.
#[test]
fn container_2_known_answer() {
    let container: Multiproof<Id, Id> = Builder::new(Id(2), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![
            PublicValue::Bytes(vec![0x01]),
            PublicValue::Reference(
                Reference::new("sign-message".to_owned())
                    .unwrap_or_else(|error| panic!("the reference builds: {error}")),
            ),
        ])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::CheckNeVerify,
        ])
        .prover(vec![
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::Sign,
            Instruction::Squeeze,
        ])
        .try_build()
        .unwrap_or_else(|error| panic!("the container builds: {error}"));
    assert_eq!(
        container.seal().unwrap_or_else(|e| panic!("seals: {e}")),
        KAT_CONTAINER_2
    );
    let opened = Multiproof::<Id, Id>::open(&KAT_CONTAINER_2)
        .unwrap_or_else(|error| panic!("the seal opens: {error}"));
    assert_eq!(opened, container);
}

/// Each form round trips, and the content of one container stays the
/// same across the two forms: the open of the seal and the decode of the
/// encode equal the built container in both forms.
#[test]
fn container_round_trips_across_forms() {
    let container: Multiproof<Id, Id> = Builder::new(Id(2), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![
            PublicValue::Bytes(vec![0x01]),
            PublicValue::Reference(
                Reference::new("sign-message".to_owned())
                    .unwrap_or_else(|error| panic!("the reference builds: {error}")),
            ),
        ])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::CheckNeVerify,
        ])
        .prover(vec![
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::Sign,
            Instruction::Squeeze,
        ])
        .try_build()
        .unwrap_or_else(|error| panic!("the container builds: {error}"));

    // the VBARE form round trips
    let sealed = container.seal().unwrap_or_else(|e| panic!("seals: {e}"));
    assert_eq!(
        Multiproof::open(&sealed).unwrap_or_else(|e| panic!("opens: {e}")),
        container
    );

    // the multiformats form round trips
    let encoded = container.encode();
    let (decoded, rest) =
        Multiproof::<Id, Id>::try_decode_from(&encoded).unwrap_or_else(|e| panic!("decodes: {e}"));
    assert!(
        rest.is_empty(),
        "the multiformats wire carries one container"
    );
    assert_eq!(decoded, container);

    // the content is the same across the forms: the container of the
    // multiformats decode re-seals to the sealed bytes of the container
    assert_eq!(
        decoded.seal().unwrap_or_else(|e| panic!("seals: {e}")),
        sealed
    );

    // the possession instructions ride both forms: one container of a
    // prover of possession round trips across the multiformats form
    let possession: Multiproof<Id, Id> = Builder::new(Id(3), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![PublicValue::Bytes(vec![0x01])])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::CheckPossessionVerify,
        ])
        .prover(vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::ProvePossession,
            Instruction::Squeeze,
        ])
        .try_build()
        .unwrap_or_else(|error| panic!("the container builds: {error}"));
    let sealed = possession.seal().unwrap_or_else(|e| panic!("seals: {e}"));
    assert_eq!(
        Multiproof::open(&sealed).unwrap_or_else(|e| panic!("opens: {e}")),
        possession
    );
    let (decoded, _) = Multiproof::<Id, Id>::try_decode_from(&possession.encode())
        .unwrap_or_else(|e| panic!("decodes: {e}"));
    assert_eq!(decoded, possession);
}

/// An input that ends inside the framing rejects its framing.
#[test]
fn open_rejects_truncated_input() {
    let error = Multiproof::<Id, Id>::open(&[0x01, 0x00]).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::Truncated);

    let truncated = &KAT_CONTAINER_1[..KAT_CONTAINER_1.len() - 1];
    let error = Multiproof::<Id, Id>::open(truncated).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::Truncated);
}

/// An input that carries trailing bytes rejects its framing.
#[test]
fn open_rejects_trailing_bytes() {
    let mut sealed = KAT_CONTAINER_1.to_vec();
    sealed.push(0xFF);
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::TrailingBytes);
}

/// A schema version above the newest one rejects its framing.
#[test]
fn open_rejects_unknown_version() {
    let mut sealed = KAT_CONTAINER_1.to_vec();
    sealed[0] = 0x02;
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::UnsupportedVersion);
}

#[test]
fn open_rejects_version_zero() {
    // the two-byte header of a schema version zero never sealed
    let error = Multiproof::<Id, Id>::open(&[0x00, 0x00]).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::UnsupportedVersion);

    // the body of the known-answer container under a version-zero header
    let mut sealed = KAT_CONTAINER_1.to_vec();
    sealed[0] = 0x00;
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::UnsupportedVersion);
}

/// An instruction union tag above the newest schema members rejects its
/// framing.
#[test]
fn open_rejects_unknown_union_tag() {
    let verifier = list(&[&[0x00, 0x00], &[0x00, 0x00], &UNKNOWN_TAG]);
    let sealed = container_1_parts(&verifier, &one_value(&value_bytes(&[0x13])));
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::InvalidTag);
}

/// An operand whose varint octets carry more length than the value needs
/// rejects its framing.
#[test]
fn open_rejects_non_shortest_uint() {
    // the push operand of the value 1 in the two-octet form
    let verifier = list(&[&[0x00, 0x81, 0x00], &[0x00, 0x00], &CHECK_NE_VERIFY]);
    let sealed = container_1_parts(&verifier, &one_value(&value_bytes(&[0x13])));
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::NonCanonicalVarint);
}

/// An operand whose varint carries more groups than 64 bits hold
/// rejects its framing.
#[test]
fn open_rejects_uint_above_64_bits() {
    // the ten-octet varint of the value 2^64: the ninth group carries
    // the last octet of the value, and the tenth group starts a value
    // above 64 bits
    let operand: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02];
    let mut push_part = vec![0x00u8];
    push_part.extend_from_slice(&operand);
    let verifier = list(&[&push_part, &[0x00, 0x00], &CHECK_NE_VERIFY]);
    let sealed = container_1_parts(&verifier, &one_value(&value_bytes(&[0x13])));
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::VarintOverflow);
}

/// An instruction of the full table that the engine set of the
/// conversion rejects: the same sealed opening of the container under a
/// two-instruction engine rejects the check of non-equality.
#[test]
fn open_rejects_instruction_outside_engine_set() {
    // the container of the full set engine carries the check of
    // non-equality at tag 21
    let verifier = [0x03u8, 0x00, 0x00, 0x00, 0x00, 0x15];
    let sealed = container_1_parts(&verifier, &one_value(&value_bytes(&[0x13])));
    let error = Multiproof::<Id, Id, SmallEngine>::open(&sealed).unwrap_err();
    match error {
        multi_proof::Error::Transcript(multi_transcript::Error::InstructionNotInSet { tag }) => {
            assert_eq!(tag, 21, "the check of non-equality tag");
        }
        error => panic!("expected the set rejection, got {error}"),
    }

    // the same sealed bytes open under the engine whose set carries the
    // check of equality
    Multiproof::<Id, Id, SmallEngine>::open(&KAT_CONTAINER_1)
        .unwrap_or_else(|error| panic!("the seal opens: {error}"));
}

/// A value 0 whose code names no multihash codec of the registry
/// rejects the shared validation of the container.
#[test]
fn open_rejects_non_multihash_value_0() {
    // the code 85 names no multihash function
    let sealed = container_1_parts(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[0x55])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(
        matches!(error, multi_proof::Error::InvalidValue0),
        "got {error}"
    );
}

/// A value 0 whose content carries octets behind the varint rejects the
/// shared validation of the container.
#[test]
fn open_rejects_value_0_behind_the_varint() {
    let sealed = container_1_parts(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[0x13, 0x13])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(
        matches!(error, multi_proof::Error::InvalidValue0),
        "got {error}"
    );
}

/// A value 0 whose varint is not of the shortest form rejects the
/// shared validation of the container: the two-octet form of the value 1.
#[test]
fn open_rejects_non_canonical_value_0() {
    let sealed = container_1_parts(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[0x81, 0x00])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(
        matches!(error, multi_proof::Error::NonCanonicalVarint),
        "got {error}"
    );
}

/// A value 0 whose varint carries a value above 64 bits rejects the
/// shared validation of the container.
#[test]
fn open_rejects_value_0_above_64_bits() {
    let sealed = container_1_parts(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
        ])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(
        matches!(error, multi_proof::Error::NonCanonicalVarint),
        "got {error}"
    );
}

/// A purpose whose sealed bytes carry an unsupported value version
/// rejects through its open.
#[test]
fn open_rejects_purpose_that_does_not_open() {
    // the purpose bytes of the schema version 2 of Id
    let sealed = sealed(
        0x01,
        &[0x02, 0x00, 0x07],
        &FAMILY_0,
        &one_value(&value_bytes(&[0x13])),
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &EMPTY_LIST,
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    let error_kind = match error {
        multi_proof::Error::Wire(WireError::Decode(error)) => error.kind(),
        error => panic!("expected a wire rejection, got {error}"),
    };
    assert_eq!(error_kind, DecodeErrorKind::UnsupportedVersion);
}
