// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form without serde: the seal and the open of
//! the container, the versioned envelope, the wrapped purpose and
//! family values, and the rejection rules
//!
//! One sealed container is the schema version as a little-endian `u16`
//! of two bytes, and then the BARE body: the purpose `data` and the
//! family `data`, the value list, the verifier transcript, and the
//! prover transcript. The body opens through the builder, so a binary
//! rejection is either a wire framing rejection of the envelope or a
//! container rule of the builder. This target needs the `vbare`
//! feature.

use ::vbare::{DecodeError, DecodeErrorKind};
use multi_codec::Codec;
use multi_proof::serde::vbare::{MultiproofVersioned, SCHEMA_VERSION, VbareValue, Versioned};
use multi_proof::{Builder, Error, Multiproof, PublicValue, Reference};
use multi_transcript::{Instruction, ValueIndex};
use multi_util::serde::vbare::WireError;

/// the purpose or family value of the test containers: the sealed
/// bytes of the schema version `1` and one value octet
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "multiformats", derive(serde::Serialize, serde::Deserialize))]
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

// the value traits of the multiformats form: the builds that carry both
// forms reject the container through the multiformats path, so the
// value carries its canonical varuint form too
#[cfg(feature = "multiformats")]
impl multi_trait::EncodeInto for Id {
    fn encode_into(&self) -> Vec<u8> {
        self.0.encode_into()
    }
}

#[cfg(feature = "multiformats")]
impl<'a> multi_trait::TryDecodeFrom<'a> for Id {
    type Error = multi_trait::Error;

    fn try_decode_from(input: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (value, rest) = u8::try_decode_from(input)?;
        Ok((Self(value), rest))
    }
}

/// a container with no prover transcript: the purpose `Id(1)`, the
/// family `Id(0)`, the sha2-512 sigil, and one equality check under
/// the verifier transcript
fn container() -> Multiproof<Id, Id> {
    Builder::new(Id(1), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::CheckEqVerify,
        ])
        .try_build()
        .unwrap_or_else(|error| panic!("the container builds: {error}"))
}

/// a container with a prover transcript: the purpose `Id(2)`, the
/// family `Id(0)`, the sha2-512 sigil, one bytes value, one reference,
/// and the transcripts that compare and sign
fn signed() -> Multiproof<Id, Id> {
    Builder::new(Id(2), Id(0))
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
        .unwrap_or_else(|error| panic!("the container builds: {error}"))
}

/// the sealed bytes of the first known-answer container: the purpose
/// `Id(1)`, the family `Id(0)`, one value 0 of the sha2-512 codec, the
/// verifier transcript, and an empty prover list
const KAT_CONTAINER_1: [u8; 21] = [
    0x01, 0x00, 0x03, 0x01, 0x00, 0x01, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x13, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x14, 0x00,
];

/// the sealed bytes of the second known-answer container: the purpose
/// `Id(2)`, the family `Id(0)`, one value 0 of the sha2-512 codec, one
/// value of one octet, one reference of the name `sign-message`, the
/// verifier transcript that compares the two values, and the prover
/// transcript that signs and squeezes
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
const CHECK_EQ: [u8; 1] = [0x14];

/// one instruction part of the verifier: union tag 127, inside no
/// union member of the schema
const UNKNOWN_TAG: [u8; 1] = [0x7F];

// the seal and the open

#[test]
fn test_seal_and_open_round_trip() {
    for expected in [container(), signed()] {
        let sealed = expected
            .seal()
            .unwrap_or_else(|error| panic!("the container seals: {error}"));
        let opened: Multiproof<Id, Id> =
            Multiproof::open(&sealed).unwrap_or_else(|error| panic!("the seal opens: {error}"));
        assert_eq!(opened, expected);
    }
}

#[test]
fn test_the_sealed_form_carries_the_version_header_and_the_kats() {
    // the header of the multiproof schema, little-endian in the first
    // two bytes
    assert_eq!(SCHEMA_VERSION, 1);

    // the known-answer bytes of the sealed containers
    assert_eq!(
        container()
            .seal()
            .unwrap_or_else(|error| panic!("the container seals: {error}")),
        KAT_CONTAINER_1
    );
    assert_eq!(
        signed()
            .seal()
            .unwrap_or_else(|error| panic!("the container seals: {error}")),
        KAT_CONTAINER_2
    );
    assert_eq!(
        Multiproof::<Id, Id>::open(&KAT_CONTAINER_1)
            .unwrap_or_else(|error| panic!("the seal opens: {error}")),
        container()
    );
    assert_eq!(
        Multiproof::<Id, Id>::open(&KAT_CONTAINER_2)
            .unwrap_or_else(|error| panic!("the seal opens: {error}")),
        signed()
    );
}

#[test]
fn test_the_envelope_decodes_the_seal() {
    let latest = MultiproofVersioned::decode(::vbare::Bytes::copy_from_slice(&KAT_CONTAINER_1))
        .unwrap_or_else(|error| panic!("the seal decodes: {error}"));

    // the purpose carries the sealed bytes of the value, and the
    // verifier carries the instruction list of the container
    assert_eq!(&latest.purpose[..], &PURPOSE_1);
    assert_eq!(latest.verifier.instructions.len(), 3);

    // the re-seal of the body carries the known-answer bytes
    let sealed = MultiproofVersioned::seal_to_vec(&latest, SCHEMA_VERSION)
        .unwrap_or_else(|error| panic!("the body seals: {error}"));
    assert_eq!(sealed, KAT_CONTAINER_1);
}

#[test]
fn test_the_wrapped_values_carry_their_sealed_forms() {
    // the purpose seals to the schema version and its value octet
    assert_eq!(Id(1).seal().expect("the Id seals"), PURPOSE_1);

    // the open reads the same form back
    assert_eq!(Id::open(&PURPOSE_1).unwrap(), Id(1));
    assert!(Id::open(&[0x02, 0x00, 0x01]).is_err());
    assert!(Id::open(&[0x01, 0x00, 0x01, 0x01]).is_err());
}

// the rejection rules of the sealed framing

#[test]
fn test_open_rejects_a_truncated_input() {
    let error = Multiproof::<Id, Id>::open(&[0x01, 0x00]).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::Truncated);

    let truncated = &KAT_CONTAINER_1[..KAT_CONTAINER_1.len() - 1];
    let error = Multiproof::<Id, Id>::open(truncated).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::Truncated);
}

#[test]
fn test_open_rejects_trailing_bytes_behind_the_body() {
    let mut trailing = KAT_CONTAINER_1.to_vec();
    trailing.push(0xff);
    let error = Multiproof::<Id, Id>::open(&trailing).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::TrailingBytes);
}

#[test]
fn test_open_rejects_an_unknown_version() {
    let mut unknown = KAT_CONTAINER_1.to_vec();
    unknown[0] = 0x02;
    let error = Multiproof::<Id, Id>::open(&unknown).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::UnsupportedVersion);
}

#[test]
fn test_open_rejects_version_zero() {
    // the two-byte header of a schema version zero never sealed
    let error = Multiproof::<Id, Id>::open(&[0x00, 0x00]).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::UnsupportedVersion);

    // the body of the known-answer container under a version-zero header
    let mut zero = KAT_CONTAINER_1.to_vec();
    zero[0] = 0x00;
    let error = Multiproof::<Id, Id>::open(&zero).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::UnsupportedVersion);
}

#[test]
fn test_open_rejects_a_foreign_union_tag() {
    // the verifier list of three instructions, whose third part
    // carries the union tag 127 of no schema member
    let sealed = container_1_parts(&list(&[&[0x00, 0x00], &[0x00, 0x00], &UNKNOWN_TAG]));
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::InvalidTag);
}

#[test]
fn test_open_rejects_a_non_shortest_operand_varuint() {
    // the push operand of the value 1 in the padded two-octet form
    let sealed = container_1_parts(&list(&[&[0x00, 0x81, 0x00], &[0x00, 0x00], &CHECK_EQ]));
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::NonCanonicalVarint);
}

#[test]
fn test_open_rejects_an_operand_varuint_above_64_bits() {
    // the ten-octet varuint of the value 2^64: the ninth group carries
    // the last octet of the value, and the tenth group starts a value
    // above 64 bits
    let push_part: Vec<u8> = vec![
        0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
    ];
    let sealed = container_1_parts(&list(&[&push_part, &[0x00, 0x00], &CHECK_EQ]));
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::VarintOverflow);
}

#[test]
fn test_open_rejects_a_value_0_that_is_no_multihash() {
    // the code 85 names no multihash codec, so the value 0 rejects
    let sealed = container_1_values(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[0x55])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(matches!(error, Error::InvalidValue0), "got {error}");
}

#[test]
fn test_open_rejects_a_value_0_with_octets_behind_the_varint() {
    let sealed = container_1_values(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[0x13, 0x13])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(matches!(error, Error::InvalidValue0), "got {error}");
}

#[test]
fn test_open_rejects_a_non_canonical_value_0_varuint() {
    // the two-octet form of the value 1, whose shortest form is one
    // octet
    let sealed = container_1_values(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[0x81, 0x00])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(matches!(error, Error::NonCanonicalVarint), "got {error}");
}

#[test]
fn test_open_rejects_a_value_0_varuint_above_64_bits() {
    let sealed = container_1_values(
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &one_value(&value_bytes(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
        ])),
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert!(matches!(error, Error::NonCanonicalVarint), "got {error}");
}

#[test]
fn test_open_rejects_a_purpose_that_does_not_open() {
    // the purpose bytes of the schema version 2 of the wrapped value
    let sealed = sealed(
        0x01,
        &[0x02, 0x00, 0x07],
        &FAMILY_0,
        &one_value(&value_bytes(&[0x13])),
        &list(&[&[0x00, 0x00], &[0x00, 0x00], &CHECK_EQ]),
        &EMPTY_LIST,
    );
    let error = Multiproof::<Id, Id>::open(&sealed).unwrap_err();
    assert_wire_kind(&error, DecodeErrorKind::UnsupportedVersion);
}

/// the wire decode kind of one wire rejection of the container
fn assert_wire_kind(error: &Error, kind: DecodeErrorKind) {
    match error {
        Error::Wire(WireError::Decode(decode)) => assert_eq!(decode.kind(), kind),
        error => panic!("expected a wire rejection, got {error}"),
    }
}

/// assembles the sealed bytes of a container of the given parts: the
/// schema version of the header, the purpose `data` and the family
/// `data` of the lengths of the slices, the value list, the verifier
/// instruction list, and an empty prover list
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

/// the purpose `Id(1)`, the family `Id(0)`, the given value table, the
/// given verifier instruction list, and an empty prover list
fn container_1_parts(verifier: &[u8]) -> Vec<u8> {
    container_1_values(verifier, &one_value(&value_bytes(&[0x13])))
}

/// the given value table on the container of the sigil value 0
fn container_1_values(verifier: &[u8], values: &[u8]) -> Vec<u8> {
    sealed(0x01, &PURPOSE_1, &FAMILY_0, values, verifier, &EMPTY_LIST)
}

/// the `bytes` entry of the value union: the union tag `0`, the length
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
