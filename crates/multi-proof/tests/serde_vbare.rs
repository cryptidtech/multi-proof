// SPDX-License-Identifier: Apache-2.0

//! The serde pass of the sealed VBARE wire form
//!
//! Binary formats carry one byte string: the sealed bytes of
//! [`Multiproof::seal`], whose open rejects a truncated input, trailing
//! bytes, an unsupported version, a varuint that is not in its
//! shortest form, a varuint above 64 bits, and a container rule outside
//! the wire. A human-readable format carries the struct of the five
//! named fields, whose transcript fields are the multibase strings of
//! the sealed bytes of the transcripts. This target needs the `serde`
//! and `vbare` features.

use ::vbare::{DecodeError, DecodeErrorKind};
use multi_base::{Base, encode};
use multi_codec::Codec;
use multi_proof::serde::vbare::VbareValue;
use multi_proof::{Builder, Multiproof, PublicValue, Reference};
use multi_transcript::{Instruction, ValueIndex};
use multi_util::serde::vbare::WireError;

/// the purpose or family value of the test containers: the sealed
/// bytes of the schema version `1` and one value octet, and the inner
/// decimal form of the readable serde pass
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

/// a container with a prover transcript that signs the challenge
/// under the handle reference of the table
fn prover() -> Multiproof<Id, Id> {
    Builder::new(Id(1), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![
            PublicValue::Bytes(b"sign-message".to_vec()),
            PublicValue::Bytes(b"0x40".to_vec()),
            PublicValue::Bytes(b"handle".to_vec()),
        ])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Squeeze,
            Instruction::Push(ValueIndex::new(2)),
            Instruction::CheckPreimage,
        ])
        .prover(vec![
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Squeeze,
            Instruction::Push(ValueIndex::new(3)),
            Instruction::Sign,
        ])
        .try_build()
        .unwrap()
}

/// a container with no prover transcript, one public value of a
/// reference, and one detached-signature check
fn verifier() -> Multiproof<Id, Id> {
    Builder::new(Id(1), Id(0))
        .hash(Codec::Sha2512)
        .public_values(vec![
            PublicValue::Bytes(b"sign-message".to_vec()),
            PublicValue::Bytes(b"0x40".to_vec()),
            PublicValue::Bytes(b"proof".to_vec()),
            PublicValue::Bytes(b"key".to_vec()),
            PublicValue::Reference(Reference::new("handle".to_string()).unwrap()),
        ])
        .verifier(vec![
            Instruction::Push(ValueIndex::new(3)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Squeeze,
            Instruction::Push(ValueIndex::new(5)),
            Instruction::CheckDetachedSignature,
        ])
        .try_build()
        .unwrap()
}

/// the multibase string of one byte string, the form of the readable
/// byte fields
fn multibase(bytes: &[u8]) -> String {
    encode(Base::Base58Btc, bytes).expect("base58btc encoding is valid")
}

/// frame one sealed payload behind a varuint length, as the
/// schema-less binary decoders `postcard` and `serde_bare` frame a
/// byte string
///
/// Every fixture seals below 128 octets, so the shortest varuint of
/// the length is the one octet.
fn framed(sealed: &[u8]) -> Vec<u8> {
    assert!(sealed.len() < 128, "the fixture seal stays in one octet");
    let mut out = Vec::with_capacity(sealed.len() + 1);
    out.push(u8::try_from(sealed.len()).unwrap());
    out.extend_from_slice(sealed);
    out
}

// the binary formats carry the sealed bytes

#[test]
fn test_binary_carries_the_sealed_bytes() {
    for mp in [prover(), verifier()] {
        let sealed = mp.seal().unwrap();

        // postcard carries the varuint length, then the sealed bytes
        let bytes = postcard::to_stdvec(&mp).unwrap();
        assert_eq!(bytes, framed(&sealed));
        assert_eq!(
            postcard::from_bytes::<Multiproof<Id, Id>>(&bytes).unwrap(),
            mp,
            "the binary serde form round-trips the sealed bytes"
        );

        // the bare form carries the same framing
        let bytes = serde_bare::to_vec(&mp).unwrap();
        assert_eq!(bytes, framed(&sealed));
        assert_eq!(
            serde_bare::from_slice::<Multiproof<Id, Id>>(&bytes).unwrap(),
            mp
        );
    }
}

#[test]
fn test_serde_cborium_carries_the_sealed_bytes() {
    for mp in [prover(), verifier()] {
        let sealed = mp.seal().unwrap();
        let mut bytes = Vec::new();
        ciborium::into_writer(&mp, &mut bytes).unwrap();

        // the cbor byte string carries the sealed bytes of the container
        assert!(bytes.ends_with(&sealed));
        assert_eq!(
            ciborium::from_reader::<Multiproof<Id, Id>, _>(bytes.as_slice()).unwrap(),
            mp
        );
    }
}

// the readable form carries the sealed transcripts

#[test]
fn test_readable_fields() {
    let json = serde_json::to_string(&verifier()).unwrap();

    // the wrapped values carry the inner decimal form
    assert!(json.contains("\"purpose\":1"), "purpose: {json}");
    assert!(json.contains("\"family\":0"), "family: {json}");

    // the transcript fields carry the multibase strings of the sealed
    // bytes, and the absent prover carries the null
    let sealed = multibase(&verifier().verifier_transcript().seal());
    assert!(
        json.contains(&format!("\"verifier\":\"{sealed}\"")),
        "{json}"
    );
    assert!(json.contains("\"prover\":null"), "prover: {json}");

    // the encoded value of the sigil entry stays first
    let sigil = multibase(&[0x13]);
    assert!(
        json.contains(&format!("{{\"bytes\":\"{sigil}\"}}")),
        "{json}"
    );
    assert!(
        json.contains("\"reference\":\"handle\""),
        "reference: {json}"
    );
}

#[test]
fn test_readable_json_round_trip() {
    for mp in [prover(), verifier()] {
        let json = serde_json::to_string(&mp).unwrap();
        assert_eq!(
            serde_json::from_str::<Multiproof<Id, Id>>(&json).unwrap(),
            mp
        );
    }
}

#[test]
fn test_readable_yaml_round_trip() {
    for mp in [prover(), verifier()] {
        let s = yaml_serde::to_string(&mp).unwrap();
        assert_eq!(yaml_serde::from_str::<Multiproof<Id, Id>>(&s).unwrap(), mp);
    }
}

#[test]
fn test_readable_toml_round_trip() {
    // the toml map carries the prover field as a key, so the container
    // with proof data round-trips
    let s = toml::to_string(&prover()).unwrap();
    assert_eq!(toml::from_str::<Multiproof<Id, Id>>(&s).unwrap(), prover());

    // the toml map drops the null of the absent prover, so the de of
    // the verifier container rejects the missing field
    let s = toml::to_string(&verifier()).unwrap();
    let err = toml::from_str::<Multiproof<Id, Id>>(&s)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("missing field `prover`"),
        "missing prover: {err}"
    );
}

// the rejection rules through the serde paths

#[test]
fn test_reject_missing_and_unknown_fields() {
    let json = serde_json::to_string(&prover()).unwrap();

    // the readable map requires every field
    let no_family = json.replacen("\"family\":0,", "", 1);
    let err = serde_json::from_str::<Multiproof<Id, Id>>(&no_family)
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing field `family`"), "missing: {err}");

    // and rejects a field outside the five field names
    let with_role = json.replacen("\"purpose\":", "\"role\":1,\"purpose\":", 1);
    let err = serde_json::from_str::<Multiproof<Id, Id>>(&with_role)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown field"), "unknown field: {err}");
}

#[test]
fn test_reject_unknown_value_variant() {
    let json = serde_json::to_string(&prover()).unwrap();
    let bad_values = json.replacen("{\"bytes\":", "{\"squeeze\":", 1);
    let err = serde_json::from_str::<Multiproof<Id, Id>>(&bad_values)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown variant"), "variant key: {err}");
}

#[test]
fn test_reject_a_transcript_string_outside_multibase() {
    let json = serde_json::to_string(&prover()).unwrap();
    let bad = json.replacen("\"verifier\":\"", "\"verifier\":\"$invalid", 1);
    let err = serde_json::from_str::<Multiproof<Id, Id>>(&bad)
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid multibase"), "multibase: {err}");
}

#[test]
fn test_reject_a_truncated_sealed_transcript() {
    let wire = prover().verifier_transcript().seal();
    let truncated = multibase(&wire[..wire.len() - 1]);
    let json = serde_json::to_string(&prover()).unwrap();
    let bad = json.replace(&multibase(&wire), &truncated);
    let err = serde_json::from_str::<Multiproof<Id, Id>>(&bad)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("ended inside a value"),
        "truncated wire: {err}"
    );
}

#[test]
fn test_reject_an_unknown_version_through_the_binary_form() {
    // the sealed bytes of the version two stay well-formed BARE, so
    // the framing of the envelope rejects them
    for mp in [prover(), verifier()] {
        let mut unknown = mp.seal().unwrap();
        unknown[0] = 0x02;
        let framed = framed(&unknown);
        let err = postcard::from_bytes::<Multiproof<Id, Id>>(&framed).unwrap_err();
        assert!(
            matches!(err, postcard::Error::SerdeDeCustom),
            "postcard: {err:?}"
        );
        let err = serde_bare::from_slice::<Multiproof<Id, Id>>(&framed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("version"), "bare: {err}");
    }
}

#[test]
fn test_reject_trailing_bytes_through_the_binary_form() {
    for mp in [prover(), verifier()] {
        let mut sealed = mp.seal().unwrap();
        sealed.push(0xff);
        let framed = framed(&sealed);
        assert!(postcard::from_bytes::<Multiproof<Id, Id>>(&framed).is_err());
        assert!(serde_bare::from_slice::<Multiproof<Id, Id>>(&framed).is_err());
    }
}
