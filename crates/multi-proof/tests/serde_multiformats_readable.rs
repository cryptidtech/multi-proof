// SPDX-License-Identifier: Apache-2.0

//! The serde pass of the multiformats wire form: the human-readable
//! formats
//!
//! A human-readable serializer gets a struct of exactly five named
//! fields: the purpose and the family, each within the serde form of
//! its own type, the full table of public values, as externally tagged
//! entries whose byte strings are multibase-encoded under base58btc,
//! the verifier transcript, as the multibase string of the transcript
//! wire, and the prover transcript, as the same string form or `null`
//! when the transcript is empty. The public-value field carries the
//! value-0 hash sigil of the container as its first entry, so the field
//! pins the whole table of the container: the deserializer strips the
//! sigil entry and names it through the builder again. This target
//! needs the `serde` and `multiformats` features.

use multi_base::{Base, encode};
use multi_proof::{Builder, Multiproof, PublicValue, Reference};
use multi_transcript::{Instruction, ValueIndex};

// the SHA2-512 code, the default hash sigil of the fixtures
const SHA2_512: u8 = 0x13;

/// a container with a prover transcript that signs the challenge
/// under the handle reference of the table
fn prover() -> Multiproof<u8, u8> {
    Builder::new(1u8, 0u8)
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
fn verifier() -> Multiproof<u8, u8> {
    Builder::new(1u8, 0u8)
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

/// the readable json form pins the five field names, the field
/// order, the variant keys, the value-0 entry of the whole table,
/// and the multibase strings
#[test]
fn test_readable_fields() {
    let message = multibase(b"sign-message");
    let plain = multibase(b"0x40");
    let handle = multibase(b"handle");
    let sigil = multibase(&[SHA2_512]);
    let verifier_wire = multibase(&prover().verifier_transcript().encode());
    let prover_wire = multibase(&prover().prover_transcript().unwrap().encode());
    let expected = format!(
        "{{\"purpose\":1,\"family\":0,\"public_values\":[{{\"bytes\":\"{sigil}\"}},\
         {{\"bytes\":\"{message}\"}},{{\"bytes\":\"{plain}\"}},\
         {{\"bytes\":\"{handle}\"}}],\"verifier\":\"{verifier_wire}\",\
         \"prover\":\"{prover_wire}\"}}"
    );
    let json = serde_json::to_string(&prover()).unwrap();
    assert_eq!(json, expected, "prover field layout");
    assert!(json.contains("\"bytes\":\"z"), "multibase prefix: {json}");
    let sigil = multibase(&[SHA2_512]);
    let message = multibase(b"sign-message");
    let proof = multibase(b"proof");
    let key = multibase(b"key");
    let plain = multibase(b"0x40");
    let verifier_wire = multibase(&verifier().verifier_transcript().encode());
    let expected = format!(
        "{{\"purpose\":1,\"family\":0,\"public_values\":[{{\"bytes\":\"{sigil}\"}},\
         {{\"bytes\":\"{message}\"}},{{\"bytes\":\"{plain}\"}},\
         {{\"bytes\":\"{proof}\"}},{{\"bytes\":\"{key}\"}},\
         {{\"reference\":\"handle\"}}],\"verifier\":\"{verifier_wire}\",\
         \"prover\":null}}"
    );
    let json = serde_json::to_string(&verifier()).unwrap();
    assert_eq!(json, expected, "verifier field layout");
    assert!(json.contains("\"prover\":null"), "null prover: {json}");
    assert!(json.contains("\"reference\":"), "reference variant: {json}");
}

/// one multibase string encodes its bytes under the base58btc prefix
#[test]
fn test_multibase_entries() {
    let json = serde_json::to_string(&verifier()).unwrap();
    assert!(
        json.contains("\"reference\":\"handle\""),
        "reference: {json}"
    );
    // bytes of the sigil entry carry the multibase of the varuint
    let sigil = multibase(&[SHA2_512]);
    assert!(sigil.starts_with('z'), "multibase prefix: {sigil}");
}

/// both shapes round-trip through the readable json form
#[test]
fn test_serde_json() {
    for mp in [prover(), verifier()] {
        let json = serde_json::to_string(&mp).unwrap();
        assert_eq!(
            serde_json::from_str::<Multiproof<u8, u8>>(&json).unwrap(),
            mp
        );
    }
}

/// both shapes round-trip through the readable yaml form
#[test]
fn test_serde_yaml() {
    for mp in [prover(), verifier()] {
        let s = yaml_serde::to_string(&mp).unwrap();
        assert_eq!(yaml_serde::from_str::<Multiproof<u8, u8>>(&s).unwrap(), mp);
    }
}

/// the container with proof data round-trips through the readable
/// toml form, which carries no null for an empty prover transcript
#[test]
fn test_serde_toml() {
    let s = toml::to_string(&prover()).unwrap();
    assert_eq!(toml::from_str::<Multiproof<u8, u8>>(&s).unwrap(), prover());
}

/// the readable map form rejects a field outside the five field
/// names, such as the removed role of the one-transcript container
#[test]
fn test_reject_unknown_field() {
    let json = serde_json::to_string(&prover()).unwrap();
    let with_role = json.replacen("\"purpose\":", "\"role\":\"prover\",\"purpose\":", 1);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&with_role)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown field"), "unknown field: {err}");
}

/// the readable map form requires every field, and a second copy of
/// one field rejects
#[test]
fn test_reject_missing_and_duplicate_fields() {
    let json = serde_json::to_string(&prover()).unwrap();
    let no_family = json.replacen("\"family\":0,", "", 1);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&no_family)
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing field `family`"), "missing: {err}");
    let twice = format!("{{\"purpose\":1,{}", json.trim_start_matches('{'));
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&twice)
        .unwrap_err()
        .to_string();
    assert!(err.contains("duplicate field"), "duplicate: {err}");
}

/// the readable map form rejects an entry whose variant key is
/// outside the tag set
#[test]
fn test_reject_unknown_value_variant() {
    let json = serde_json::to_string(&prover()).unwrap();
    let bad_values = json.replacen("{\"bytes\":", "{\"squeeze\":", 1);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&bad_values)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown variant"), "variant key: {err}");
}

/// the readable map form rejects a transcript string that is no or
/// not-decodable multibase
#[test]
fn test_reject_bad_multibase_transcript() {
    let json = serde_json::to_string(&prover()).unwrap();
    let prover_wire = multibase(&prover().prover_transcript().unwrap().encode());
    for transcript in ["$invalid", "z0OIl"] {
        let bad = json.replace(&prover_wire, transcript);
        let err = serde_json::from_str::<Multiproof<u8, u8>>(&bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid multibase"), "multibase: {err}");
    }
}

/// the readable map form rejects a transcript wire that ends inside
/// the instruction framing
#[test]
fn test_reject_truncated_transcript_wire() {
    let wire = prover().verifier_transcript().encode();
    let truncated = multibase(&wire[..wire.len() - 1]);
    let json = serde_json::to_string(&prover()).unwrap();
    let bad = json.replace(&multibase(&wire), &truncated);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&bad)
        .unwrap_err()
        .to_string();
    assert!(err.contains("framing"), "truncated wire: {err}");
}

/// the readable map form rejects a value-0 entry that is no
/// multihash function sigil, and one that is a reference
#[test]
fn test_reject_bad_value_zero() {
    let json = serde_json::to_string(&prover()).unwrap();
    let sigil = multibase(&[SHA2_512]);
    let not_a_hash = multibase(&[0x40]);
    let bad = json.replace(&sigil, &not_a_hash);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&bad)
        .unwrap_err()
        .to_string();
    assert!(err.contains("multihash"), "value 0: {err}");
    let reference_zero = format!("{{\"reference\":\"{}\"}}", multibase(b"name"));
    let bad = json.replacen(&format!("{{\"bytes\":\"{sigil}\"}}"), &reference_zero, 1);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&bad)
        .unwrap_err()
        .to_string();
    assert!(err.contains("multihash"), "value 0: {err}");
}

/// the assembly path runs the builder cap: a value table of 257
/// entries rejects in the readable form
#[test]
fn test_reject_too_many_values() {
    let sigil_entry = format!("{{\"bytes\":\"{}\"}}", multibase(&[SHA2_512]));
    let entry = format!("{{\"bytes\":\"{}\"}}", multibase([0u8].as_slice()));
    // one sigil entry plus 256 byte entries: 257 table entries, one
    // above the cap after the deserializer strips the sigil entry
    let entries = (0..256)
        .map(|_| entry.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let verifier_wire = multibase(&prover().verifier_transcript().encode());
    let prover_wire = multibase(&prover().prover_transcript().unwrap().encode());
    let bad = format!(
        "{{\"purpose\":1,\"family\":0,\"public_values\":[{sigil_entry},{entries}],\
         \"verifier\":\"{verifier_wire}\",\"prover\":\"{prover_wire}\"}}"
    );
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&bad)
        .unwrap_err()
        .to_string();
    assert!(err.contains("public value count 257"), "cap: {err}");
}
