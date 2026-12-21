// SPDX-License-Identifier: Apache-2.0

//! The serde pass of the multiformats wire form: the binary formats
//!
//! Binary formats carry one byte string: the canonical container wire
//! of [`Multiproof::encode`], whose strict decode rejects octets behind
//! the prover transcript and every deviation from the container rules,
//! so one serialized value is one Multiproof. This target needs the
//! `serde` and `multiformats` features.

use multi_proof::{
    Builder, Multiproof, PublicValue, Reference, SIGIL, multiproof::CONTAINER_VERSION,
};
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::{Instruction, ValueIndex};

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

/// frame one container wire payload behind a varuint length, as the
/// schema-less binary decoders `postcard` and `serde_bare` frame a
/// byte string
fn framed(wire: &[u8]) -> Vec<u8> {
    let mut out = wire.len().encode_into();
    out.extend_from_slice(wire);
    out
}

/// both shapes round-trip through the binary cbor form, which
/// carries the canonical wire bytes
#[test]
fn test_serde_cborium() {
    for mp in [prover(), verifier()] {
        let mut bytes = Vec::new();
        ciborium::into_writer(&mp, &mut bytes).unwrap();
        assert_eq!(
            ciborium::from_reader::<Multiproof<u8, u8>, _>(bytes.as_slice()).unwrap(),
            mp
        );
    }
}

/// both shapes round-trip through the binary bare form, which
/// carries the canonical wire bytes
#[test]
fn test_serde_bare() {
    for mp in [prover(), verifier()] {
        let bytes = serde_bare::to_vec(&mp).unwrap();
        assert_eq!(
            serde_bare::from_slice::<Multiproof<u8, u8>>(&bytes).unwrap(),
            mp
        );
    }
}

/// both shapes round-trip through the binary postcard form, which
/// carries the canonical wire bytes
#[test]
fn test_serde_postcard() {
    for mp in [prover(), verifier()] {
        let bytes = postcard::to_stdvec(&mp).unwrap();
        assert_eq!(
            postcard::from_bytes::<Multiproof<u8, u8>>(&bytes).unwrap(),
            mp
        );
    }
}

/// the binary forms carry the canonical wire: the postcard and bare
/// payloads sit behind their varuint length prefixes, and the cbor
/// payload ends with the wire, so no readable framing reaches the
/// byte string
#[test]
fn test_binary_wire_payloads() {
    for mp in [prover(), verifier()] {
        let wire = mp.encode();
        let mut cbor = Vec::new();
        ciborium::into_writer(&mp, &mut cbor).unwrap();
        assert!(cbor.ends_with(wire.as_slice()), "cbor payload: {cbor:?}");
        let bytes = postcard::to_stdvec(&mp).unwrap();
        let (len, rest) = usize::try_decode_from(bytes.as_slice()).unwrap();
        assert_eq!(len, wire.len());
        assert_eq!(rest, wire.as_slice());
        let bytes = serde_bare::to_vec(&mp).unwrap();
        let (len, rest) = usize::try_decode_from(bytes.as_slice()).unwrap();
        assert_eq!(len, wire.len());
        assert_eq!(rest, wire.as_slice());
    }
}

/// the binary form rejects the retired version-65 wire through the
/// strict decode of the byte payload
#[test]
fn test_reject_stale_container_version() {
    // 65 < 128, so the version varuint is the single octet behind
    // the four-octet sigil
    const _: () = assert!(CONTAINER_VERSION < 128);
    let version_at = Vec::<u8>::from(SIGIL).len();
    assert_eq!(version_at, 4, "sigil varuint length");
    let mut stale = prover().encode();
    assert_eq!(
        stale[version_at],
        u8::try_from(CONTAINER_VERSION).unwrap(),
        "version octet behind the sigil"
    );
    stale[version_at] = 65;
    let framed = framed(stale.as_slice());
    let err = postcard::from_bytes::<Multiproof<u8, u8>>(&framed).unwrap_err();
    assert!(
        matches!(err, postcard::Error::SerdeDeCustom),
        "postcard reject: {err:?}"
    );
    let err = serde_bare::from_slice::<Multiproof<u8, u8>>(&framed)
        .unwrap_err()
        .to_string();
    assert!(err.contains("container version"), "bare reject: {err}");
}

/// the strict binary form rejects octets after the prover
/// transcript
#[test]
fn test_reject_trailing_octets() {
    let mut wire = prover().encode();
    wire.push(0xff);
    let framed = framed(wire.as_slice());
    assert!(postcard::from_bytes::<Multiproof<u8, u8>>(&framed).is_err());
    let err = serde_bare::from_slice::<Multiproof<u8, u8>>(&framed)
        .unwrap_err()
        .to_string();
    assert!(err.contains("trailing octets"), "trailing: {err}");
}

/// the container wire carries the sigil of the registry behind the
/// container version: the four-octet canonical varuint of the code
#[test]
fn test_binary_fixture_carries_the_sigil_prefix() {
    let sigil = Vec::<u8>::from(SIGIL);
    assert_eq!(sigil.len(), 4, "sigil varuint length");
    let wire = prover().encode();
    assert!(wire.starts_with(&sigil), "sigil prefix: {wire:?}");
    assert_eq!(wire[sigil.len()], u8::try_from(CONTAINER_VERSION).unwrap());
}

/// the sigil is the `MultiproofEvidence` codec of the registry
#[test]
fn test_binary_fixture_sigil_code() {
    assert_eq!(u64::from(SIGIL), 0xd0_4001);
}
