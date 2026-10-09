// SPDX-License-Identifier: Apache-2.0
//! Multiproof wire serialization integration tests
#![allow(clippy::explicit_iter_loop)]

use multi_codec::Codec;
use multi_proof::{AttrId, Builder, Multiproof};
use multi_sig::SIG_CODECS;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::CodecInfo;

/// Every built-in proof-system codec roundtrips through the wire format
/// losslessly: identical after decode, and byte-identical when re-encoded.
#[test]
fn test_all_proof_codecs_wire_roundtrip() {
    for codec in SIG_CODECS {
        let mp = Builder::new(codec)
            .with_comment("roundtrip")
            .with_proof_data(&[0x42u8; 64])
            .with_proof_role(0x01)
            .with_role_name("site")
            .try_build()
            .unwrap();
        assert_eq!(mp.codec(), codec);

        let bytes: Vec<u8> = mp.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, mp);

        let reencoded: Vec<u8> = decoded.into();
        assert_eq!(reencoded, bytes);
    }
}

/// The `XEdDSA` multi-signature proof-system codec roundtrips through the
/// wire format byte-identically.
#[test]
fn test_xeddsa_msig_wire_roundtrip() {
    let mp = Builder::new(Codec::XeddsaMsig)
        .with_comment("xeddsa")
        .with_proof_data(&[0xA5u8; 32])
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&[0x13u8; 32])
        .try_build()
        .unwrap();

    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// A site-local proof system rides the `identity` codec and identifies
/// itself through the algorithm-name attribute; it roundtrips through the
/// wire format byte-identically like the built-in codecs.
#[test]
fn test_identity_codec_wire_roundtrip() {
    let mp = Builder::new(Codec::Identity)
        .with_comment("site-local")
        .with_proof_data(&[0xA5u8; 32])
        .with_algorithm_name("site-proof-v1")
        .with_proof_role(0x2000_0000)
        .with_role_name("signer")
        .try_build()
        .unwrap();

    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    assert_eq!(
        decoded
            .attributes
            .get(&AttrId::AlgorithmName)
            .map(Vec::as_slice),
        Some(&b"site-proof-v1"[..]),
    );

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// Trailing bytes after a complete container surface in the remainder of
/// `TryDecodeFrom`, following the family convention.
#[test]
fn test_decode_trailing_data() {
    let mp = Builder::new(Codec::EddsaMsig)
        .with_proof_data(b"trailing test")
        .try_build()
        .unwrap();

    let mut bytes: Vec<u8> = mp.clone().into();
    bytes.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    assert_eq!(remaining, &[0xAA, 0xBB, 0xCC]);
}

/// The null container roundtrips through the wire format with empty
/// trailing bytes.
#[test]
fn test_empty_container_decode() {
    let mp = Multiproof::null();
    assert!(mp.is_null());

    let bytes: Vec<u8> = mp.clone().into();
    let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    let empty: &[u8] = &[];
    assert_eq!(remaining, empty);

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// Equality is structural and clone is equal.
#[test]
fn test_equality_and_clone() {
    let mp1 = Builder::new(Codec::EddsaMsig)
        .with_comment("equality")
        .with_proof_data(&[1u8; 16])
        .try_build()
        .unwrap();
    let mp2 = Builder::new(Codec::EddsaMsig)
        .with_comment("equality")
        .with_proof_data(&[1u8; 16])
        .try_build()
        .unwrap();
    assert_eq!(mp1, mp2);

    let clone = mp1.clone();
    assert_eq!(clone, mp1);
    assert_eq!(clone, mp2);

    let mp3 = Builder::new(Codec::EddsaMsig)
        .with_comment("different")
        .with_proof_data(&[1u8; 16])
        .try_build()
        .unwrap();
    assert_ne!(mp1, mp3);
}

/// The container passes a JSON roundtrip unchanged: the human-readable
/// serde path encodes attributes by name.
#[cfg(feature = "serde")]
#[test]
fn test_serde_json_roundtrip() {
    let mp = Builder::new(Codec::EddsaMsig)
        .with_comment("integration")
        .with_proof_data(&[0x42u8; 16])
        .with_role_name("site")
        .try_build()
        .unwrap();

    let text = serde_json::to_string(&mp).unwrap();
    let decoded: Multiproof = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded, mp);
}

/// The container passes a binary CBOR roundtrip unchanged and reconstructs
/// the exact canonical wire bytes.
#[cfg(feature = "serde")]
#[test]
fn test_serde_cbor_roundtrip() {
    let mp = Builder::new(Codec::EddsaMsig)
        .with_comment("integration")
        .with_proof_data(&[0xA5u8; 16])
        .with_key_purpose(0)
        .try_build()
        .unwrap();

    let wire: Vec<u8> = mp.clone().into();
    let mut buf = Vec::new();
    ciborium::into_writer(&mp, &mut buf).unwrap();
    let decoded: Multiproof = ciborium::from_reader(buf.as_slice()).unwrap();
    assert_eq!(decoded, mp);

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, wire);
}

/// The null multiproof roundtrips through JSON.
#[cfg(feature = "serde")]
#[test]
fn test_null_multiproof_serde_json() {
    let mp = Multiproof::null();
    let text = serde_json::to_string(&mp).unwrap();
    let decoded: Multiproof = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded, mp);
    assert!(decoded.is_null());
}
