// SPDX-License-Identifier: Apache-2.0
//! Multiproof wire serialization integration tests
#![allow(clippy::explicit_iter_loop)]

use multi_codec::Codec;
use multi_proof::{AttrId, Builder, Error, Multiproof, MultiproofError, ProofRole};
use multi_trait::{Null, TryDecodeFrom};
use multi_transcript::TranscriptMode;
use multi_util::CodecInfo;

/// the raw wire id of a site-local role used by these tests
const SITE_LOCAL_ID: u64 = 1 << 32;

/// a deterministic X25519 public key in canonical `Multikey` wire form,
/// derived from a fixed private-key byte set
fn x25519_pub_multikey() -> Vec<u8> {
    use multi_key::{Builder as MkBuilder, ViewBuilder};

    let sk = MkBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap();
    let conv = ViewBuilder::new(&sk).conv().build().unwrap();
    conv.to_public_key().unwrap().into()
}

/// a complete authorization statement builder for `codec`
fn authorization(codec: Codec, comment: &str) -> Builder {
    let mut freshness = [0u8; 32];
    freshness[0] = 0xF0;
    Builder::new(codec)
        .with_comment(comment)
        .with_proof_data(&[0x42u8; 64])
        .with_proof_role(0)
        .with_freshness(&freshness)
        .with_scheme_suite(
            multi_proof::registry::suite_for_proof_codec(codec)
                .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
                .suite,
        )
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

/// a complete key-publication statement builder for `codec`: the X25519
/// key facts and the application context of the published key
fn key_publication(codec: Codec, comment: &str) -> Builder {
    let public_key = x25519_pub_multikey();
    Builder::new(codec)
        .with_comment(comment)
        .with_proof_data(&[0x42u8; 64])
        .with_proof_role(1)
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&public_key)
        .with_context(&b"path"[..])
        .with_freshness(&[0u8; 32])
        .with_scheme_suite(
            multi_proof::registry::suite_for_proof_codec(codec)
                .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
                .suite,
        )
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

/// a complete statement padded with `junk`: the same padded byte string the
/// strict conversion and remainder-contract tests share
fn padded_statement(junk: &[u8]) -> (Multiproof, Vec<u8>) {
    let mp = authorization(Codec::EddsaMsig, "trailing test")
        .try_build()
        .unwrap();
    let mut bytes: Vec<u8> = mp.clone().into();
    bytes.extend_from_slice(junk);
    (mp, bytes)
}

/// Every proof-system codec of the statement protocol roundtrips through
/// the wire format losslessly: identical after decode, and byte-identical
/// when re-encoded. Each codec carries a proof role its registered suite
/// role table allows: the authorization role for the suites that admit
/// it, the key-publication role otherwise. Signature codecs outside the
/// registry, such as the BLS12-381 G1 one, cannot carry a statement and
/// stay outside this loop.
#[test]
fn test_all_proof_codecs_wire_roundtrip() {
    for codec in multi_proof::PROOF_CODECS {
        let suite = multi_proof::registry::suite_for_proof_codec(codec)
            .unwrap_or_else(|| panic!("no registered suite for {codec:?}"));
        let builder = if suite.roles.allows(ProofRole::Authorization) {
            authorization(codec, "roundtrip")
        } else {
            key_publication(codec, "roundtrip")
        };
        let mp = builder.try_build().unwrap();
        assert_eq!(mp.codec(), codec);

        let bytes: Vec<u8> = mp.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, mp);

        let reencoded: Vec<u8> = decoded.into();
        assert_eq!(reencoded, bytes);
    }
}

/// The `XEdDSA` multi-signature proof-system codec roundtrips through the
/// wire format byte-identically as a complete key-publication statement.
#[test]
fn test_xeddsa_msig_wire_roundtrip() {
    let public_key = x25519_pub_multikey();
    let mp = Builder::new(Codec::XeddsaMsig)
        .with_comment("xeddsa")
        .with_proof_data(&[0xA5u8; 32])
        .with_proof_role(1)
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&public_key)
        .with_context(&b"path"[..])
        .with_freshness(&[0u8; 32])
        .with_scheme_suite("xeddsa-x25519-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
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
        .with_proof_role(SITE_LOCAL_ID + 7)
        .with_role_name("signer")
        .with_transcript_mode(TranscriptMode::ACTIVE)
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
    let mp = authorization(Codec::EddsaMsig, "trailing test")
        .try_build()
        .unwrap();

    let mut bytes: Vec<u8> = mp.clone().into();
    bytes.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    assert_eq!(remaining, &[0xAA, 0xBB, 0xCC]);
}

/// The strict `TryFrom` conversion rejects the complete statement padded
/// with junk bytes and reports the junk length as the trailing count.
#[test]
fn test_try_from_rejects_trailing_bytes() {
    let (_, bytes) = padded_statement(&[0xAA, 0xBB, 0xCC]);

    let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::TrailingBytes(3))),
        "unexpected error: {err:?}"
    );
}

/// The same padded byte string keeps the streaming remainder contract:
/// `TryDecodeFrom` returns the identical container and the exact junk
/// slice as its remainder instead of failing.
#[test]
fn test_try_decode_from_keeps_trailing_bytes() {
    let (mp, bytes) = padded_statement(&[0xAA, 0xBB, 0xCC]);

    let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    assert_eq!(remaining, &[0xAA, 0xBB, 0xCC]);
}

/// The null container padded with junk fails the strict conversion the
/// same way a full statement does.
#[test]
fn test_try_from_rejects_trailing_bytes_null() {
    let mut bytes: Vec<u8> = Multiproof::null().into();
    bytes.extend_from_slice(&[0xFF]);

    let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::TrailingBytes(1))),
        "unexpected error: {err:?}"
    );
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

/// A non-null decoded container must satisfy the statement rules: a wire
/// form without the role attribute is rejected at decode.
#[test]
fn test_incomplete_statement_decode_rejected() {
    let partial = authorization(Codec::EddsaMsig, "incomplete")
        .try_build()
        .unwrap();

    // drop the freshness attribute from the wire form
    let mut partial = partial;
    partial.attributes.remove(&AttrId::Freshness);
    let bytes: Vec<u8> = partial.into();

    let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            multi_proof::Error::Multiproof(multi_proof::MultiproofError::MissingAttribute(
                AttrId::Freshness
            ))
        ),
        "unexpected error: {err:?}"
    );
}

/// An authorization-role statement over the `XEdDSA` suite rejects at the
/// build: the registered `xeddsa-x25519-v1` row allows the
/// key-publication role only.
#[test]
fn test_role_not_allowed_rejects_at_build() {
    let err = Builder::new(Codec::XeddsaMsig)
        .with_proof_data(&[0xA5u8; 32])
        .with_proof_role(0)
        .with_freshness(&[0u8; 32])
        .with_scheme_suite("xeddsa-x25519-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap_err();

    let Error::Multiproof(MultiproofError::RoleNotAllowed { suite, role }) = err else {
        panic!("unexpected error: {err:?}");
    };
    assert_eq!(suite, "xeddsa-x25519-v1");
    assert_eq!(role, ProofRole::Authorization);
}

/// An authorization-role statement over the `XEdDSA` suite rejects at the
/// decode too: flipping the proof role of a well-formed key-publication
/// statement to the authorization role fails the same registered role
/// table over raw wire bytes.
#[test]
fn test_role_not_allowed_rejects_at_decode() {
    let valid: Multiproof = key_publication(Codec::XeddsaMsig, "role flip")
        .try_build()
        .unwrap();

    let mut flipped = valid;
    flipped.attributes.insert(AttrId::ProofRole, vec![0x00]);
    let bytes: Vec<u8> = flipped.into();

    let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();

    let Error::Multiproof(MultiproofError::RoleNotAllowed { suite, role }) = err else {
        panic!("unexpected error: {err:?}");
    };
    assert_eq!(suite, "xeddsa-x25519-v1");
    assert_eq!(role, ProofRole::Authorization);
}

/// Equality is structural and clone is equal.
#[test]
fn test_equality_and_clone() {
    let mp1 = authorization(Codec::EddsaMsig, "equality")
        .try_build()
        .unwrap();
    let mp2 = authorization(Codec::EddsaMsig, "equality")
        .try_build()
        .unwrap();
    assert_eq!(mp1, mp2);

    let clone = mp1.clone();
    assert_eq!(clone, mp1);
    assert_eq!(clone, mp2);

    let mp3 = authorization(Codec::EddsaMsig, "different")
        .try_build()
        .unwrap();
    assert_ne!(mp1, mp3);
}

/// The container passes a JSON roundtrip unchanged: the human-readable
/// serde path encodes attributes by name.
#[cfg(feature = "serde")]
#[test]
fn test_serde_json_roundtrip() {
    let mp = authorization(Codec::EddsaMsig, "integration")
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
    use ciborium::into_writer;

    let mp = authorization(Codec::EddsaMsig, "integration")
        .with_key_purpose(0)
        .try_build()
        .unwrap();

    let wire: Vec<u8> = mp.clone().into();
    let mut buf = Vec::new();
    into_writer(&mp, &mut buf).unwrap();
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
