// SPDX-License-Identifier: Apache-2.0
//! Multiproof wire serialization integration tests
#![allow(clippy::explicit_iter_loop)]

use multi_codec::Codec;
use multi_proof::{
    AttrId, Builder, Error, Multiproof, MultiproofError, PROVER_SCRIPT_SIGIL, PositionContext,
    ProofKind, ProofRole, ProverScript, SIGIL, VERIFIER_SCRIPT_SIGIL, VerifierScript, statement,
};
use multi_trait::{EncodeInto, Null, TryDecodeFrom};
use multi_transcript::TranscriptMode;
use multi_util::{CodecInfo, Varbytes, Varuint};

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

// -- evidence container kinds, canonical attributes, and position values

/// a sha2-256 multihash over fixed bytes, as the CIDs of the position need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a fixed target CID over a sha2-256 multihash of the given bytes
fn fixed_cid(data: &[u8]) -> multi_cid::Cid {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::MultiproofEvidence)
        .with_hash(&fixed_multihash(data))
        .try_build()
        .unwrap()
}

/// the fixed position context of these tests: real genesis and predecessor
/// CIDs, a non-lipmaa position, and a fixed subject
fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"multiproof genesis entry"),
        prev_cid: fixed_cid(b"multiproof previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 2,
        subject: b"multiproof-subject".to_vec(),
        log_vlad: b"multiproof log vlad".to_vec(),
        update_content: b"multiproof proposal content".to_vec(),
    }
}

/// an authorization statement carrying the position attributes of the
/// fixed position
fn positioned_authorization(proof: &[u8]) -> Multiproof {
    let position = position();
    authorization(Codec::EddsaMsig, "position round trip")
        .with_proof_data(proof)
        .with_seq_no(position.seqno)
        .with_prev_cid(&position.prev_cid)
        .with_lipmaa_cid(&position.lipmaa_cid)
        .with_genesis_cid(&position.log_genesis_cid)
        .with_entry_version(position.entry_version)
        .with_protocol_version(position.protocol_version)
        .try_build()
        .unwrap()
}

/// The evidence container self-describes its kind and roundtrips the
/// position attributes of the statement: the decode is keyed by the
/// evidence sigil `0xd04001`, the kind reads the proof-role attribute, and
/// every position value rides the wire in its canonical encoding.
#[test]
fn test_evidence_container_round_trips_the_position() {
    let position = position();
    let mp = positioned_authorization(&[0x42u8; 64]);

    // the evidence sigil is the 0xd04001 multicodec of the container
    assert_eq!(SIGIL, Codec::MultiproofEvidence);
    assert_eq!(SIGIL.code(), 0xd0_4001);
    assert_eq!(mp.codec(), Codec::EddsaMsig);

    // the kind reads the proof-role attribute: raw id 0 is authorization
    assert_eq!(mp.kind().unwrap(), ProofKind::Authorization);
    assert_eq!(ProofKind::Authorization.id(), 0);
    assert_eq!(ProofKind::Authorization.role(), ProofRole::Authorization);

    // the position attributes carry the canonical encodings of the values
    assert_eq!(
        mp.attributes.get(&AttrId::SeqNo).unwrap(),
        &Vec::from(Varuint(position.seqno))
    );
    assert_eq!(
        mp.attributes.get(&AttrId::PrevCid).unwrap(),
        &position.prev_cid.encode_into()
    );
    assert_eq!(
        mp.attributes.get(&AttrId::LipmaaCid).unwrap(),
        &position.lipmaa_cid.encode_into()
    );
    assert_eq!(
        mp.attributes.get(&AttrId::GenesisCid).unwrap(),
        &position.log_genesis_cid.encode_into()
    );
    assert_eq!(
        mp.attributes.get(&AttrId::EntryVersion).unwrap(),
        &Vec::from(Varuint(position.entry_version))
    );
    assert_eq!(
        mp.attributes.get(&AttrId::ProtocolVersion).unwrap(),
        &Vec::from(Varuint(position.protocol_version))
    );

    // the wire round-trips the canonical form of the content
    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// The attribute table serializes canonically: the attributes emit in
/// ascending id order, every statement fact before the position
/// attributes, in one fixed sequence.
#[test]
fn test_attribute_order_is_canonical() {
    let mp = positioned_authorization(&[0x42u8; 64]);
    let ids: Vec<u8> = mp.attributes.keys().map(AttrId::code).collect();
    assert_eq!(
        ids.as_slice(),
        &[
            0x00, 0x01, 0x08, 0x09, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11
        ]
    );
}

/// The canonical attributes framing absorbs the proof-free statement: the
/// `wacc-pop-attrs-v1` prefix, the framed attribute count, the pairs in
/// canonical order without the proof payload, and byte forms that do not
/// depend on the construction order or the payload size.
#[test]
fn test_attribute_framing_is_canonical() {
    let mp = positioned_authorization(&[0x42u8; 64]);
    let bytes = statement::canonical_attributes(&mp);

    // the framing prefix and the framed attribute count; the count names
    // the carried attributes without the proof payload
    assert_eq!(statement::ATTRS_FRAMING, &b"wacc-pop-attrs-v1"[..]);
    let (count, mut rest) =
        Varuint::<usize>::try_decode_from(&bytes[statement::ATTRS_FRAMING.len()..]).unwrap();
    assert_eq!(count.to_inner(), 10);
    assert_eq!(mp.attributes.len(), 11);

    // the pairs emit in canonical order, and no pair carries the payload
    let mut seen: Vec<u8> = Vec::new();
    while !rest.is_empty() {
        let (id, next) = Varuint::<u8>::try_decode_from(rest).unwrap();
        let (_, next) = Varbytes::try_decode_from(next).unwrap();
        let raw = id.to_inner();
        assert_ne!(raw, AttrId::ProofData.code());
        seen.push(raw);
        rest = next;
    }
    assert_eq!(
        seen.as_slice(),
        &[0x01, 0x08, 0x09, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]
    );

    // the byte form does not depend on the construction order: the same
    // attribute values inserted through raw setters in reverse order frame
    // identically
    let mut builder = Builder::new(Codec::EddsaMsig).with_comment("position round trip");
    for (id, value) in mp.attributes.iter().rev() {
        builder = builder.with_attribute(*id, value.as_slice());
    }
    let reassembled = builder.try_build().unwrap();
    assert_eq!(statement::canonical_attributes(&reassembled), bytes);

    // two statements that differ only in their proof data frame identically
    let other = positioned_authorization(&[0xC7u8; 2048]);
    assert_ne!(mp.attributes, other.attributes);
    assert_eq!(
        statement::canonical_attributes(&other),
        statement::canonical_attributes(&mp)
    );
}

/// The canonical statement bytes are the wire form of the proof-free
/// statement: the sigil, the proof-system codec, the comment, the framed
/// count, and the pairs in canonical order, with no proof-data pair.
#[test]
fn test_canonical_statement_is_the_proof_free_wire_form() {
    let mp = positioned_authorization(&[0x42u8; 64]);
    let bytes = statement::canonical_statement(&mp);

    // the header follows the container wire production
    let (sigil, rest) = Codec::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(sigil, SIGIL);
    let (codec, rest) = Codec::try_decode_from(rest).unwrap();
    assert_eq!(codec, mp.codec());
    let (comment, rest) = Varbytes::try_decode_from(rest).unwrap();
    assert_eq!(comment.to_inner(), mp.comment.as_bytes());

    // the count and pairs carry the attribute set without the proof payload
    let (count, mut rest) = Varuint::<usize>::try_decode_from(rest).unwrap();
    assert_eq!(count.to_inner(), 10);
    let mut seen: Vec<(u8, Vec<u8>)> = Vec::new();
    while !rest.is_empty() {
        let (id, next) = Varuint::<u8>::try_decode_from(rest).unwrap();
        let (value, next) = Varbytes::try_decode_from(next).unwrap();
        seen.push((id.to_inner(), value.to_inner()));
        rest = next;
    }
    let expected: Vec<(u8, Vec<u8>)> = mp
        .attributes
        .iter()
        .filter(|(id, _)| **id != AttrId::ProofData)
        .map(|(id, value)| (id.code(), value.clone()))
        .collect();
    assert_eq!(seen, expected);
}

/// The retired statement and relay sigils of the 2.0.0 allocation report
/// their removal at decode: the container decoder maps their varint bytes
/// to the named removal error, and both script decoders report the same
/// removal for the same bytes instead of an unknown-code error.
#[test]
fn test_retired_sigils_report_their_removal() {
    for raw in [0xd0_1330u64, 0xd0_1331] {
        let mut wire = Vec::from(Varuint(raw));
        wire.extend_from_slice(&[0x01, 0x02]);

        let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
            ),
            "unexpected container error for {raw:x}: {err:?}"
        );
        assert_eq!(err.kind(), "Multiproof");

        let err = ProverScript::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
            ),
            "unexpected prover error for {raw:x}: {err:?}"
        );

        let err = VerifierScript::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
            ),
            "unexpected verifier error for {raw:x}: {err:?}"
        );
    }
}

/// The evidence and script container kinds reject each other: a script
/// container wire is not the evidence sigil a `Multiproof` decode keys on,
/// and the evidence wire is not the script sigil either script decoder
/// keys on.
#[test]
fn test_script_and_evidence_container_kinds_reject_each_other() {
    for sigil in [PROVER_SCRIPT_SIGIL, VERIFIER_SCRIPT_SIGIL] {
        let mut wire = Vec::from(sigil);
        wire.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

        let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::MissingSigil)),
            "unexpected container error for {sigil:?}: {err:?}"
        );
    }

    // the evidence wire behind a script decoder reports the container kind
    // it found instead
    let mut evidence = Vec::from(SIGIL);
    evidence.extend_from_slice(&[0x01, 0x02]);
    let err = ProverScript::try_from(evidence.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofEvidence))
        ),
        "unexpected prover error: {err:?}"
    );
    let err = VerifierScript::try_from(evidence.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofEvidence))
        ),
        "unexpected verifier error: {err:?}"
    );

    // a prover script wire rejects a verifier decode and the reverse
    let mut prover = Vec::from(PROVER_SCRIPT_SIGIL);
    prover.extend_from_slice(&[0x01, 0x02]);
    let err = VerifierScript::try_from(prover.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofProver))
        ),
        "unexpected verifier error: {err:?}"
    );
    let mut verifier = Vec::from(VERIFIER_SCRIPT_SIGIL);
    verifier.extend_from_slice(&[0x01, 0x02]);
    let err = ProverScript::try_from(verifier.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofVerifier))
        ),
        "unexpected prover error: {err:?}"
    );
}
