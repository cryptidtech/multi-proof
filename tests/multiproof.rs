// SPDX-License-Identifier: Apache-2.0
//! Multiproof wire serialization integration tests
#![allow(clippy::explicit_iter_loop)]

use multi_codec::Codec;
use multi_proof::{
    AttrId, Builder, CONTAINER_VERSION, Error, Family, Multiproof, MultiproofError,
    PROVER_SCRIPT_SIGIL, PositionContext, Purpose, Role, SIGIL, VERIFIER_SCRIPT_SIGIL,
    VerifierScript, null_link, statement,
};
use multi_sponge::SpongeMode;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{CodecInfo as _, Varbytes, Varuint};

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

/// a complete authorization statement builder for the proof-system codec of
/// a registered suite
fn authorization(suite_for_codec: Codec, comment: &str) -> Builder {
    let mut freshness = [0u8; 32];
    freshness[0] = 0xF0;
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment(comment)
    .with_payload(vec![0x42u8; 64])
    .with_freshness(&freshness)
    .with_scheme_suite(
        multi_proof::registry::suite_for_proof_codec(suite_for_codec)
            .unwrap_or_else(|| panic!("no registered suite for {suite_for_codec:?}"))
            .suite,
    )
    .with_sponge_mode(SpongeMode::ACTIVE)
}

/// a complete key-publication statement builder for the proof-system codec
/// of a registered suite: the X25519 key facts and the application context
/// of the published key
fn key_publication(suite_for_codec: Codec, comment: &str) -> Builder {
    let suite = multi_proof::registry::suite_for_proof_codec(suite_for_codec)
        .unwrap_or_else(|| panic!("no registered suite for {suite_for_codec:?}"));
    assert_eq!(
        suite.key_codec,
        Codec::X25519Pub,
        "this builder fixes the X25519 key facts of the published key"
    );
    let public_key = x25519_pub_multikey();
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_comment(comment)
    .with_payload(vec![0x42u8; 64])
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(&public_key)
    .with_context(&b"path"[..])
    .with_freshness(&[0u8; 32])
    .with_scheme_suite(suite.suite)
    .with_sponge_mode(SpongeMode::ACTIVE)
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
/// when re-encoded. Each codec carries a purpose its registered suite role
/// table allows: the log-event purpose for the suites that admit it, the
/// key-publication purpose otherwise. Signature codecs outside the
/// registry, such as the BLS12-381 G1 one, cannot carry a statement and
/// stay outside this loop.
#[test]
fn test_all_proof_codecs_wire_roundtrip() {
    for codec in multi_proof::PROOF_CODECS {
        let suite = multi_proof::registry::suite_for_proof_codec(codec)
            .unwrap_or_else(|| panic!("no registered suite for {codec:?}"));
        let builder = if suite.roles.allows(Purpose::LogEventAuthorization) {
            authorization(codec, "roundtrip")
        } else {
            key_publication(codec, "roundtrip")
        };
        let mp = builder.try_build().unwrap();
        assert_eq!(mp.codec(), codec);
        assert_eq!(mp.family(), Family::SignedChallenge);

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
    let mp = key_publication(Codec::XeddsaMsig, "xeddsa")
        .try_build()
        .unwrap();

    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// A site-local proof system rides the `site-local` family band and
/// identifies itself through the role-name and algorithm-name attributes;
/// it roundtrips through the wire format byte-identically like the
/// built-in families.
#[test]
fn test_site_local_wire_roundtrip() {
    let mp = Builder::new(
        Role::Prover,
        Family::SiteLocal(multi_proof::SITE_LOCAL_BASE),
        Purpose::SiteLocal(multi_proof::SITE_LOCAL_BASE),
    )
    .with_comment("site-local")
    .with_payload(vec![0xA5u8; 32])
    .with_algorithm_name("site-proof-v1")
    .with_role_name("signer")
    .with_sponge_mode(SpongeMode::ACTIVE)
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
/// form without the freshness attribute is rejected at decode.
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

/// A log-event-purpose statement over the `XEdDSA` suite rejects at the
/// build: the registered `xeddsa-x25519-v1` row serves the
/// key-publication purpose only.
#[test]
fn test_role_not_allowed_rejects_at_build() {
    let err = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0xA5u8; 32])
    .with_freshness(&[0u8; 32])
    .with_scheme_suite("xeddsa-x25519-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap_err();

    let Error::Multiproof(MultiproofError::RoleNotAllowed { suite, purpose }) = err else {
        panic!("unexpected error: {err:?}");
    };
    assert_eq!(suite, "xeddsa-x25519-v1");
    assert_eq!(purpose, Purpose::LogEventAuthorization);
}

/// A log-event-purpose statement over the `XEdDSA` suite rejects at the
/// decode too: flipping the purpose field of a well-formed
/// key-publication container to the log-event purpose fails the same
/// registered purpose table over raw wire bytes, and the header purpose
/// consult runs on the wire form.
#[test]
fn test_role_not_allowed_rejects_at_decode() {
    let valid: Multiproof = key_publication(Codec::XeddsaMsig, "purpose flip")
        .try_build()
        .unwrap();

    let mut flipped: Vec<u8> = valid.into();
    // the purpose rides the third header field behind the sigil, the
    // container version, the role, and the family varuints, all
    // fixed-length for this statement
    let purpose_offset = Vec::from(SIGIL).len()
        + Vec::from(Varuint(CONTAINER_VERSION)).len()
        + Vec::from(Varuint(Role::Prover.id())).len()
        + Vec::from(Varuint(Family::SignedChallenge.id())).len();
    assert_eq!(flipped[purpose_offset], 0x01);
    flipped[purpose_offset] = 0x00;

    let err = Multiproof::try_from(flipped.as_slice()).unwrap_err();

    let Error::Multiproof(MultiproofError::RoleNotAllowed { suite, purpose }) = err else {
        panic!("unexpected error: {err:?}");
    };
    assert_eq!(suite, "xeddsa-x25519-v1");
    assert_eq!(purpose, Purpose::LogEventAuthorization);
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

// -- the container header, canonical attributes, and position values

/// a sha2-256 multihash over fixed bytes, as the links of the position are
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// the fixed position context of these tests: real genesis and predecessor
/// links, a non-lipmaa position, and a fixed subject
fn position() -> PositionContext {
    PositionContext {
        log_genesis_link: fixed_multihash(b"multiproof genesis entry"),
        prev_link: fixed_multihash(b"multiproof previous entry"),
        seqno: 42,
        lipmaa_link: null_link(),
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
        .with_payload(proof.to_vec())
        .with_seq_no(position.seqno)
        .with_prev_link(&position.prev_link)
        .with_lipmaa_link(&position.lipmaa_link)
        .with_genesis_link(&position.log_genesis_link)
        .with_entry_version(position.entry_version)
        .with_protocol_version(position.protocol_version)
        .try_build()
        .unwrap()
}

/// The container self-describes its dispatch over the header: the decode
/// is keyed by the evidence sigil `0xd04001`, the purpose rides the
/// container header field, and every position value rides the wire in its
/// canonical encoding.
#[test]
fn test_evidence_container_round_trips_the_position() {
    let position = position();
    let mp = positioned_authorization(&[0x42u8; 64]);

    // the evidence sigil is the 0xd04001 multicodec of the container
    assert_eq!(SIGIL, Codec::MultiproofEvidence);
    assert_eq!(SIGIL.code(), 0xd0_4001);
    assert_eq!(mp.codec(), Codec::EddsaMsig);

    // the dispatch fields read the container header
    assert_eq!(mp.role(), Role::Prover);
    assert_eq!(mp.family(), Family::SignedChallenge);
    assert_eq!(mp.purpose(), Purpose::LogEventAuthorization);

    // the position attributes carry the canonical encodings of the values
    assert_eq!(
        mp.attributes.get(&AttrId::SeqNo).unwrap(),
        &Vec::from(Varuint(position.seqno))
    );
    assert_eq!(
        mp.attributes.get(&AttrId::PrevLink).unwrap(),
        &Vec::from(&position.prev_link)
    );
    assert_eq!(
        mp.attributes.get(&AttrId::LipmaaLink).unwrap(),
        &Vec::from(&position.lipmaa_link)
    );
    assert_eq!(
        mp.attributes.get(&AttrId::GenesisLink).unwrap(),
        &Vec::from(&position.log_genesis_link)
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
        &[0x08, 0x09, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]
    );
}

/// The canonical attributes framing absorbs the proof-free statement: the
/// `wacc-pop-attrs-v1` prefix, the framed count of the carried attributes,
/// the pairs of the attributes the transcript does not absorb individually
/// under their own labels, and byte forms that do not depend on the
/// construction order or the payload size.
#[test]
fn test_attribute_framing_is_canonical() {
    let mp = positioned_authorization(&[0x42u8; 64]);
    let bytes = statement::canonical_attributes(&mp);

    // the framing prefix and the framed count of the carried attributes
    assert_eq!(statement::ATTRS_FRAMING, &b"wacc-pop-attrs-v1"[..]);
    let (count, mut rest) =
        Varuint::<usize>::try_decode_from(&bytes[statement::ATTRS_FRAMING.len()..]).unwrap();
    assert_eq!(count.to_inner(), mp.attributes.len());
    assert_eq!(mp.attributes.len(), 9);

    // the remaining pairs emit in canonical order: the attributes the
    // transcript absorbs individually under their own labels — the key
    // facts, the freshness, and the scheme suite — do not reappear here
    let mut seen: Vec<u8> = Vec::new();
    while !rest.is_empty() {
        let (id, next) = Varuint::<u8>::try_decode_from(rest).unwrap();
        let (_, next) = Varbytes::try_decode_from(next).unwrap();
        let raw = id.to_inner();
        for individually_absorbed in [
            AttrId::KeyAlgorithm,
            AttrId::PublicKey,
            AttrId::Subject,
            AttrId::KeyPurpose,
            AttrId::Context,
            AttrId::Freshness,
            AttrId::SchemeSuite,
        ] {
            assert_ne!(raw, individually_absorbed.code());
        }
        seen.push(raw);
        rest = next;
    }
    assert_eq!(seen.as_slice(), &[0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]);

    // the byte form does not depend on the construction order: the same
    // attribute values inserted through raw setters in reverse order frame
    // identically
    let mut builder = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("position round trip");
    for (id, value) in mp.attributes.iter().rev() {
        builder = builder.with_attribute(*id, value.as_slice());
    }
    let reassembled = builder.try_build().unwrap();
    assert_eq!(statement::canonical_attributes(&reassembled), bytes);

    // two statements that differ only in their family payload frame
    // identically: the payload rides the framed family payload, not the
    // attribute map
    let other = positioned_authorization(&[0xC7u8; 2048]);
    assert_ne!(mp.payload(), other.payload());
    assert_eq!(
        statement::canonical_attributes(&other),
        statement::canonical_attributes(&mp)
    );
}

/// The canonical statement bytes are the wire form of the proof-free
/// statement: the sigil, the container version, the role, family, and
/// purpose header fields, the comment, the framed count, and the pairs in
/// canonical order, with no family payload.
#[test]
fn test_canonical_statement_is_the_proof_free_wire_form() {
    let mp = positioned_authorization(&[0x42u8; 64]);
    let bytes = statement::canonical_statement(&mp);

    // the header follows the container wire production
    let (sigil, rest) = Codec::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(sigil, SIGIL);
    let (version, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(version.to_inner(), CONTAINER_VERSION);
    let (role, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(role.to_inner(), mp.role().id());
    let (family, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(family.to_inner(), mp.family().id());
    let (purpose, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(purpose.to_inner(), mp.purpose().id());
    let (comment, rest) = Varbytes::try_decode_from(rest).unwrap();
    assert_eq!(comment.to_inner(), mp.comment.as_bytes());

    // the count and pairs carry the full attribute set without the payload,
    // and the proof-free framing stays identical when the payload changes
    let (count, mut rest) = Varuint::<usize>::try_decode_from(rest).unwrap();
    assert_eq!(count.to_inner(), mp.attributes.len());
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
        .map(|(id, value)| (id.code(), value.clone()))
        .collect();
    assert_eq!(seen, expected);
    let other = positioned_authorization(&[0xC7u8; 2048]);
    assert_eq!(
        statement::canonical_statement(&other),
        statement::canonical_statement(&mp)
    );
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

        let err = multi_proof::ProverScript::try_from(wire.as_slice()).unwrap_err();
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

/// A container decode keys on the evidence sigil: the redesigned program
/// container retired both script sigils, so a script wire reports its
/// removal at the evidence decode instead of a plain sigil mismatch, while
/// each script decoder still keys on its own sigil and reports the decoded
/// sigil of any other container kind.
#[test]
fn test_script_and_evidence_container_kinds_reject_each_other() {
    for (sigil, raw) in [
        (PROVER_SCRIPT_SIGIL, 0xd0_4000u64),
        (VERIFIER_SCRIPT_SIGIL, 0xd0_4002),
    ] {
        let mut wire = Vec::from(sigil);
        wire.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

        let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
            ),
            "unexpected container error for {sigil:?}: {err:?}"
        );
    }

    // the evidence wire behind a script decoder reports the container kind
    // it found instead
    let mut evidence = Vec::from(SIGIL);
    evidence.extend_from_slice(&[0x01, 0x02]);
    let err = multi_proof::ProverScript::try_from(evidence.as_slice()).unwrap_err();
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
    let err = multi_proof::ProverScript::try_from(verifier.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofVerifier))
        ),
        "unexpected prover error: {err:?}"
    );
}
