// SPDX-License-Identifier: Apache-2.0
//! Proof-role integration tests: the role table, the site-local id base,
//! the reserved band, and the role-name pairing rules.

use multi_codec::Codec;
use multi_proof::{
    AttrId, Builder, CANONICAL_SCRIPTS, Error, Multiproof, MultiproofError, ProofKind, ProofRole,
    ROLE_SITE_LOCAL_BASE, ScriptRole, canonical_script,
};
use multi_trait::TryDecodeFrom;
use multi_transcript::TranscriptMode;
use multi_util::Varuint;

/// the last id of the reserved band, one below the site-local base
const RESERVED_LAST: u64 = ROLE_SITE_LOCAL_BASE - 1;

/// the first id of the site-local range
const SITE_LOCAL_FIRST: u64 = ROLE_SITE_LOCAL_BASE;

/// a complete site-local statement builder minus the role-name attribute,
/// for the builder path of the site-local role-name rule
fn site_local_builder_without_name() -> Builder {
    Builder::new(Codec::Identity)
        .with_proof_data(&[0x77u8; 16])
        .with_proof_role(SITE_LOCAL_FIRST + 11)
        .with_algorithm_name("site-proof-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

/// a complete site-local statement builder: the site-local role id carries
/// its role name, the `Identity` codec carries its algorithm name
fn site_local_statement() -> Builder {
    Builder::new(Codec::Identity)
        .with_proof_data(&[0x77u8; 16])
        .with_proof_role(SITE_LOCAL_FIRST + 11)
        .with_role_name("publish-check")
        .with_algorithm_name("site-proof-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

/// a complete key-publication statement builder: a real X25519 public key
/// with the key algorithm naming its codec
fn key_publication_statement() -> Builder {
    Builder::new(Codec::XeddsaMsig)
        .with_proof_data(&[0xA5u8; 32])
        .with_proof_role(1)
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&x25519_pub_multikey())
        .with_context(&b"path"[..])
        .with_freshness(&[0u8; 32])
        .with_scheme_suite("xeddsa-x25519-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

/// a complete authorization statement builder
fn authorization_statement() -> Builder {
    Builder::new(Codec::EddsaMsig)
        .with_proof_data(&[0x42u8; 16])
        .with_proof_role(0)
        .with_freshness(&[0x11u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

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

/// Every protocol role id maps to its named variant and every site-local id
/// maps to `SiteLocal` carrying the raw id; `id()` is the inverse.
#[test]
fn test_role_table_ids() {
    let role = ProofRole::try_from_varuint(Varuint(0)).unwrap();
    assert_eq!(role, ProofRole::Authorization);
    assert_eq!(role.id(), 0);
    assert!(!role.is_site_local());

    let role = ProofRole::try_from_varuint(Varuint(1)).unwrap();
    assert_eq!(role, ProofRole::KeyPublication);
    assert_eq!(role.id(), 1);
    assert!(!role.is_site_local());

    let role = ProofRole::try_from_varuint(Varuint(SITE_LOCAL_FIRST)).unwrap();
    assert_eq!(role, ProofRole::SiteLocal(SITE_LOCAL_FIRST));
    assert_eq!(role.id(), SITE_LOCAL_FIRST);
    assert!(role.is_site_local());

    for offset in [0u64, 1, 11, u64::from(u32::MAX), 1u64 << 40] {
        let role = ProofRole::try_from_varuint(Varuint(SITE_LOCAL_FIRST + offset)).unwrap();
        assert_eq!(role, ProofRole::SiteLocal(SITE_LOCAL_FIRST + offset));
        assert_eq!(role.id(), SITE_LOCAL_FIRST + offset);
        assert!(role.is_site_local());
    }
}

/// The reserved band edges: the id one below the base rejects with
/// `ReservedRole`, the base itself and every id above it are site-local.
#[test]
fn test_role_band_boundaries() {
    for id in [RESERVED_LAST - 1, RESERVED_LAST] {
        let err = ProofRole::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::ReservedRole(rid)) if rid == id),
            "unexpected error: {err:?}"
        );
        assert_eq!(err.kind(), "Multiproof");
    }
    for id in [SITE_LOCAL_FIRST, SITE_LOCAL_FIRST + 1] {
        let role = ProofRole::try_from_varuint(Varuint(id)).unwrap();
        assert_eq!(role.id(), id);
        assert!(role.is_site_local());
    }
    assert_eq!(
        ProofRole::try_from_varuint(Varuint(0)).unwrap(),
        ProofRole::Authorization
    );
    assert_eq!(
        ProofRole::try_from_varuint(Varuint(1)).unwrap(),
        ProofRole::KeyPublication
    );
}

/// A sweep over the reserved band: every id between the protocol ids and
/// the site-local base rejects with its own `ReservedRole`.
#[test]
fn test_reserved_band_sweep() {
    for id in 2..=64u64 {
        let err = ProofRole::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(matches!(err, Error::Multiproof(MultiproofError::ReservedRole(rid)) if rid == id));
    }
    let err = ProofRole::try_from_varuint(Varuint(RESERVED_LAST - 2)).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedRole(rid)) if rid == RESERVED_LAST - 2)
    );
}

/// `From<u64>` is the lossless raw mapping: `id()` of the mapped role
/// reproduces the input id exactly, including ids of the reserved band,
/// which only statement validation rejects.
#[test]
fn test_from_u64_is_lossless() {
    for id in [
        0u64,
        1,
        2,
        3,
        RESERVED_LAST,
        SITE_LOCAL_FIRST,
        SITE_LOCAL_FIRST + 12345,
    ] {
        let role = ProofRole::from(id);
        assert_eq!(role.id(), id);
    }
    // reserved ids remain raw values, not site-local ones: the reserved
    // band sits below the site-local base
    assert!(!ProofRole::from(RESERVED_LAST).is_site_local());
    assert!(!ProofRole::from(3).is_site_local());
    assert!(ProofRole::from(SITE_LOCAL_FIRST).is_site_local());
}

/// The display strings of the role table.
#[test]
fn test_role_display() {
    assert_eq!(ProofRole::Authorization.to_string(), "authorization");
    assert_eq!(ProofRole::KeyPublication.to_string(), "key-publication");
    assert_eq!(
        ProofRole::SiteLocal(SITE_LOCAL_FIRST).to_string(),
        format!("site-local({SITE_LOCAL_FIRST})")
    );
}

/// A complete site-local statement roundtrips through the wire format and
/// its role attribute decodes back to the site-local id.
#[test]
fn test_site_local_role_wire_roundtrip() {
    let mp = site_local_statement().try_build().unwrap();
    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);

    let value = decoded.attributes.get(&AttrId::ProofRole).unwrap();
    let (role, _) = Varuint::<u64>::try_decode_from(value.as_slice()).unwrap();
    let role = ProofRole::try_from_varuint(role).unwrap();
    assert_eq!(role, ProofRole::SiteLocal(SITE_LOCAL_FIRST + 11));
    assert!(role.is_site_local());

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// A site-local role without a role name rejects with `MissingRoleName`,
/// and a protocol role with a role name rejects with `UnexpectedRoleName`.
#[test]
fn test_role_name_pairing() {
    // site-local without a name: strip the attribute from the complete
    // statement so the pairing rule, not the value rule, is the one tripped
    let mut stripped = site_local_statement().try_build().unwrap();
    stripped.attributes.remove(&AttrId::RoleName);
    let err = stripped.validate_statement().unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingRoleName)),
        "unexpected error: {err:?}"
    );
    assert_eq!(err.kind(), "Multiproof");
    // the decode path enforces the same pairing on the stripped wire form
    let wire: Vec<u8> = stripped.into();
    let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingRoleName)),
        "unexpected error: {err:?}"
    );

    // protocol roles with a name
    for (id, builder) in [
        (0u64, authorization_statement()),
        (1u64, key_publication_statement()),
    ] {
        let mut mp = builder.try_build().unwrap();
        mp.attributes.insert(AttrId::RoleName, b"site".to_vec());
        let err = mp.validate_statement().unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::UnexpectedRoleName(rid)) if rid == id),
            "unexpected error: {err:?}"
        );
    }
}

/// Non-canonical varuint encodings never validate: an attribute value must
/// be exactly the canonical varuint of its value, with no truncation and no
/// trailing bytes.
#[test]
fn test_non_canonical_varuint_rejected() {
    let base = authorization_statement().try_build().unwrap();

    let cases: [(AttrId, Vec<u8>, &'static str); 4] = [
        // two bytes for a mode value must not decode to mode 0 u8-truncated
        (
            AttrId::TranscriptMode,
            vec![0x80, 0x02],
            "not a canonical varuint",
        ),
        // a ten-byte continuation run truncates high bits; a trailing byte
        // after the value is not part of it
        (
            AttrId::ProofRole,
            vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            "not a canonical varuint",
        ),
        (
            AttrId::ProofRole,
            vec![0x05, 0x00],
            "not a canonical varuint",
        ),
        (
            AttrId::KeyAlgorithm,
            vec![0xEC, 0x01, 0x00],
            "not a canonical codec encoding",
        ),
    ];
    for (id, value, reason) in cases {
        let mut tampered = base.clone();
        tampered.attributes.insert(id, value.clone());
        let err = tampered.validate_statement().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidAttribute(attr, msg))
                    if attr == id && msg == reason
            ),
            "unexpected error for {id:?}: {err:?}"
        );

        // the decode path fires the same named error
        let mut wire = base.clone();
        wire.attributes.insert(id, value);
        let wire: Vec<u8> = wire.into();
        let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidAttribute(attr, msg))
                    if attr == id && msg == reason
            ),
            "unexpected error for {id:?}: {err:?}"
        );
    }

    // canonical multi-byte encodings stay valid: the site-local base rides
    // a five-byte varuint and roundtrips
    let site = site_local_statement().try_build().unwrap();
    let bytes: Vec<u8> = site.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, site);

    // a canonical reserved id stays reserved: the two-byte encoding of 256
    // rejects with ReservedRole, not with a canonicality error
    let mut reserved = base;
    reserved
        .attributes
        .insert(AttrId::ProofRole, vec![0x80, 0x02]);
    let err = reserved.validate_statement().unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedRole(rid)) if rid == 256),
        "unexpected error: {err:?}"
    );
}

/// The mandatory rule table fires from all three enforcement paths: here
/// the builder path of the site-local role-name rule. The statement method
/// and wire decode cases of the same rule sit in the role-name pairing
/// test.
#[test]
fn test_site_local_missing_name_build_path() {
    let err = site_local_builder_without_name().try_build().unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingRoleName)),
        "unexpected error: {err:?}"
    );
    assert_eq!(err.kind(), "Multiproof");
}

/// Empty, over-long, and non-UTF-8 role names reject with their named
/// errors on complete site-local statements.
#[test]
fn test_role_name_value_rules() {
    let base = site_local_statement().try_build().unwrap();

    let mut empty = base.clone();
    empty.attributes.insert(AttrId::RoleName, Vec::new());
    let err = empty.validate_statement().unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::InvalidRoleName)),
        "unexpected error: {err:?}"
    );

    let long = "x".repeat(65);
    let mut oversized = base.clone();
    oversized
        .attributes
        .insert(AttrId::RoleName, long.into_bytes());
    let err = oversized.validate_statement().unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::InvalidRoleName)),
        "unexpected error: {err:?}"
    );

    // a 64-byte name is exactly at the cap and stays valid through the
    // statement method and the wire decode
    let exact = "y".repeat(64);
    let mut at_cap = base.clone();
    at_cap
        .attributes
        .insert(AttrId::RoleName, exact.into_bytes());
    at_cap.validate_statement().unwrap();
    let bytes: Vec<u8> = at_cap.into();
    Multiproof::try_from(bytes.as_slice()).unwrap();

    let mut non_utf8 = base;
    non_utf8
        .attributes
        .insert(AttrId::RoleName, vec![0xC3, 0x28]);
    let err = non_utf8.validate_statement().unwrap_err();
    assert!(matches!(err, Error::Utf8(_)), "unexpected error: {err:?}");
    assert_eq!(err.kind(), "Utf8");
}

// -- the evidence kinds map onto the role table and the script dispatch

/// The two evidence kinds ride the two protocol roles: each kind's raw id is
/// the role id its role table entry answers to, and the canonical script
/// dispatch is total over the role-kind pairs, with the four artifacts
/// pairwise distinct.
#[test]
fn test_evidence_kinds_map_to_script_roles() {
    for kind in [ProofKind::Authorization, ProofKind::ProofOfPossession] {
        // the kind's raw id round trips through the role table
        let role = ProofRole::try_from_varuint(Varuint(kind.id()))
            .unwrap_or_else(|err| panic!("kind id {kind:?} must ride the role table: {err:?}"));
        assert_eq!(kind.role(), role);
        assert!(!role.is_site_local());
        assert!(!kind.role().is_site_local());
        // the kind id equals the raw role id it rides
        assert_eq!(role.id(), kind.id());

        // the script dispatch answers both roles for every kind, and the
        // dispatch result is the table's own artifact
        for script_role in [ScriptRole::Prover, ScriptRole::Verifier] {
            let artifact = canonical_script(script_role, kind);
            assert_eq!(artifact.kind, kind);
            assert_eq!(artifact.role, script_role);
        }
        let prover = canonical_script(ScriptRole::Prover, kind);
        let verifier = canonical_script(ScriptRole::Verifier, kind);
        assert_ne!(prover.digest(), verifier.digest());
    }
    assert_eq!(
        ProofKind::Authorization.role(),
        ProofRole::Authorization,
        "the authorization kind rides the authorization role"
    );
    assert_eq!(
        ProofKind::ProofOfPossession.role(),
        ProofRole::KeyPublication,
        "the proof-of-possession kind rides the key-publication role"
    );

    // the four canonical artifacts are pairwise distinct
    for (index, artifact) in CANONICAL_SCRIPTS.iter().enumerate() {
        for other in &CANONICAL_SCRIPTS[index + 1..] {
            assert_ne!(artifact.digest(), other.digest());
            assert_ne!(artifact.bytes, other.bytes);
        }
    }
}

/// A complete protocol statement carries its kind as the proof-role
/// attribute: the raw varuint is exactly the kind's id, and the kind
/// survives the wire round trip. A built site-local statement has no kind.
#[test]
fn test_kind_attribute_pairs_with_the_role_table() {
    // the authorization statement
    let auth = authorization_statement().try_build().unwrap();
    assert_eq!(auth.kind().unwrap(), ProofKind::Authorization);
    assert_eq!(
        auth.attributes.get(&AttrId::ProofRole).unwrap().as_slice(),
        Vec::from(Varuint(ProofKind::Authorization.id())).as_slice()
    );

    // the key-publication statement
    let publication = key_publication_statement().try_build().unwrap();
    assert_eq!(publication.kind().unwrap(), ProofKind::ProofOfPossession);
    assert_eq!(
        publication
            .attributes
            .get(&AttrId::ProofRole)
            .unwrap()
            .as_slice(),
        Vec::from(Varuint(ProofKind::ProofOfPossession.id())).as_slice()
    );

    // both survive the wire round trip
    for (statement, kind) in [
        (auth, ProofKind::Authorization),
        (publication, ProofKind::ProofOfPossession),
    ] {
        let bytes: Vec<u8> = statement.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, statement);
        assert_eq!(decoded.kind().unwrap(), kind);
    }

    // a site-local statement carries no kind
    let site_local = site_local_statement().try_build().unwrap();
    let err = site_local.kind().unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownKind(id))
                if id == SITE_LOCAL_FIRST + 11
        ),
        "unexpected error: {err:?}"
    );
    let bytes: Vec<u8> = site_local.into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    let err = decoded.kind().unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownKind(id))
                if id == SITE_LOCAL_FIRST + 11
        ),
        "unexpected error on the decoded statement: {err:?}"
    );
}
