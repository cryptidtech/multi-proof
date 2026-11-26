// SPDX-License-Identifier: Apache-2.0
//! Container-header integration tests: the role, family, and purpose
//! tables, the site-local id bands, the reserved bands, and the role-name
//! pairing rules of the statement.

use multi_codec::Codec;
use multi_proof::{
    AttrId, Builder, CANONICAL_SCRIPTS, Error, Family, Multiproof, MultiproofError, Purpose, Role,
    SITE_LOCAL_BASE, ScriptKind, ScriptRole, canonical_script,
};
use multi_sponge::SpongeMode;
use multi_util::Varuint;

/// the last id of the reserved band, one below the site-local base
const RESERVED_LAST: u64 = SITE_LOCAL_BASE - 1;

/// the first id of the site-local range
const SITE_LOCAL_FIRST: u64 = SITE_LOCAL_BASE;

/// the site-local family id the name-pairing statements carry
const SITE_LOCAL_FAMILY: u64 = SITE_LOCAL_FIRST + 11;

/// a complete site-local statement builder minus the role-name attribute,
/// for the builder path of the site-local role-name rule
fn site_local_builder_without_name() -> Builder {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_FAMILY),
        Purpose::SiteLocal(SITE_LOCAL_BASE),
    )
    .with_payload(vec![0x77u8; 16])
    .with_algorithm_name("site-proof-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
}

/// a complete site-local statement builder: the site-local family carries
/// its role name and its algorithm name
fn site_local_statement() -> Builder {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_FAMILY),
        Purpose::SiteLocal(SITE_LOCAL_BASE),
    )
    .with_payload(vec![0x77u8; 16])
    .with_role_name("publish-check")
    .with_algorithm_name("site-proof-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
}

/// a complete key-publication statement builder: a real X25519 public key
/// with the key algorithm naming its codec
fn key_publication_statement() -> Builder {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_payload(vec![0xA5u8; 32])
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(&x25519_pub_multikey())
    .with_context(&b"path"[..])
    .with_freshness(&[0u8; 32])
    .with_scheme_suite("xeddsa-x25519-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
}

/// a complete authorization statement builder
fn authorization_statement() -> Builder {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 16])
    .with_freshness(&[0x11u8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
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

/// Every protocol role id maps to its named variant and `id()` is the
/// inverse; the role space has no site-local band, so every other id
/// rejects.
#[test]
fn test_role_table_ids() {
    assert_eq!(Role::Verifier.id(), 0);
    assert_eq!(Role::Prover.id(), 1);
    assert_eq!(Role::try_from_varuint(Varuint(0)).unwrap(), Role::Verifier);
    assert_eq!(Role::try_from_varuint(Varuint(1)).unwrap(), Role::Prover);
    for id in [2u64, 7, SITE_LOCAL_FIRST, SITE_LOCAL_FIRST + 11] {
        let err = Role::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::ReservedRole(rid)) if rid == id),
            "unexpected error for id {id}: {err:?}"
        );
    }
}

/// The family and purpose tables map their two built-in ids to the named
/// variants and every site-local id above the base maps to `SiteLocal`
/// carrying the raw id; `id()` is the inverse.
#[test]
fn test_family_and_purpose_tables() {
    assert_eq!(
        Family::try_from_varuint(Varuint(0)).unwrap(),
        Family::SignedChallenge
    );
    assert_eq!(
        Family::try_from_varuint(Varuint(1)).unwrap(),
        Family::Mpcith
    );
    assert_eq!(
        Purpose::try_from_varuint(Varuint(0)).unwrap(),
        Purpose::LogEventAuthorization
    );
    assert_eq!(
        Purpose::try_from_varuint(Varuint(1)).unwrap(),
        Purpose::KeyPublicationAuthorization
    );

    let family = Family::try_from_varuint(Varuint(SITE_LOCAL_FIRST)).unwrap();
    assert_eq!(family, Family::SiteLocal(SITE_LOCAL_FIRST));
    assert_eq!(family.id(), SITE_LOCAL_FIRST);
    assert!(family.is_site_local());
    assert!(!Family::SignedChallenge.is_site_local());
    assert!(!Family::Mpcith.is_site_local());

    let purpose = Purpose::try_from_varuint(Varuint(SITE_LOCAL_FIRST)).unwrap();
    assert_eq!(purpose, Purpose::SiteLocal(SITE_LOCAL_FIRST));
    assert_eq!(purpose.id(), SITE_LOCAL_FIRST);
    assert!(purpose.is_site_local());
    assert!(!Purpose::LogEventAuthorization.is_site_local());

    for offset in [0u64, 1, 11, u64::from(u32::MAX), 1u64 << 40] {
        let family = Family::try_from_varuint(Varuint(SITE_LOCAL_FIRST + offset)).unwrap();
        assert_eq!(family, Family::SiteLocal(SITE_LOCAL_FIRST + offset));
        assert_eq!(family.id(), SITE_LOCAL_FIRST + offset);
        assert!(family.is_site_local());
        let purpose = Purpose::try_from_varuint(Varuint(SITE_LOCAL_FIRST + offset)).unwrap();
        assert_eq!(purpose.id(), SITE_LOCAL_FIRST + offset);
        assert!(purpose.is_site_local());
    }
}

/// The reserved band edges: the id one below the base rejects with its own
/// reserved error, the base itself and every id above it are site-local.
#[test]
fn test_band_boundaries() {
    for id in [RESERVED_LAST - 1, RESERVED_LAST] {
        let err = Family::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::ReservedFamily(rid)) if rid == id),
            "unexpected error: {err:?}"
        );
        assert_eq!(err.kind(), "Multiproof");
        let err = Purpose::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::ReservedPurpose(rid)) if rid == id),
            "unexpected error: {err:?}"
        );
    }
    for id in [SITE_LOCAL_FIRST, SITE_LOCAL_FIRST + 1] {
        let family = Family::try_from_varuint(Varuint(id)).unwrap();
        assert_eq!(family.id(), id);
        assert!(family.is_site_local());
        let purpose = Purpose::try_from_varuint(Varuint(id)).unwrap();
        assert_eq!(purpose.id(), id);
        assert!(purpose.is_site_local());
    }
}

/// A sweep over the reserved band: every id between the built-in ids and
/// the site-local base rejects with its own reserved error.
#[test]
fn test_reserved_band_sweep() {
    for id in 2..=64u64 {
        let err = Family::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::ReservedFamily(rid)) if rid == id)
        );
        let err = Purpose::try_from_varuint(Varuint(id)).unwrap_err();
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::ReservedPurpose(rid)) if rid == id)
        );
    }
    let err = Family::try_from_varuint(Varuint(RESERVED_LAST - 2)).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedFamily(rid)) if rid == RESERVED_LAST - 2)
    );
    let err = Purpose::try_from_varuint(Varuint(RESERVED_LAST - 2)).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedPurpose(rid)) if rid == RESERVED_LAST - 2)
    );
}

/// `From<u64>` is the lossless raw mapping: `id()` of the mapped value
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
        let family = Family::from(id);
        assert_eq!(family.id(), id);
        let purpose = Purpose::from(id);
        assert_eq!(purpose.id(), id);
    }
    // reserved ids remain raw values, not site-local ones: the reserved
    // band sits below the site-local base
    assert!(!Family::from(RESERVED_LAST).is_site_local());
    assert!(!Family::from(3).is_site_local());
    assert!(Family::from(SITE_LOCAL_FIRST).is_site_local());
    assert!(!Purpose::from(RESERVED_LAST).is_site_local());
    assert!(!Purpose::from(3).is_site_local());
    assert!(Purpose::from(SITE_LOCAL_FIRST).is_site_local());
}

/// The display strings of the role, family, and purpose tables.
#[test]
fn test_header_display() {
    assert_eq!(Role::Verifier.to_string(), "verifier");
    assert_eq!(Role::Prover.to_string(), "prover");
    assert_eq!(Family::SignedChallenge.to_string(), "signed-challenge");
    assert_eq!(Family::Mpcith.to_string(), "mpcith");
    assert_eq!(
        Family::SiteLocal(SITE_LOCAL_FIRST).to_string(),
        format!("site-local({SITE_LOCAL_FIRST})")
    );
    assert_eq!(
        Purpose::LogEventAuthorization.to_string(),
        "log-event-authorization"
    );
    assert_eq!(
        Purpose::KeyPublicationAuthorization.to_string(),
        "key-publication-authorization"
    );
    assert_eq!(
        Purpose::SiteLocal(SITE_LOCAL_FIRST).to_string(),
        format!("site-local({SITE_LOCAL_FIRST})")
    );
}

/// A complete site-local statement roundtrips through the wire format and
/// its header family, purpose, and role fields decode back unchanged.
#[test]
fn test_site_local_header_wire_roundtrip() {
    let mp = site_local_statement().try_build().unwrap();
    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);
    assert_eq!(decoded.family(), Family::SiteLocal(SITE_LOCAL_FAMILY));
    assert!(decoded.family().is_site_local());
    assert_eq!(decoded.purpose(), Purpose::SiteLocal(SITE_LOCAL_BASE));
    assert!(decoded.purpose().is_site_local());
    assert_eq!(decoded.role(), Role::Prover);

    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}

/// A site-local family without a role name rejects with
/// `MissingRoleName`, and a built-in family with a role name rejects with
/// `UnexpectedRoleName` naming the family.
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

    // built-in families with a name
    for (builder, family_id) in [
        (authorization_statement(), Family::SignedChallenge.id()),
        (key_publication_statement(), Family::SignedChallenge.id()),
    ] {
        let mut mp = builder.try_build().unwrap();
        mp.attributes.insert(AttrId::RoleName, b"site".to_vec());
        let err = mp.validate_statement().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::UnexpectedRoleName(rid)) if rid == family_id
            ),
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

    let cases: [(AttrId, Vec<u8>, &'static str); 3] = [
        // two bytes for a mode value must not decode to mode 0 u8-truncated
        (
            AttrId::SpongeMode,
            vec![0x80, 0x02],
            "not a canonical varuint",
        ),
        // a ten-byte continuation run carries a value the u64 counter
        // space cannot hold in canonical form
        (
            AttrId::SeqNo,
            vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            "not a canonical varuint",
        ),
        // a trailing byte after the value is not part of it
        (AttrId::SeqNo, vec![0x05, 0x00], "not a canonical varuint"),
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

    // canonical multi-byte encodings stay valid: the site-local band ids
    // of the header ride five-byte varuints and roundtrip
    let site = site_local_statement().try_build().unwrap();
    let bytes: Vec<u8> = site.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, site);

    // a canonical reserved id stays reserved: the two-byte encoding of 256
    // rejects with its own reserved error, not with a canonicality error
    let err = Family::try_from_varuint(Varuint(256)).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedFamily(rid)) if rid == 256),
        "unexpected error: {err:?}"
    );
    let err = Purpose::try_from_varuint(Varuint(256)).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedPurpose(rid)) if rid == 256),
        "unexpected error: {err:?}"
    );
}

/// The key-algorithm attribute rides a codec encoding, and a codec carried
/// in an encoding that is not its canonical varuint rejects.
#[test]
fn test_non_canonical_codec_rejected() {
    let base = key_publication_statement().try_build().unwrap();

    let mut tampered = base.clone();
    tampered
        .attributes
        .insert(AttrId::KeyAlgorithm, vec![0xEC, 0x01, 0x00]);
    let err = tampered.validate_statement().unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                attr,
                "not a canonical codec encoding"
            )) if attr == AttrId::KeyAlgorithm
        ),
        "unexpected error: {err:?}"
    );

    let mut wire = base;
    wire.attributes
        .insert(AttrId::KeyAlgorithm, vec![0xEC, 0x01, 0x00]);
    let wire: Vec<u8> = wire.into();
    let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                attr,
                "not a canonical codec encoding"
            )) if attr == AttrId::KeyAlgorithm
        ),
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

// -- the evidence kinds map onto the purpose table and the script dispatch

/// The two evidence kinds ride the two built-in purposes: the
/// authorization kind pairs with the log-event purpose and the
/// proof-of-possession kind with the key-publication purpose, whose
/// purpose-table ids the kind ids mirror. The canonical script dispatch is
/// total over the role-kind pairs, with the four artifacts pairwise
/// distinct.
#[test]
fn test_evidence_kinds_map_to_script_roles() {
    // the purpose ids the two evidence kinds serve
    assert_eq!(Purpose::LogEventAuthorization.id(), 0);
    assert_eq!(Purpose::KeyPublicationAuthorization.id(), 1);

    for kind in [ScriptKind::Authorization, ScriptKind::ProofOfPossession] {
        // the script dispatch answers both script roles for every kind,
        // and the dispatch result is the table's own artifact
        for script_role in [ScriptRole::Prover, ScriptRole::Verifier] {
            let artifact = canonical_script(script_role, kind);
            assert_eq!(artifact.kind, kind);
            assert_eq!(artifact.role, script_role);
        }
        let prover = canonical_script(ScriptRole::Prover, kind);
        let verifier = canonical_script(ScriptRole::Verifier, kind);
        assert_ne!(prover.digest(), verifier.digest());
    }

    // the four canonical artifacts are pairwise distinct
    for (index, artifact) in CANONICAL_SCRIPTS.iter().enumerate() {
        for other in &CANONICAL_SCRIPTS[index + 1..] {
            assert_ne!(artifact.digest(), other.digest());
            assert_ne!(artifact.bytes, other.bytes);
        }
    }
}

/// A complete protocol statement carries its purpose in the header field,
/// and the purpose survives the wire round trip. A built site-local
/// statement carries a site-local purpose the built-in entry points reject.
#[test]
fn test_purpose_header_pairs_with_the_purpose_table() {
    // the authorization statement
    let auth = authorization_statement().try_build().unwrap();
    assert_eq!(auth.purpose(), Purpose::LogEventAuthorization);

    // the key-publication statement
    let publication = key_publication_statement().try_build().unwrap();
    assert_eq!(publication.purpose(), Purpose::KeyPublicationAuthorization);

    // both survive the wire round trip
    for statement in [auth, publication] {
        let bytes: Vec<u8> = statement.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, statement);
        assert_eq!(decoded.purpose(), statement.purpose());
        assert_eq!(decoded.family(), statement.family());
    }

    // a site-local purpose stays site-local through the wire
    let site_local = site_local_statement().try_build().unwrap();
    assert_eq!(site_local.purpose(), Purpose::SiteLocal(SITE_LOCAL_BASE));
    let bytes: Vec<u8> = site_local.into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded.purpose(), Purpose::SiteLocal(SITE_LOCAL_BASE));
    assert!(decoded.purpose().is_site_local());
}
