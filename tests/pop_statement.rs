// SPDX-License-Identifier: Apache-2.0
//! Statement-rule integration tests: every cross-attribute rule fires with
//! its named error from the statement method, the wire decode, and the
//! builder, and the built statements roundtrip.

use multi_codec::Codec;
use multi_proof::freshness::PositionContext;
use multi_proof::{
    AttrId, Builder, CONTAINER_VERSION, Error, Family, Multiproof, MultiproofError, Purpose, Role,
    SIGIL, SITE_LOCAL_BASE,
};
use multi_sponge::SpongeMode;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::Varuint;

/// statement rule cases: a statement factory, the attribute to drop or
/// replace, the replacement value, and the expected error
type Row = (&'static dyn Fn() -> Builder, AttrId, Option<Vec<u8>>, Error);

/// a complete authorization statement builder
fn authorization() -> Builder {
    let mut freshness = [0u8; 32];
    freshness[0] = 0xF0;
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 16])
    .with_freshness(&freshness)
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
}

/// a complete key-publication statement builder: a real X25519 public key
/// with the key algorithm naming its codec
fn key_publication() -> Builder {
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

/// a complete site-local statement builder: the site-local family carries
/// its role name and its algorithm name
fn site_local() -> Builder {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 3),
        Purpose::SiteLocal(SITE_LOCAL_BASE),
    )
    .with_payload(vec![0x77u8; 16])
    .with_role_name("publish-check")
    .with_algorithm_name("site-proof-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
}

/// A deterministic X25519 public key in canonical `Multikey` wire form,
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

/// the rule table data: one complete-statement factory per header shape, the
/// attribute to drop or replace, the replacement value, and the named
/// error the covered rule fires
///
/// The function is a tabular literal: its length comes from the number of
/// rules, not from logic, so the line-count lint does not apply.
#[allow(clippy::too_many_lines)]
fn statement_rule_rows() -> Vec<Row> {
    let auth: &'static dyn Fn() -> Builder = &authorization;
    let key: &'static dyn Fn() -> Builder = &key_publication;
    let site: &'static dyn Fn() -> Builder = &site_local;
    vec![
        // key-publication carries the key trio, authorization carries freshness
        (
            key,
            AttrId::KeyAlgorithm,
            None,
            MultiproofError::MissingAttribute(AttrId::KeyAlgorithm).into(),
        ),
        (
            key,
            AttrId::PublicKey,
            None,
            MultiproofError::MissingAttribute(AttrId::PublicKey).into(),
        ),
        (
            key,
            AttrId::Context,
            None,
            MultiproofError::MissingAttribute(AttrId::Context).into(),
        ),
        (
            key,
            AttrId::Freshness,
            None,
            MultiproofError::MissingAttribute(AttrId::Freshness).into(),
        ),
        (
            auth,
            AttrId::Freshness,
            None,
            MultiproofError::MissingAttribute(AttrId::Freshness).into(),
        ),
        // built-in families name their scheme suite, site-local families
        // name their algorithm
        (
            auth,
            AttrId::SchemeSuite,
            None,
            MultiproofError::MissingAttribute(AttrId::SchemeSuite).into(),
        ),
        (
            site,
            AttrId::AlgorithmName,
            None,
            MultiproofError::MissingAttribute(AttrId::AlgorithmName).into(),
        ),
        // the sponge mode is mandatory and must bind the active mode of
        // this build
        (
            auth,
            AttrId::SpongeMode,
            None,
            MultiproofError::MissingAttribute(AttrId::SpongeMode).into(),
        ),
        (
            auth,
            AttrId::SpongeMode,
            Some(Vec::from(Varuint(2u8))),
            SpongeMode::try_from(2).unwrap_err().into(),
        ),
        // attribute value rules
        (
            auth,
            AttrId::Freshness,
            Some(vec![0u8; 31]),
            MultiproofError::InvalidAttribute(AttrId::Freshness, "must be exactly 32 bytes").into(),
        ),
        (
            site,
            AttrId::RoleName,
            Some(Vec::new()),
            MultiproofError::InvalidRoleName.into(),
        ),
        (
            site,
            AttrId::RoleName,
            Some(vec![b'x'; 65]),
            MultiproofError::InvalidRoleName.into(),
        ),
        (
            site,
            AttrId::RoleName,
            Some(vec![0xC3, 0x28]),
            String::from_utf8(vec![0xC3, 0x28]).unwrap_err().into(),
        ),
        (
            site,
            AttrId::AlgorithmName,
            Some(vec![0xC3, 0x28]),
            String::from_utf8(vec![0xC3, 0x28]).unwrap_err().into(),
        ),
        (
            auth,
            AttrId::SchemeSuite,
            Some(b"Suite-v1".to_vec()),
            MultiproofError::InvalidSchemeSuite.into(),
        ),
        // the public-key attribute must decode as a `Multikey` naming the
        // key-algorithm attribute's codec
        (
            key,
            AttrId::PublicKey,
            Some(vec![2u8; 32]),
            multi_key::Multikey::try_from([2u8; 32].as_slice())
                .unwrap_err()
                .into(),
        ),
        (
            key,
            AttrId::KeyAlgorithm,
            Some(Vec::from(Codec::Ed25519Pub)),
            MultiproofError::KeyAlgorithmMismatch {
                key_algorithm: Codec::Ed25519Pub,
                public_key: Codec::X25519Pub,
            }
            .into(),
        ),
        // a built-in family must not carry a role name or a scheme-suite of
        // the wrong band, and a site-local family must not carry a scheme
        // suite at all
        (
            key,
            AttrId::RoleName,
            Some(b"site".to_vec()),
            MultiproofError::UnexpectedRoleName(Family::SignedChallenge.id()).into(),
        ),
        (
            site,
            AttrId::SchemeSuite,
            Some(b"eddsa-msig-v1".to_vec()),
            MultiproofError::UnexpectedSchemeSuite.into(),
        ),
    ]
}

/// The mandatory-attribute rule table: one case per rule. Every case starts
/// from a complete statement for its header shape and drops or replaces
/// the one attribute (or value) the rule covers, so the expected named
/// error is the only rule the statement can be tripping. The statement
/// method and the wire decode must fire the same named error, and the
/// builder must agree for every case it can express.
#[test]
fn test_mandatory_rule_table() {
    let rows = statement_rule_rows();
    for (build, id, value, expected) in rows {
        let base = build().try_build().unwrap();
        let mut altered = base;
        match &value {
            Some(v) => altered.attributes.insert(id, v.clone()),
            None => altered.attributes.remove(&id),
        };
        // the statement method fires the named error
        let err = altered
            .validate_statement()
            .expect_err("statement must fail its mutated rule");
        assert_eq!(err.to_string(), expected.to_string(), "attr: {id:?}");

        // the decode path fires the same error on the wire form
        let wire: Vec<u8> = altered.into();
        let err = Multiproof::try_from(wire.as_slice())
            .expect_err("decode must apply the statement rules");
        assert_eq!(err.to_string(), expected.to_string(), "attr: {id:?}");

        // the builder path agrees for every case it can express
        if let Some(v) = &value {
            let err = build()
                .with_attribute(id, v)
                .try_build()
                .expect_err("build must apply the statement rules");
            assert_eq!(err.to_string(), expected.to_string(), "attr: {id:?}");
        }
    }

    // the positive arms: all three statement factories validate and decode
    for build in [authorization, key_publication, site_local] {
        let mp = build().try_build().unwrap();
        mp.validate_statement().unwrap();

        let bytes: Vec<u8> = mp.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, mp);
    }
}

/// The scheme-suite value rules: the string is non-empty lowercase ASCII of
/// at most 64 bytes; shape-valid names outside the registry fail closed at
/// the pairing step.
#[test]
fn test_scheme_suite_value_rules() {
    let over_cap = "s".repeat(65);
    let bad: [&str; 4] = ["", "Suite", "suïte", over_cap.as_str()];
    for suite in bad {
        let err = authorization()
            .with_scheme_suite(suite)
            .try_build()
            .expect_err("scheme-suite shape must reject");
        assert!(
            matches!(err, Error::Multiproof(MultiproofError::InvalidSchemeSuite)),
            "unexpected error for {suite:?}: {err:?}"
        );
    }

    // a shape-valid name of exactly the length cap that the registry does
    // not hold passes the shape rules and fails closed at the pairing
    let at_cap = "s".repeat(64);
    let err = authorization()
        .with_scheme_suite(&at_cap)
        .try_build()
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::UnsupportedSuite(_))),
        "unexpected error: {err:?}"
    );

    // the error is the named variant on the decode path too
    let mut tampered = authorization().try_build().unwrap();
    tampered
        .attributes
        .insert(AttrId::SchemeSuite, b"Suite".to_vec());
    let wire: Vec<u8> = tampered.into();
    let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
    assert_eq!(err.kind(), "Multiproof");
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::InvalidSchemeSuite)),
        "unexpected error: {err:?}"
    );
}

/// The statement sponge mode binds the active mode of the running build:
/// the mode id builds, decodes, and validates only as the mode this
/// library runs, and the wire bytes carry that id.
#[test]
fn test_sponge_mode_values() {
    let mp = authorization()
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
    mp.validate_statement().unwrap();

    let bytes: Vec<u8> = mp.into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    let value = decoded.attributes.get(&AttrId::SpongeMode).unwrap();
    assert_eq!(
        value.as_slice(),
        &Vec::from(Varuint(SpongeMode::ACTIVE.as_u8()))
    );

    // the null container is the zero placeholder, not a statement: the
    // statement method reports its missing sponge mode while the wire
    // decode keeps exempting it for the zero-value round trip
    let err = Multiproof::null().validate_statement().unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::MissingAttribute(AttrId::SpongeMode))
        ),
        "unexpected error: {err:?}"
    );
    let wire: Vec<u8> = Multiproof::default().into();
    let (decoded, rest) = Multiproof::try_decode_from(wire.as_slice()).unwrap();
    assert!(decoded.is_null());
    assert_eq!(rest, []);
}

// -- position attributes and the container header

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
        log_genesis_link: fixed_multihash(b"pop-statement genesis entry"),
        prev_link: fixed_multihash(b"pop-statement previous entry"),
        seqno: 42,
        lipmaa_link: multi_proof::null_link(),
        entry_version: 1,
        protocol_version: 2,
        subject: b"pop-statement-subject".to_vec(),
        log_vlad: b"pop-statement log vlad".to_vec(),
        update_content: b"pop-statement proposal content".to_vec(),
    }
}

/// The typed position setters roundtrip the committed position values
/// through the wire: every attribute carries the canonical encoding of its
/// position value, the ids sort after every statement fact, and both the
/// key-publication and the authorization statement carry them.
#[test]
fn test_position_attributes_round_trip() {
    let position = position();
    let mp = key_publication()
        .with_seq_no(position.seqno)
        .with_prev_link(&position.prev_link)
        .with_lipmaa_link(&position.lipmaa_link)
        .with_genesis_link(&position.log_genesis_link)
        .with_entry_version(position.entry_version)
        .with_protocol_version(position.protocol_version)
        .try_build()
        .unwrap();

    // every position attribute rides the wire as the canonical encoding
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

    // the ids sort after every statement fact and end at the protocol
    // version id
    let ids: Vec<u8> = mp.attributes.keys().map(AttrId::code).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    assert_eq!(*ids.last().unwrap(), AttrId::ProtocolVersion.code());

    // the wire roundtrips the canonical attribute set
    let bytes: Vec<u8> = mp.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mp);

    // the authorization statement carries the position attributes the same
    // way
    let carried = authorization()
        .with_seq_no(position.seqno)
        .with_prev_link(&position.prev_link)
        .with_lipmaa_link(&position.lipmaa_link)
        .with_genesis_link(&position.log_genesis_link)
        .with_entry_version(position.entry_version)
        .with_protocol_version(position.protocol_version)
        .try_build()
        .unwrap();
    assert_eq!(
        carried.attributes.get(&AttrId::SeqNo),
        mp.attributes.get(&AttrId::SeqNo)
    );
    let bytes: Vec<u8> = carried.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, carried);
}

/// The purpose header field is the self-identifying dispatch: the two
/// protocol ids read through `Multiproof::purpose`, the built statements of
/// the three factories self-identify, and a site-local purpose stays
/// site-local while a reserved raw id rejects at decode through the wire.
#[test]
fn test_purpose_header_semantics() {
    // the two protocol purposes map their ids
    assert_eq!(Purpose::LogEventAuthorization.id(), 0);
    assert_eq!(Purpose::KeyPublicationAuthorization.id(), 1);

    // the built statements self-identify through the header
    let auth = authorization().try_build().unwrap();
    assert_eq!(auth.purpose(), Purpose::LogEventAuthorization);
    let key = key_publication().try_build().unwrap();
    assert_eq!(key.purpose(), Purpose::KeyPublicationAuthorization);

    // a site-local purpose stays site-local through the header
    let site = site_local().try_build().unwrap();
    assert_eq!(site.purpose(), Purpose::SiteLocal(SITE_LOCAL_BASE));
    assert!(site.purpose().is_site_local());
    assert!(site.family().is_site_local());

    // a reserved raw purpose id in the header rejects at decode: rewrite
    // the third header field of the key-publication container to 2, the
    // first id of the reserved band, whose varuint stays one byte long
    let field_offset = Vec::from(SIGIL).len()
        + Vec::from(Varuint(CONTAINER_VERSION)).len()
        + Vec::from(Varuint(Role::Prover.id())).len()
        + Vec::from(Varuint(Family::SignedChallenge.id())).len();
    let mut wire: Vec<u8> = key.into();
    assert_eq!(wire[field_offset], 0x01);
    wire[field_offset] = 0x02;
    let reserved_err = Multiproof::try_from(wire.as_slice()).unwrap_err();
    assert!(
        matches!(
            reserved_err,
            Error::Multiproof(MultiproofError::ReservedPurpose(2))
        ),
        "unexpected error: {reserved_err:?}"
    );
}
