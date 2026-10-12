// SPDX-License-Identifier: Apache-2.0
//! Statement-rule integration tests: every cross-attribute rule fires with
//! its named error from the statement method, the wire decode, and the
//! builder, and the built statements roundtrip.

use multi_codec::Codec;
use multi_proof::{AttrId, Builder, Error, Multiproof, MultiproofError, ROLE_SITE_LOCAL_BASE};
use multi_trait::{Null, TryDecodeFrom};
use multi_transcript::TranscriptMode;
use multi_util::Varuint;

/// statement rule cases: a statement factory, the attribute to drop or
/// replace, the replacement value, and the expected error
type Row = (&'static dyn Fn() -> Builder, AttrId, Option<Vec<u8>>, Error);

/// a complete authorization statement builder (non-`Identity` codec)
fn authorization() -> Builder {
    let mut freshness = [0u8; 32];
    freshness[0] = 0xF0;
    Builder::new(Codec::EddsaMsig)
        .with_proof_data(&[0x42u8; 16])
        .with_proof_role(0)
        .with_freshness(&freshness)
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
}

/// a complete key-publication statement builder: a real X25519 public key
/// with the key algorithm naming its codec
fn key_publication() -> Builder {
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

/// a complete site-local statement builder: the `Identity` codec carries
/// its algorithm name and the site-local role carries its role name
fn site_local() -> Builder {
    Builder::new(Codec::Identity)
        .with_proof_data(&[0x77u8; 16])
        .with_proof_role(ROLE_SITE_LOCAL_BASE + 3)
        .with_role_name("publish-check")
        .with_algorithm_name("site-proof-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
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

/// the rule table data: one complete-statement factory per role, the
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
        // proof-data is mandatory and non-empty no matter the role
        (
            auth,
            AttrId::ProofData,
            None,
            MultiproofError::MissingProofData.into(),
        ),
        (
            auth,
            AttrId::ProofData,
            Some(Vec::new()),
            MultiproofError::MissingProofData.into(),
        ),
        // the proof role must be present and known
        (
            auth,
            AttrId::ProofRole,
            None,
            MultiproofError::MissingAttribute(AttrId::ProofRole).into(),
        ),
        (
            auth,
            AttrId::ProofRole,
            Some(Vec::from(Varuint(2u64.pow(31)))),
            MultiproofError::ReservedRole(2u64.pow(31)).into(),
        ),
        (
            site,
            AttrId::ProofRole,
            Some(Vec::from(Varuint(ROLE_SITE_LOCAL_BASE - 1))),
            MultiproofError::ReservedRole(ROLE_SITE_LOCAL_BASE - 1).into(),
        ),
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
        // non-Identity codecs name their scheme suite, Identity codecs name
        // their algorithm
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
        // the transcript mode is mandatory and must bind the active mode
        // of this build
        (
            auth,
            AttrId::TranscriptMode,
            None,
            MultiproofError::MissingAttribute(AttrId::TranscriptMode).into(),
        ),
        (
            auth,
            AttrId::TranscriptMode,
            Some(Vec::from(Varuint(2u8))),
            TranscriptMode::try_from(2).unwrap_err().into(),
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
        // a protocol role must not carry a role name
        (
            key,
            AttrId::RoleName,
            Some(b"site".to_vec()),
            MultiproofError::UnexpectedRoleName(1).into(),
        ),
    ]
}

/// The mandatory-attribute rule table: one case per rule. Every case starts
/// from a complete statement for its role and codec and drops or replaces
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

/// The statement transcript mode binds the active mode of the running
/// build: the mode id builds, decodes, and validates only as the mode this
/// library runs, and the wire bytes carry that id.
#[test]
fn test_transcript_mode_values() {
    let mp = authorization()
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap();
    mp.validate_statement().unwrap();

    let bytes: Vec<u8> = mp.into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    let value = decoded.attributes.get(&AttrId::TranscriptMode).unwrap();
    assert_eq!(
        value.as_slice(),
        &Vec::from(Varuint(TranscriptMode::ACTIVE.as_u8()))
    );

    // the null container is the zero placeholder, not a statement: the
    // statement method reports its missing proof payload while the wire
    // decode keeps exempting it for the zero-value round trip
    let err = Multiproof::null().validate_statement().unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingProofData)),
        "unexpected error: {err:?}"
    );
    let wire: Vec<u8> = Multiproof::default().into();
    let (decoded, rest) = Multiproof::try_decode_from(wire.as_slice()).unwrap();
    assert!(decoded.is_null());
    assert_eq!(rest, []);
}
