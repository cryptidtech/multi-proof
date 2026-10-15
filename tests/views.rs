// SPDX-License-Identifier: Apache-2.0
//! View layer tests: built-in statement reads, proof-data reads, statement
//! mutations, and built-in codec dispatch across `PROOF_CODECS`.

use multi_codec::Codec;
use multi_proof::{
    AttrId, Builder, Error, Multiproof, MultiproofError, PROOF_CODECS, ProofRole,
    ROLE_SITE_LOCAL_BASE, ViewBuilder,
};
use multi_transcript::TranscriptMode;
use multi_util::CodecInfo;

/// a deterministic X25519 public key in canonical `Multikey` wire form
fn x25519_pub_multikey() -> Vec<u8> {
    let sk = multi_key::Builder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap();
    let conv = multi_key::ViewBuilder::new(&sk).conv().build().unwrap();
    conv.to_public_key().unwrap().into()
}

/// a statement with every statement attribute populated, over a built-in codec
fn full_statement(codec: Codec) -> Multiproof {
    Builder::new(codec)
        .with_comment("views")
        .with_proof_data(&[0xA5u8; 64])
        .with_proof_role(1)
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&x25519_pub_multikey())
        .with_subject(&[0x0B; 16])
        .with_key_purpose(2)
        .with_context(&b"/published/path"[..])
        .with_freshness(&[0x0C; 32])
        .with_scheme_suite(
            multi_proof::registry::suite_for_proof_codec(codec)
                .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
                .suite,
        )
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap()
}

/// a minimal authorization statement: exactly the mandatory attribute set of
/// the authorization role over a built-in codec
fn authorization_statement(codec: Codec) -> Multiproof {
    Builder::new(codec)
        .with_proof_data(&[0x5Au8; 32])
        .with_proof_role(0)
        .with_freshness(&[0x0D; 32])
        .with_scheme_suite(
            multi_proof::registry::suite_for_proof_codec(codec)
                .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
                .suite,
        )
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap()
}

/// a site-local-role statement over `codec`, with the mandatory role name
/// and the codec-conditional identity attribute (algorithm-name for the
/// site-local Identity codec, scheme-suite for built-in codecs)
fn site_local_statement(codec: Codec) -> Multiproof {
    let builder = Builder::new(codec)
        .with_proof_data(&[0x5Au8; 32])
        .with_proof_role(ROLE_SITE_LOCAL_BASE + 7)
        .with_role_name("site")
        .with_transcript_mode(TranscriptMode::ACTIVE);
    let builder = match codec {
        Codec::Identity => builder.with_algorithm_name("site-protocol"),
        _ => builder.with_scheme_suite(
            multi_proof::registry::suite_for_proof_codec(codec)
                .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
                .suite,
        ),
    };
    builder.try_build().unwrap()
}

/// asserts the statement-rule error of the given id is on the result
fn assert_missing_attribute(result: Result<impl Sized, Error>, id: AttrId) {
    let err = result.err().expect("expected a missing-attribute error");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::MissingAttribute(got)) if got == id
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn test_attr_view_reads_every_statement_attribute() {
    let mp = full_statement(Codec::EddsaMsig);
    let attrs = ViewBuilder::new(&mp).attr().build().unwrap();
    assert_eq!(attrs.role().unwrap(), ProofRole::KeyPublication);
    assert_eq!(attrs.key_algorithm().unwrap(), Codec::X25519Pub);
    assert_eq!(attrs.scheme_suite().unwrap(), "eddsa-msig-v1");
    assert_eq!(attrs.subject().unwrap(), &[0x0B; 16]);
    assert_eq!(attrs.key_purpose().unwrap(), 2);
    assert_eq!(attrs.context().unwrap(), b"/published/path");
    assert_eq!(attrs.freshness().unwrap(), &[0x0C; 32]);
    assert_eq!(
        attrs.attribute_value(AttrId::PublicKey).unwrap(),
        mp.attributes.get(&AttrId::PublicKey).unwrap().as_slice()
    );
    // comment is not an attribute; ten ids are set
    assert_eq!(attrs.attribute_count(), 10);
}

#[test]
fn test_attr_view_missing_attributes_report_named_errors() {
    // the authorization statement carries only the mandatory attribute set,
    // so every optional read misses
    let mp = authorization_statement(Codec::EddsaMsig);
    let attrs = ViewBuilder::new(&mp).attr().build().unwrap();
    assert_missing_attribute(attrs.key_algorithm(), AttrId::KeyAlgorithm);
    assert_missing_attribute(attrs.subject(), AttrId::Subject);
    assert_missing_attribute(attrs.key_purpose(), AttrId::KeyPurpose);
    assert_missing_attribute(attrs.context(), AttrId::Context);
    // role and freshness are mandatory on every statement
    assert_eq!(attrs.role().unwrap(), ProofRole::Authorization);
    assert_eq!(attrs.freshness().unwrap(), &[0x0D; 32]);
    assert_eq!(attrs.attribute_count(), 5);
}

#[test]
fn test_data_view_reads_payload_and_public_key() {
    let mp = full_statement(Codec::XeddsaMsig);
    let data = ViewBuilder::new(&mp).data().build().unwrap();
    assert_eq!(data.proof_data().unwrap(), &[0xA5u8; 64]);
    let key = data.public_key().unwrap();
    assert_eq!(key.codec(), Codec::X25519Pub);
    let key_bytes: Vec<u8> = key.into();
    assert_eq!(
        key_bytes,
        mp.attributes.get(&AttrId::PublicKey).unwrap().as_slice()
    );
    assert_eq!(
        data.attribute_value(AttrId::ProofData).unwrap(),
        &[0xA5u8; 64]
    );
}

#[test]
fn test_data_view_missing_public_key_reports_named_error() {
    let mp = authorization_statement(Codec::EddsaMsig);
    let data = ViewBuilder::new(&mp).data().build().unwrap();
    assert_missing_attribute(data.public_key(), AttrId::PublicKey);
    assert_eq!(data.proof_data().unwrap(), &[0x5Au8; 32]);
}

#[test]
fn test_statement_view_with_role_between_protocol_roles() {
    let mp = full_statement(Codec::EddsaMsig);
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .build()
        .unwrap()
        .with_role(ProofRole::Authorization)
        .unwrap();
    // the mutated container re-decodes and keeps every other fact
    let bytes: Vec<u8> = mutated.clone().into();
    let decoded = Multiproof::try_from(bytes.as_ref()).unwrap();
    assert_eq!(decoded, mutated);
    let mutated_attrs = ViewBuilder::new(&mutated).attr().build().unwrap();
    assert_eq!(mutated_attrs.role().unwrap(), ProofRole::Authorization);
    assert_eq!(mutated_attrs.scheme_suite().unwrap(), "eddsa-msig-v1");
    // the viewed container is untouched
    let original_attrs = ViewBuilder::new(&mp).attr().build().unwrap();
    assert_eq!(original_attrs.role().unwrap(), ProofRole::KeyPublication);
}

#[test]
fn test_statement_view_with_role_site_local_keeps_role_name() {
    let mp = site_local_statement(Codec::EddsaMsig);
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .build()
        .unwrap()
        .with_role(ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE + 9))
        .unwrap();
    let attrs = ViewBuilder::new(&mutated).attr().build().unwrap();
    assert_eq!(
        attrs.role().unwrap(),
        ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE + 9)
    );
    assert_eq!(
        mutated
            .attributes
            .get(&AttrId::RoleName)
            .unwrap()
            .as_slice(),
        b"site"
    );
}

#[test]
fn test_statement_view_with_role_named_errors() {
    let mp = authorization_statement(Codec::EddsaMsig);
    let statement = ViewBuilder::new(&mp).statement().build().unwrap();

    // a site-local role on a statement without a role name is inconsistent
    let err = statement
        .with_role(ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE))
        .unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingRoleName)),
        "unexpected error: {err:?}"
    );

    // a reserved id rejects with the named reserved-role error
    let err = statement.with_role(ProofRole::SiteLocal(3)).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedRole(3))),
        "unexpected error: {err:?}"
    );

    // a site-local statement keeps its role name, so a protocol role that
    // would leave the name present is inconsistent
    let mp = site_local_statement(Codec::EddsaMsig);
    let site_local = ViewBuilder::new(&mp).statement().build().unwrap();
    let err = site_local.with_role(ProofRole::Authorization).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnexpectedRoleName(0))
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn test_statement_view_with_context_replaces() {
    let mp = full_statement(Codec::EddsaMsig);
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .build()
        .unwrap()
        .with_context(b"/new/path")
        .unwrap();
    let attrs = ViewBuilder::new(&mutated).attr().build().unwrap();
    assert_eq!(attrs.context().unwrap(), b"/new/path");
    // adding a context where none is present also works
    let mp = authorization_statement(Codec::EddsaMsig);
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .build()
        .unwrap()
        .with_context(b"/new/path")
        .unwrap();
    assert_eq!(
        mutated.attributes.get(&AttrId::Context).unwrap(),
        b"/new/path"
    );
}

#[test]
fn test_statement_view_set_attribute_named_errors() {
    let mp = full_statement(Codec::EddsaMsig);
    let statement = ViewBuilder::new(&mp).statement().build().unwrap();

    // an empty proof payload violates the statement rules
    let err = statement.set_attribute(AttrId::ProofData, b"").unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingProofData)),
        "unexpected error: {err:?}"
    );

    // freshness must be exactly 32 bytes
    let err = statement
        .set_attribute(AttrId::Freshness, &[0u8; 31])
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::Freshness, _))
        ),
        "unexpected error: {err:?}"
    );

    // a reserved role id rejects through the statement rules
    let err = statement
        .set_attribute(AttrId::ProofRole, &[0x03])
        .unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::ReservedRole(3))),
        "unexpected error: {err:?}"
    );

    // an unknown transcript mode surfaces as the named sibling error
    let err = statement
        .set_attribute(AttrId::TranscriptMode, &[0x02])
        .unwrap_err();
    assert!(
        matches!(err, Error::Multitranscript(_)),
        "unexpected error: {err:?}"
    );

    // a canonical optional set works and survives a wire round trip
    let mutated = statement
        .set_attribute(AttrId::Subject, b"new-subject")
        .unwrap();
    let bytes: Vec<u8> = mutated.clone().into();
    let decoded = Multiproof::try_from(bytes.as_ref()).unwrap();
    assert_eq!(decoded, mutated);
    assert_eq!(
        decoded.attributes.get(&AttrId::Subject).unwrap(),
        b"new-subject"
    );
}

#[test]
fn test_statement_view_remove_attribute_named_errors() {
    let mp = full_statement(Codec::EddsaMsig);
    let statement = ViewBuilder::new(&mp).statement().build().unwrap();

    // context is mandatory for the key-publication role
    assert_missing_attribute(statement.remove_attribute(AttrId::Context), AttrId::Context);
    // the proof role is mandatory on every statement
    assert_missing_attribute(
        statement.remove_attribute(AttrId::ProofRole),
        AttrId::ProofRole,
    );
    // an optional attribute removes cleanly and revalidates
    let mutated = statement.remove_attribute(AttrId::Subject).unwrap();
    assert!(!mutated.attributes.contains_key(&AttrId::Subject));
    let bytes: Vec<u8> = mutated.into();
    assert!(Multiproof::try_from(bytes.as_ref()).is_ok());
}

#[test]
fn test_mutated_container_equals_builder_construction() {
    // a mutation yields exactly the container the builder would produce for
    // the same content, proving the canonical form survives views
    let mp = full_statement(Codec::EddsaMsig);
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .build()
        .unwrap()
        .with_context(b"/new/path")
        .unwrap();
    let built = Builder::new(Codec::EddsaMsig)
        .with_comment("views")
        .with_proof_data(&[0xA5u8; 64])
        .with_proof_role(1)
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&x25519_pub_multikey())
        .with_subject(&[0x0B; 16])
        .with_key_purpose(2)
        .with_context(b"/new/path")
        .with_freshness(&[0x0C; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap();
    assert_eq!(mutated, built);
}

#[test]
fn test_every_proof_codec_dispatches_all_view_kinds() {
    for codec in PROOF_CODECS {
        // a proof role the suite's registered role table allows: the
        // sparse authorization statement where the suite admits it, the
        // full key-publication statement otherwise
        let suite = multi_proof::registry::suite_for_proof_codec(codec)
            .unwrap_or_else(|| panic!("no registered suite for {codec:?}"));
        let mp = if suite.roles.allows(ProofRole::Authorization) {
            authorization_statement(codec)
        } else {
            full_statement(codec)
        };
        let attrs = ViewBuilder::new(&mp).attr().build();
        let data = ViewBuilder::new(&mp).data().build();
        let statement = ViewBuilder::new(&mp).statement().build();
        assert!(attrs.is_ok(), "{codec:?}: {:?}", attrs.as_ref().err());
        assert!(data.is_ok(), "{codec:?}: {:?}", data.as_ref().err());
        assert!(
            statement.is_ok(),
            "{codec:?}: {:?}",
            statement.as_ref().err()
        );
    }
}

#[test]
fn test_builtin_dispatch_wins_over_factory() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let mp = authorization_statement(Codec::EddsaMsig);
    let factory_hits = Arc::clone(&hits);

    let attrs = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(Codec::EddsaMsig, move |_| {
            factory_hits.fetch_add(1, Ordering::SeqCst);
            Err(Error::Multiproof(MultiproofError::MissingSigil))
        })
        .build()
        .unwrap();
    // the built-in view answered; the factory never ran
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(attrs.role().unwrap(), ProofRole::Authorization);
}

#[test]
fn test_view_builder_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<ViewBuilder<'static, multi_proof::Unselected>>();
    assert_send_sync::<ViewBuilder<'static, multi_proof::AttrKind>>();
    assert_send_sync::<ViewBuilder<'static, multi_proof::DataKind>>();
    assert_send_sync::<ViewBuilder<'static, multi_proof::StatementKind>>();
}
