// SPDX-License-Identifier: Apache-2.0
//! View layer tests: built-in statement reads, family-payload reads,
//! statement mutations, and built-in codec dispatch across `PROOF_CODECS`,
//! over the evidence container's wire form and attribute layout: the
//! evidence sigil on the wire, the role, family, and purpose header fields,
//! and the six position attributes 0x0C to 0x11 the freshness and binding
//! checks compare.

use multi_codec::Codec;
use multi_proof::{
    AttrId, Attributes, Builder, Error, Family, Multiproof, MultiproofError, PROOF_CODECS, Purpose,
    Role, SIGIL, SITE_LOCAL_BASE, StatementView, ViewBuilder,
};
use multi_sponge::SpongeMode;
use multi_trait::TryDecodeFrom as _;
use multi_util::{CodecInfo as _, Varuint};

/// the entry sequence number of the position-attribute fixtures
const SEQ_NO: u64 = 7;

/// the entry version and protocol version of the position-attribute fixtures
const VERSIONS: [u64; 2] = [1, 1];

/// a deterministic X25519 public key in canonical `Multikey` wire form
fn x25519_pub_multikey() -> Vec<u8> {
    let sk = multi_key::Builder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap();
    let conv = multi_key::ViewBuilder::new(&sk).conv().build().unwrap();
    conv.to_public_key().unwrap().into()
}

/// a statement with every key-publication attribute populated, over a
/// built-in codec
fn full_statement(codec: Codec) -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_comment("views")
    .with_payload(vec![0xA5u8; 64])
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
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
}

/// a minimal authorization statement: exactly the mandatory attribute set of
/// the log-event purpose over a built-in codec
fn authorization_statement(codec: Codec) -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x5Au8; 32])
    .with_freshness(&[0x0D; 32])
    .with_scheme_suite(
        multi_proof::registry::suite_for_proof_codec(codec)
            .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
            .suite,
    )
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
}

/// a site-local-family statement over a site-local purpose, with the
/// mandatory role name and algorithm name of the site-local family
fn site_local_statement() -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 7),
        Purpose::SiteLocal(SITE_LOCAL_BASE),
    )
    .with_payload(vec![0x5Au8; 32])
    .with_role_name("site")
    .with_algorithm_name("site-protocol")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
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
    // the header fields read off the container, not off attributes
    assert_eq!(attrs.role().unwrap(), Role::Prover);
    assert_eq!(attrs.family().unwrap(), Family::SignedChallenge);
    assert_eq!(
        attrs.purpose().unwrap(),
        Purpose::KeyPublicationAuthorization
    );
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
    // comment is not an attribute; eight ids are set
    assert_eq!(attrs.attribute_count(), 8);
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
    // the header fields, the freshness, and the scheme suite are mandatory
    // on every statement of the built-in family and purpose
    assert_eq!(attrs.role().unwrap(), Role::Prover);
    assert_eq!(attrs.freshness().unwrap(), &[0x0D; 32]);
    assert_eq!(attrs.attribute_count(), 3);
}

#[test]
fn test_data_view_reads_payload_and_public_key() {
    let mp = full_statement(Codec::XeddsaMsig);
    let data = ViewBuilder::new(&mp).data().build().unwrap();
    assert_eq!(data.payload().unwrap(), &[0xA5u8; 64]);
    let key = data.public_key().unwrap();
    assert_eq!(key.codec(), Codec::X25519Pub);
    let key_bytes: Vec<u8> = key.into();
    assert_eq!(
        key_bytes,
        mp.attributes.get(&AttrId::PublicKey).unwrap().as_slice()
    );
    // the family payload is not an attribute: it reads through the payload
    // method, which answers what the container carries
    assert_eq!(data.payload().unwrap(), mp.payload());
}

#[test]
fn test_data_view_missing_public_key_reports_named_error() {
    let mp = authorization_statement(Codec::EddsaMsig);
    let data = ViewBuilder::new(&mp).data().build().unwrap();
    assert_missing_attribute(data.public_key(), AttrId::PublicKey);
    assert_eq!(data.payload().unwrap(), &[0x5Au8; 32]);
}

#[test]
fn test_statement_view_with_role_between_protocol_roles() {
    let mp = full_statement(Codec::EddsaMsig);
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .build()
        .unwrap()
        .with_role(Role::Verifier)
        .unwrap();
    // the mutated container re-decodes and keeps every other fact
    let bytes: Vec<u8> = mutated.clone().into();
    let decoded = Multiproof::try_from(bytes.as_ref()).unwrap();
    assert_eq!(decoded, mutated);
    let mutated_attrs = ViewBuilder::new(&mutated).attr().build().unwrap();
    assert_eq!(mutated_attrs.role().unwrap(), Role::Verifier);
    assert_eq!(mutated_attrs.scheme_suite().unwrap(), "eddsa-msig-v1");
    // the viewed container is untouched
    let original_attrs = ViewBuilder::new(&mp).attr().build().unwrap();
    assert_eq!(original_attrs.role().unwrap(), Role::Prover);
    // and the prover role flips back to the same container
    let flipped_back = ViewBuilder::new(&mutated)
        .statement()
        .build()
        .unwrap()
        .with_role(Role::Prover)
        .unwrap();
    assert_eq!(flipped_back, mp);
}

/// a local statement view over a site-local statement: the site-local
/// subsystem owns its views, and this one rebuilds the statement under a
/// new header exactly as its family rules demand
struct SiteLocalStatementView<'a>(&'a Multiproof);

impl SiteLocalStatementView<'_> {
    /// the rebuilt statement of the viewed container under a new role,
    /// carrying an edited attribute map
    fn rebuilt(&self, role: Role, edit: impl FnOnce(&mut Attributes)) -> Result<Multiproof, Error> {
        let mut attributes = self.0.attributes.clone();
        edit(&mut attributes);

        let mut builder = Builder::new(role, self.0.family(), self.0.purpose())
            .with_comment(self.0.comment.as_str())
            .with_payload(self.0.payload().to_vec());
        if let Some(name) = attributes.remove(&AttrId::RoleName) {
            builder = builder.with_role_name(&String::from_utf8(name)?);
        }
        if let Some(name) = attributes.remove(&AttrId::AlgorithmName) {
            builder = builder.with_algorithm_name(&String::from_utf8(name)?);
        }
        if let Some(value) = attributes.remove(&AttrId::SpongeMode) {
            let (mode, _) = Varuint::<u8>::try_decode_from(value.as_slice())?;
            builder = builder.with_sponge_mode(SpongeMode::try_from(mode.to_inner())?);
        }
        for (id, value) in &attributes {
            builder = builder.with_attribute(*id, value.as_slice());
        }
        builder.try_build()
    }
}

impl StatementView for SiteLocalStatementView<'_> {
    fn with_role(&self, role: Role) -> Result<Multiproof, Error> {
        self.rebuilt(role, |_| {})
    }

    fn with_context(&self, context: &[u8]) -> Result<Multiproof, Error> {
        self.rebuilt(self.0.role(), |attributes| {
            attributes.insert(AttrId::Context, context.to_vec());
        })
    }

    fn set_attribute(&self, attr: AttrId, value: &[u8]) -> Result<Multiproof, Error> {
        self.rebuilt(self.0.role(), |attributes| {
            attributes.insert(attr, value.to_vec());
        })
    }

    fn remove_attribute(&self, attr: AttrId) -> Result<Multiproof, Error> {
        self.rebuilt(self.0.role(), |attributes| {
            attributes.remove(&attr);
        })
    }
}

#[test]
fn test_statement_view_site_local_fails_closed_and_answers_through_its_factory() {
    // the built-in dispatch serves the registered proof systems only: a
    // site-local statement reports UnsupportedProofCodec with its resolved
    // system codec, and the same statement answers through the factory a
    // site-local host registers on the view builder
    let mp = site_local_statement();
    let builtin = ViewBuilder::new(&mp)
        .statement()
        .build()
        .err()
        .expect("the built-in dispatch rejects a site-local statement");
    assert!(
        matches!(
            builtin,
            Error::Multiproof(MultiproofError::UnsupportedProofCodec(Codec::Identity))
        ),
        "unexpected built-in error: {builtin:?}"
    );

    // the factory rebuilds under the header of the statement: the role
    // flip keeps the family, the purpose, the role name, the algorithm
    // name, and the family payload, and the flip back reproduces the
    // container byte for byte
    let mutated = ViewBuilder::new(&mp)
        .statement()
        .with_local_codec(Codec::Identity, |mp: &Multiproof| {
            Ok(Box::new(SiteLocalStatementView(mp)) as Box<dyn StatementView>)
        })
        .build()
        .unwrap()
        .with_role(Role::Verifier)
        .unwrap();
    assert_eq!(mutated.role(), Role::Verifier);
    assert_eq!(mutated.family(), mp.family());
    assert_eq!(mutated.purpose(), mp.purpose());
    assert_eq!(mutated.payload(), mp.payload());
    assert_eq!(
        mutated.attributes.get(&AttrId::RoleName).unwrap(),
        mp.attributes.get(&AttrId::RoleName).unwrap()
    );
    assert_eq!(
        mutated
            .attributes
            .get(&AttrId::AlgorithmName)
            .unwrap()
            .as_slice(),
        b"site-protocol"
    );

    // the wire round-trips the mutated container
    let bytes: Vec<u8> = mutated.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, mutated);
}

#[test]
fn test_statement_view_with_role_named_errors() {
    // a verifier container escapes the per-suite payload cap the prover
    // containers carry; the flip to the prover role revalidates and
    // rejects the oversized payload with the named rule error
    let oversized = Builder::new(
        Role::Verifier,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_payload(vec![0u8; 4097])
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(&x25519_pub_multikey())
    .with_context(&b"path"[..])
    .with_freshness(&[0u8; 32])
    .with_scheme_suite("xeddsa-x25519-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let err = ViewBuilder::new(&oversized)
        .statement()
        .build()
        .unwrap()
        .with_role(Role::Prover)
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::ProofTooLarge {
                size: 4097,
                max: 4096
            })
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

    // an unknown sponge mode surfaces as the named sibling error
    let err = statement
        .set_attribute(AttrId::SpongeMode, &[0x02])
        .unwrap_err();
    assert!(
        matches!(err, Error::Multisponge(_)),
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

    // context is mandatory for the key-publication purpose
    assert_missing_attribute(statement.remove_attribute(AttrId::Context), AttrId::Context);
    // the sponge mode is mandatory on every statement
    assert_missing_attribute(
        statement.remove_attribute(AttrId::SpongeMode),
        AttrId::SpongeMode,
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
    let built = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_comment("views")
    .with_payload(vec![0xA5u8; 64])
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(&x25519_pub_multikey())
    .with_subject(&[0x0B; 16])
    .with_key_purpose(2)
    .with_context(b"/new/path")
    .with_freshness(&[0x0C; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    assert_eq!(mutated, built);
}

#[test]
fn test_every_proof_codec_dispatches_all_view_kinds() {
    for codec in PROOF_CODECS {
        // a purpose the suite's registered purpose table allows: the
        // sparse authorization statement where the suite admits it, the
        // full key-publication statement otherwise
        let suite = multi_proof::registry::suite_for_proof_codec(codec)
            .unwrap_or_else(|| panic!("no registered suite for {codec:?}"));
        let mp = if suite.roles.allows(Purpose::LogEventAuthorization) {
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
    assert_eq!(attrs.role().unwrap(), Role::Prover);
}

#[test]
fn test_view_builder_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<ViewBuilder<'static, multi_proof::Unselected>>();
    assert_send_sync::<ViewBuilder<'static, multi_proof::AttrKind>>();
    assert_send_sync::<ViewBuilder<'static, multi_proof::DataKind>>();
    assert_send_sync::<ViewBuilder<'static, multi_proof::StatementKind>>();
}

// -- views over the container's new facts: the header fields, the six
// position attributes, and the evidence sigil

/// a sha2-256 multihash over fixed bytes, as the links of the position are
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a key-publication statement carrying every position attribute, over a
/// built-in codec and the fixtures' position values
fn position_statement() -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_comment("views")
    .with_payload(vec![0xA5u8; 64])
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(&x25519_pub_multikey())
    .with_subject(&[0x0B; 16])
    .with_key_purpose(2)
    .with_context(&b"/published/path"[..])
    .with_freshness(&[0x0C; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .with_seq_no(SEQ_NO)
    .with_prev_link(&fixed_multihash(b"views previous entry"))
    .with_lipmaa_link(&multi_proof::null_link())
    .with_genesis_link(&fixed_multihash(b"views genesis entry"))
    .with_entry_version(VERSIONS[0])
    .with_protocol_version(VERSIONS[1])
    .try_build()
    .unwrap()
}

/// the container dispatch fields read off the header exactly as the table
/// says, and they survive the wire round trip
#[test]
fn test_header_fields_serve_the_dispatch() {
    for mp in [
        authorization_statement(Codec::EddsaMsig),
        full_statement(Codec::EddsaMsig),
    ] {
        assert_eq!(
            mp.purpose().id(),
            u64::from(mp.purpose() != Purpose::LogEventAuthorization),
            "the purpose header field carries the purpose table id"
        );

        let bytes: Vec<u8> = mp.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded.purpose(), mp.purpose());
        assert_eq!(decoded.role(), mp.role());
        assert_eq!(decoded.family(), mp.family());
    }
    assert_eq!(
        authorization_statement(Codec::EddsaMsig).purpose(),
        Purpose::LogEventAuthorization
    );
    assert_eq!(
        full_statement(Codec::EddsaMsig).purpose(),
        Purpose::KeyPublicationAuthorization
    );
    // the site-local family statement carries a site-local purpose the
    // built-in entry points reject
    let site_local = site_local_statement();
    assert!(site_local.purpose().is_site_local());
    assert!(site_local.family().is_site_local());
}

/// the position attributes read through both read views with their
/// canonical encodings, and the wire ids of the table stay pinned
#[test]
fn test_position_attributes_read_through_both_views() {
    for (id, code) in [
        (AttrId::SeqNo, 0x0Cu8),
        (AttrId::PrevLink, 0x0D),
        (AttrId::LipmaaLink, 0x0E),
        (AttrId::GenesisLink, 0x0F),
        (AttrId::EntryVersion, 0x10),
        (AttrId::ProtocolVersion, 0x11),
    ] {
        assert_eq!(id.code(), code, "the position table moves: {id:?}");
    }
    assert_eq!(AttrId::SpongeMode.code(), 0x0B);

    let mp = position_statement();
    let attrs = ViewBuilder::new(&mp).attr().build().unwrap();
    // the eight statement attributes plus the six position attributes
    assert_eq!(attrs.attribute_count(), 14);

    let (seq_no, consumed) =
        Varuint::<u64>::try_decode_from(attrs.attribute_value(AttrId::SeqNo).unwrap()).unwrap();
    assert_eq!(consumed, []);
    assert_eq!(seq_no.to_inner(), SEQ_NO);

    let (entry_version, _) =
        Varuint::<u64>::try_decode_from(attrs.attribute_value(AttrId::EntryVersion).unwrap())
            .unwrap();
    assert_eq!(entry_version.to_inner(), VERSIONS[0]);
    let (protocol_version, _) =
        Varuint::<u64>::try_decode_from(attrs.attribute_value(AttrId::ProtocolVersion).unwrap())
            .unwrap();
    assert_eq!(protocol_version.to_inner(), VERSIONS[1]);

    for (id, link) in [
        (AttrId::PrevLink, fixed_multihash(b"views previous entry")),
        (AttrId::LipmaaLink, multi_proof::null_link()),
        (AttrId::GenesisLink, fixed_multihash(b"views genesis entry")),
    ] {
        // the value is the canonical multihash encoding, and it decodes
        // back to the link with an empty tail
        assert_eq!(
            attrs.attribute_value(id).unwrap(),
            Vec::from(&link).as_slice(),
            "{id:?} must carry the canonical multihash encoding"
        );
        let (decoded_link, tail) =
            multi_hash::Multihash::try_decode_from(attrs.attribute_value(id).unwrap()).unwrap();
        assert_eq!(tail, []);
        assert_eq!(decoded_link, link);
    }

    // the data view reads the same values beside the family payload
    let data = ViewBuilder::new(&mp).data().build().unwrap();
    for id in [
        AttrId::SeqNo,
        AttrId::PrevLink,
        AttrId::LipmaaLink,
        AttrId::GenesisLink,
        AttrId::EntryVersion,
        AttrId::ProtocolVersion,
    ] {
        assert_eq!(
            data.attribute_value(id).unwrap(),
            attrs.attribute_value(id).unwrap(),
            "{id:?} must read identically through both views"
        );
    }
    assert_eq!(data.payload().unwrap(), &[0xA5u8; 64]);
}

/// the statement view mutates position values under the canonical rules and
/// the mutations survive the wire round trip with the viewed container
/// untouched
#[test]
fn test_statement_view_mutates_position_values() {
    let mp = position_statement();
    let stmt = ViewBuilder::new(&mp).statement().build().unwrap();

    // a sequence number changes to its new canonical varuint
    let mutated = stmt
        .set_attribute(AttrId::SeqNo, &Vec::from(Varuint(SEQ_NO + 1)))
        .unwrap();
    assert_eq!(
        mutated.attributes.get(&AttrId::SeqNo).unwrap().as_slice(),
        Vec::from(Varuint(SEQ_NO + 1)).as_slice()
    );
    assert_eq!(mutated.purpose(), Purpose::KeyPublicationAuthorization);

    // a position attribute removes cleanly: the position attributes are
    // optional under the statement rules
    let mutated = stmt.remove_attribute(AttrId::LipmaaLink).unwrap();
    assert!(!mutated.attributes.contains_key(&AttrId::LipmaaLink));
    assert_eq!(mutated.attributes.len(), 13);

    // both mutations survive the wire round trip
    let bytes: Vec<u8> = mutated.into();
    assert!(Multiproof::try_from(bytes.as_slice()).is_ok());

    // the viewed statement is untouched
    assert_eq!(
        ViewBuilder::new(&position_statement())
            .attr()
            .build()
            .unwrap()
            .attribute_value(AttrId::SeqNo)
            .unwrap(),
        Vec::from(Varuint(SEQ_NO)).as_slice()
    );
}

/// the evidence sigil prefixes every wire form and the prefixed wire
/// re-decodes to the built container
#[test]
fn test_evidence_wire_carries_the_sigil() {
    let mp = full_statement(Codec::EddsaMsig);
    assert_eq!(Multiproof::preferred_codec(), SIGIL);

    let bytes: Vec<u8> = mp.clone().into();
    let sigil = Vec::<u8>::from(SIGIL);
    assert!(
        bytes.starts_with(sigil.as_slice()),
        "the wire must start with the evidence sigil"
    );
    // the container version and the header fields follow the sigil on the
    // wire, in the order the container wire production emits them
    let (version, rest) = Varuint::<u64>::try_decode_from(&bytes[sigil.len()..]).unwrap();
    assert_eq!(version.to_inner(), multi_proof::CONTAINER_VERSION);
    let (role, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(role.to_inner(), mp.role().id());
    let (family, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(family.to_inner(), mp.family().id());
    let (purpose, _) = Varuint::<u64>::try_decode_from(rest).unwrap();
    assert_eq!(purpose.to_inner(), mp.purpose().id());

    let (decoded, rest) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
    assert_eq!(rest, []);
    assert_eq!(decoded, mp);
}
