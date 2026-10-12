// SPDX-License-Identifier: Apache-2.0
//! End-to-end tests for site-local proof systems (the `Codec::Identity`
//! codec carrying the `AlgorithmName` attribute): public construction
//! through the `Builder` attribute setters, wire roundtrips, and
//! `ViewBuilder` local-codec factory dispatch including the
//! `AlgorithmName` disambiguation convention for systems that share a
//! codec.

use multi_codec::Codec;
use multi_proof::{
    AttrId, AttrView, Builder, DataView, Error, Multiproof, MultiproofError, ProofRole,
    ROLE_SITE_LOCAL_BASE, StatementView, ViewBuilder,
};
use multi_trait::TryDecodeFrom;
use multi_transcript::TranscriptMode;
use multi_util::{CodecInfo, Varuint};

/// the canonical varuint value of an attribute, for the test views
fn varuint_value(mp: &Multiproof, attr: AttrId) -> Result<Varuint<u64>, Error> {
    let value = mp
        .attributes
        .get(&attr)
        .ok_or(MultiproofError::MissingAttribute(attr))?;
    let (raw, rest) = Varuint::<u64>::try_decode_from(value.as_slice())?;
    if !rest.is_empty() {
        return Err(MultiproofError::InvalidAttribute(attr, "trailing bytes after varuint").into());
    }
    Ok(raw)
}

/// an attributes view over a site-local proof: the system reports its own
/// identity through the subject read and otherwise answers from the viewed
/// statement's attributes
struct SiteLocalAttrs<'a> {
    name: Vec<u8>,
    mp: &'a Multiproof,
}

impl<'a> SiteLocalAttrs<'a> {
    /// reads the algorithm-name attribute that identifies the site-local
    /// system producing the view
    fn new(mp: &'a Multiproof) -> Result<Self, Error> {
        let name = mp
            .attributes
            .get(&AttrId::AlgorithmName)
            .ok_or(MultiproofError::MissingAttribute(AttrId::AlgorithmName))?
            .clone();
        Ok(Self { name, mp })
    }

    fn attr_bytes(&self, attr: AttrId) -> Result<&[u8], Error> {
        self.mp
            .attributes
            .get(&attr)
            .map(Vec::as_slice)
            .ok_or_else(|| MultiproofError::MissingAttribute(attr).into())
    }
}

impl AttrView for SiteLocalAttrs<'_> {
    fn role(&self) -> Result<ProofRole, Error> {
        ProofRole::try_from_varuint(varuint_value(self.mp, AttrId::ProofRole)?)
    }

    fn key_algorithm(&self) -> Result<Codec, Error> {
        let value = self.attr_bytes(AttrId::KeyAlgorithm)?;
        let (codec, rest) = Codec::try_decode_from(value)?;
        if !rest.is_empty() {
            return Err(MultiproofError::InvalidAttribute(
                AttrId::KeyAlgorithm,
                "trailing bytes after codec",
            )
            .into());
        }
        Ok(codec)
    }

    fn scheme_suite(&self) -> Result<String, Error> {
        let value = self.attr_bytes(AttrId::SchemeSuite)?;
        String::from_utf8(value.to_vec()).map_err(Error::from)
    }

    /// the site-local system names its subject by its own algorithm name
    fn subject(&self) -> Result<&[u8], Error> {
        Ok(&self.name)
    }

    fn key_purpose(&self) -> Result<u8, Error> {
        let raw = varuint_value(self.mp, AttrId::KeyPurpose)?.to_inner();
        u8::try_from(raw).map_err(|_| {
            MultiproofError::InvalidAttribute(AttrId::KeyPurpose, "out of u8 range").into()
        })
    }

    fn context(&self) -> Result<&[u8], Error> {
        self.attr_bytes(AttrId::Context)
    }

    fn freshness(&self) -> Result<&[u8], Error> {
        self.attr_bytes(AttrId::Freshness)
    }

    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], Error> {
        self.attr_bytes(attr)
    }

    fn attribute_count(&self) -> usize {
        self.mp.attributes.len()
    }
}

/// a data view over a site-local proof, answering from the viewed statement
struct SiteLocalData<'a> {
    mp: &'a Multiproof,
}

impl DataView for SiteLocalData<'_> {
    fn proof_data(&self) -> Result<&[u8], Error> {
        self.mp
            .attributes
            .get(&AttrId::ProofData)
            .map(Vec::as_slice)
            .ok_or_else(|| MultiproofError::MissingAttribute(AttrId::ProofData).into())
    }

    fn public_key(&self) -> Result<multi_key::Multikey, Error> {
        let bytes = self
            .mp
            .attributes
            .get(&AttrId::PublicKey)
            .ok_or(MultiproofError::MissingAttribute(AttrId::PublicKey))?;
        Ok(multi_key::Multikey::try_from(bytes.as_slice())?)
    }

    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], Error> {
        self.mp
            .attributes
            .get(&attr)
            .map(Vec::as_slice)
            .ok_or_else(|| MultiproofError::MissingAttribute(attr).into())
    }
}

/// a statement-mutation view over a site-local proof: the system constrains
/// its statements with the same statement rules
struct SiteLocalStatement<'a> {
    mp: &'a Multiproof,
}

impl StatementView for SiteLocalStatement<'_> {
    fn with_role(&self, role: ProofRole) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated
            .attributes
            .insert(AttrId::ProofRole, Vec::from(Varuint(role.id())));
        mutated.validate_statement()?;
        Ok(mutated)
    }

    fn with_context(&self, context: &[u8]) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated.attributes.insert(AttrId::Context, context.to_vec());
        mutated.validate_statement()?;
        Ok(mutated)
    }

    fn set_attribute(&self, attr: AttrId, value: &[u8]) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated.attributes.insert(attr, value.to_vec());
        mutated.validate_statement()?;
        Ok(mutated)
    }

    fn remove_attribute(&self, attr: AttrId) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated.attributes.remove(&attr);
        mutated.validate_statement()?;
        Ok(mutated)
    }
}

/// a factory for the attributes view kind. It serves the site-local system,
/// which it identifies through the `AlgorithmName` attribute.
fn attr_factory(mp: &Multiproof) -> Result<Box<dyn AttrView + '_>, Error> {
    Ok(Box::new(SiteLocalAttrs::new(mp)?))
}

/// a factory for the data view kind
// the factory contract of `with_local_codec` dictates the `Result` return
#[allow(clippy::unnecessary_wraps)]
fn data_factory(mp: &Multiproof) -> Result<Box<dyn DataView + '_>, Error> {
    Ok(Box::new(SiteLocalData { mp }))
}

/// a factory for the statement-mutation view kind
// the factory contract of `with_local_codec` dictates the `Result` return
#[allow(clippy::unnecessary_wraps)]
fn statement_factory(mp: &Multiproof) -> Result<Box<dyn StatementView + '_>, Error> {
    Ok(Box::new(SiteLocalStatement { mp }))
}

/// a factory serving only the named site-local system. Systems sharing
/// `Codec::Identity` are disambiguated by their `AlgorithmName` attribute,
/// not by the codec, so the factory rejects other names with `miss`.
fn named_attr_factory(
    serves: &'static str,
    miss: &'static str,
) -> impl for<'a> Fn(&'a Multiproof) -> Result<Box<dyn AttrView + 'a>, Error> + Send + Sync + 'static
{
    move |mp| {
        let attrs = SiteLocalAttrs::new(mp)?;
        if attrs.name.as_slice() == serves.as_bytes() {
            Ok(Box::new(attrs))
        } else {
            Err(MultiproofError::InvalidAttribute(AttrId::AlgorithmName, miss).into())
        }
    }
}

/// build a site-local proof through the public `Builder` setters and decode
/// it back from its wire encoding, the way site-local proofs usually arrive
fn decoded_site_local_proof(name: &str) -> Multiproof {
    let built = Builder::new(Codec::Identity)
        .with_comment("site-local proof")
        .with_proof_data(&[0x5Au8; 32])
        .with_proof_role(ROLE_SITE_LOCAL_BASE + 7)
        .with_role_name("site")
        .with_algorithm_name(name)
        .with_transcript_mode(TranscriptMode::Keccak)
        .try_build()
        .unwrap();
    let bytes: Vec<u8> = built.into();
    Multiproof::try_from(bytes.as_ref()).unwrap()
}

#[test]
fn test_site_local_builder_stamps_attributes() {
    let built = Builder::new(Codec::Identity)
        .with_proof_data(&[0x5Au8; 32])
        .with_proof_role(ROLE_SITE_LOCAL_BASE)
        .with_role_name("site")
        .with_algorithm_name("my-protocol")
        .with_transcript_mode(TranscriptMode::Keccak)
        .try_build()
        .unwrap();
    assert_eq!(built.codec(), Codec::Identity);
    assert_eq!(
        built
            .attributes
            .get(&AttrId::AlgorithmName)
            .unwrap()
            .as_slice(),
        b"my-protocol".as_slice()
    );
}

/// Test that a site-local proof built through the public setters roundtrips
/// through the wire encoding unchanged.
#[test]
fn test_site_local_wire_roundtrip() {
    let decoded = decoded_site_local_proof("my-protocol");
    assert_eq!(decoded.codec(), Codec::Identity);
    assert_eq!(
        decoded
            .attributes
            .get(&AttrId::AlgorithmName)
            .unwrap()
            .as_slice(),
        b"my-protocol".as_slice()
    );
    assert_eq!(
        decoded
            .attributes
            .get(&AttrId::RoleName)
            .unwrap()
            .as_slice(),
        b"site".as_slice()
    );
    let again: Vec<u8> = decoded.clone().into();
    let redecoded = Multiproof::try_from(again.as_ref()).unwrap();
    assert_eq!(redecoded, decoded);
}

/// Test that site-local views build through the `ViewBuilder` with a
/// registered local factory per kind: attributes, data, and statement.
#[test]
fn test_site_local_factory_dispatch() {
    let mp = decoded_site_local_proof("my-protocol");

    // the attributes view reports the viewed statement's role and names the
    // site-local system through its subject read
    let attrs = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(Codec::Identity, attr_factory)
        .build()
        .unwrap();
    assert_eq!(
        attrs.role().unwrap(),
        ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE + 7)
    );
    assert_eq!(attrs.subject().unwrap(), b"my-protocol");
    assert_eq!(attrs.attribute_count(), 5);
    assert_missing(attrs.scheme_suite(), AttrId::SchemeSuite);

    // the data view returns the proof payload
    let data = ViewBuilder::new(&mp)
        .data()
        .with_local_codec(Codec::Identity, data_factory)
        .build()
        .unwrap();
    assert_eq!(data.proof_data().unwrap(), &[0x5Au8; 32]);
    assert_missing(data.public_key(), AttrId::PublicKey);
    assert_eq!(
        data.attribute_value(AttrId::AlgorithmName).unwrap(),
        b"my-protocol"
    );

    // the statement view mutates under the statement rules
    let statement = ViewBuilder::new(&mp)
        .statement()
        .with_local_codec(Codec::Identity, statement_factory)
        .build()
        .unwrap();
    let mutated = statement.with_context(b"/site/path").unwrap();
    assert_eq!(
        mutated.attributes.get(&AttrId::Context).unwrap(),
        b"/site/path"
    );
    let bytes: Vec<u8> = mutated.into();
    assert!(Multiproof::try_from(bytes.as_ref()).is_ok());
    // removing the statement payload violates the rules
    let err = statement.remove_attribute(AttrId::ProofData).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingProofData)),
        "unexpected error: {err:?}"
    );
}

/// Test that two site-local systems sharing the `Codec::Identity` codec but
/// carrying different `AlgorithmName` values each reach the factory that
/// serves their system through caller-side branching.
#[test]
fn test_algorithm_name_branching() {
    let alpha = decoded_site_local_proof("alpha-protocol");
    let beta = decoded_site_local_proof("beta-protocol");

    let attrs = ViewBuilder::new(&alpha)
        .attr()
        .with_local_codec(
            Codec::Identity,
            named_attr_factory("alpha-protocol", "this factory serves alpha-protocol only"),
        )
        .build()
        .unwrap();
    assert_eq!(attrs.subject().unwrap(), b"alpha-protocol");

    let attrs = ViewBuilder::new(&beta)
        .attr()
        .with_local_codec(
            Codec::Identity,
            named_attr_factory("beta-protocol", "this factory serves beta-protocol only"),
        )
        .build()
        .unwrap();
    assert_eq!(attrs.subject().unwrap(), b"beta-protocol");

    // the factory serving alpha rejects beta: the built-in dispatch never
    // supports a site-local codec, so the factory's error propagates
    let err = ViewBuilder::new(&beta)
        .attr()
        .with_local_codec(
            Codec::Identity,
            named_attr_factory("alpha-protocol", "this factory serves alpha-protocol only"),
        )
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::AlgorithmName, _))
        ) && err.to_string().contains("serves alpha-protocol only"),
        "unexpected error: {err:?}"
    );
}

/// helper asserting an unsupported-proof-codec error for the given codec
fn assert_unsupported_proof_codec(err: &Error, codec: Codec) {
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnsupportedProofCodec(got)) if *got == codec
        ),
        "unexpected error: {err:?}"
    );
}

/// Test that a codec with neither built-in dispatch nor a registered
/// factory reports the unsupported proof codec, and that the fallthrough
/// consults a factory registered for the codec the dispatch failed on.
#[test]
fn test_site_local_fallthrough_per_kind() {
    let mp = decoded_site_local_proof("my-protocol");
    let err = ViewBuilder::new(&mp).attr().build().err().unwrap();
    assert_unsupported_proof_codec(&err, Codec::Identity);
    let err = ViewBuilder::new(&mp).data().build().err().unwrap();
    assert_unsupported_proof_codec(&err, Codec::Identity);
    let err = ViewBuilder::new(&mp).statement().build().err().unwrap();
    assert_unsupported_proof_codec(&err, Codec::Identity);

    // the site-local codec falls through to the registered factory, whose
    // error then propagates unchanged
    let err = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(
            Codec::Identity,
            |_: &Multiproof| -> Result<Box<dyn AttrView>, Error> {
                Err(Error::Multiproof(MultiproofError::MissingSigil))
            },
        )
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingSigil)),
        "unexpected error: {err:?}"
    );
}

/// Test that a statement whose proof-system codec is not a built-in one
/// rejects through dispatch even when a factory serves a different codec.
#[test]
fn test_unregistered_codec_rejected() {
    let codec = Codec::Bls12381G1Msig;
    let mp = Builder::new(codec)
        .with_proof_data(&[0x5Au8; 32])
        .with_proof_role(0)
        .with_freshness(&[0x0Du8; 32])
        .with_scheme_suite("test-suite-v1")
        .with_transcript_mode(TranscriptMode::Keccak)
        .try_build()
        .unwrap();

    let err = ViewBuilder::new(&mp).attr().build().err().unwrap();
    assert_unsupported_proof_codec(&err, codec);
    let err = ViewBuilder::new(&mp).data().build().err().unwrap();
    assert_unsupported_proof_codec(&err, codec);
    let err = ViewBuilder::new(&mp).statement().build().err().unwrap();
    assert_unsupported_proof_codec(&err, codec);

    // a factory registered for `Codec::Identity` never serves this codec
    let err = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(Codec::Identity, attr_factory)
        .build()
        .err()
        .unwrap();
    assert_unsupported_proof_codec(&err, codec);
}

/// Test that a repeat `with_local_codec` call for the same kind and codec
/// replaces the earlier factory.
#[test]
fn test_factory_reregistration_replaces() {
    let beta = decoded_site_local_proof("beta-protocol");
    let attrs = ViewBuilder::new(&beta)
        .attr()
        .with_local_codec(
            Codec::Identity,
            named_attr_factory("alpha-protocol", "this factory serves alpha-protocol only"),
        )
        .with_local_codec(
            Codec::Identity,
            named_attr_factory("beta-protocol", "this factory serves beta-protocol only"),
        )
        .build()
        .unwrap();
    assert_eq!(attrs.subject().unwrap(), b"beta-protocol");
}

/// Test that a factory error propagates unchanged.
#[test]
fn test_factory_error_propagates() {
    let mp = decoded_site_local_proof("my-protocol");
    let err = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(
            Codec::Identity,
            |_: &Multiproof| -> Result<Box<dyn AttrView>, Error> {
                Err(Error::Multiproof(MultiproofError::MissingSigil))
            },
        )
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingSigil)),
        "unexpected error: {err:?}"
    );
}

/// Test views over a site-local codec whose statement lost its
/// `AlgorithmName` attribute: the factory reports the named miss, the
/// fallthrough reports the unsupported codec, and the statement view
/// refuses to produce such a statement in the first place.
#[test]
fn test_views_on_site_local_without_algorithm_name() {
    let mp = decoded_site_local_proof("my-protocol");

    // the statement view fails closed: removing the algorithm name from a
    // site-local statement violates the statement rules
    let statement = ViewBuilder::new(&mp)
        .statement()
        .with_local_codec(Codec::Identity, statement_factory)
        .build()
        .unwrap();
    let err = statement
        .remove_attribute(AttrId::AlgorithmName)
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::MissingAttribute(AttrId::AlgorithmName))
        ),
        "unexpected error: {err:?}"
    );

    // a statement arriving by other means can lack the attribute; the
    // registered factory then reports the named miss
    let mut stripped = mp.clone();
    stripped.attributes.remove(&AttrId::AlgorithmName);
    let err = ViewBuilder::new(&stripped)
        .attr()
        .with_local_codec(Codec::Identity, attr_factory)
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::MissingAttribute(AttrId::AlgorithmName))
        ),
        "unexpected error: {err:?}"
    );

    // without a factory the unsupported codec propagates
    let err = ViewBuilder::new(&stripped).attr().build().err().unwrap();
    assert_unsupported_proof_codec(&err, Codec::Identity);
}

/// Test that a factory may return a view that borrows the viewed
/// Multiproof. The helper function pins the lifetime so closure inference
/// stays simple.
#[test]
fn test_factory_receives_borrowed_multiproof() {
    fn borrowed_attr_view(mp: &Multiproof) -> Box<dyn AttrView + '_> {
        Box::new(SiteLocalAttrs {
            name: mp
                .attributes
                .get(&AttrId::AlgorithmName)
                .cloned()
                .unwrap_or_default(),
            mp,
        })
    }

    let mp = decoded_site_local_proof("my-protocol");
    let attrs = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(Codec::Identity, |mp: &Multiproof| {
            Ok(borrowed_attr_view(mp))
        })
        .build()
        .unwrap();
    assert_eq!(attrs.subject().unwrap(), b"my-protocol");
    assert_eq!(attrs.attribute_count(), 5);
}

/// Test that the builder is `Send + Sync` with and without registered
/// factories.
#[test]
fn test_builder_with_factory_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send_sync_value<T: Send + Sync>(_: &T) {}

    let mp = decoded_site_local_proof("my-protocol");
    let plain = ViewBuilder::new(&mp).attr();
    let with_factory = ViewBuilder::new(&mp)
        .attr()
        .with_local_codec(Codec::Identity, attr_factory);
    assert_send_sync::<ViewBuilder<'static, multi_proof::Unselected>>();
    assert_send_sync_value(&plain);
    assert_send_sync_value(&with_factory);
}

/// helper asserting a missing-attribute error of the given id
fn assert_missing(result: Result<impl Sized, Error>, id: AttrId) {
    let err = result.err().expect("expected a missing-attribute error");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::MissingAttribute(got)) if got == id
        ),
        "unexpected error: {err:?}"
    );
}
