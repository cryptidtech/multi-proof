// SPDX-License-Identifier: Apache-2.0
use crate::role::{Family, Purpose, Role};
use crate::{AttrId, Attributes, Error, Multiproof, multiproof::EncodedMultiproof};
use multi_base::Base;
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_sponge::SpongeMode;
use multi_util::{BaseEncoded, EncodingInfo, Varuint};

/// Builder for evidence containers
///
/// A consuming builder: each `with_*` call takes ownership of the builder and
/// returns it, so calls chain into a single `try_build`. Attributes land in a
/// canonical b-tree keyed by [`AttrId`]; setting an id twice keeps the last
/// call's value on the built container. Decode rejects duplicate ids, the
/// builder simply overwrites them. The typed helpers stamp the canonical
/// value encoding of their attribute: the position helpers record the
/// canonical multihash encoding of a link and the varuint of every counter.
#[derive(Clone, Default)]
pub struct Builder {
    role: Role,
    family: Family,
    purpose: Purpose,
    comment: Option<String>,
    base_encoding: Option<Base>,
    attributes: Option<Attributes>,
    payload: Option<Vec<u8>>,
}

impl Builder {
    /// create a new multiproof with the given role, family, and purpose
    ///
    /// The header fields name the side the container is for, the proof
    /// family the payload dispatches on, and the authorization semantics
    /// the pipeline dispatches on. The proof-system codec is not a
    /// builder input: a built-in family resolves its codec through the
    /// scheme suite, and a site-local family carries none.
    #[must_use]
    pub fn new(role: Role, family: Family, purpose: Purpose) -> Self {
        Self {
            role,
            family,
            purpose,
            ..Default::default()
        }
    }

    /// set the base string encoding for [`Builder::try_build_encoded`]
    #[must_use]
    pub const fn with_base_encoding(mut self, base: Base) -> Self {
        self.base_encoding = Some(base);
        self
    }

    /// set the comment
    #[must_use]
    pub fn with_comment(mut self, comment: &str) -> Self {
        self.comment = Some(comment.to_string());
        self
    }

    /// set the family payload
    ///
    /// The proof material of a prover container, or the challenge program
    /// and family policy material of a verifier container. The payload is
    /// mandatory on no statement: a prover builds the placeholder
    /// statement first — the statement with a one-byte payload the
    /// challenge derives over — and completes it with the proof material
    /// afterwards.
    #[must_use]
    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = Some(payload);
        self
    }

    /// add an attribute value by id
    ///
    /// The generic form of the typed helpers; use it for site-local facts.
    /// An id already present is replaced.
    #[must_use]
    pub fn with_attribute(self, attr: AttrId, data: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        let mut attributes = self.attributes.unwrap_or_default();
        attributes.insert(attr, data.as_ref().to_vec());
        Self {
            attributes: Some(attributes),
            ..self
        }
    }

    /// add the site-local role name
    ///
    /// Only site-local families carry a role name; a built-in family with a
    /// role name is a contradiction rejected by the statement rules. The
    /// value must be valid UTF-8, non-empty, and at most 64 bytes.
    #[must_use]
    pub fn with_role_name(self, name: &str) -> Self {
        self.with_attribute(AttrId::RoleName, name)
    }

    /// add the key codec of the proven public key
    #[must_use]
    pub fn with_key_algorithm(self, codec: Codec) -> Self {
        self.with_attribute(AttrId::KeyAlgorithm, &Vec::from(codec))
    }

    /// add the canonical `Multikey` wire bytes of the proven public key
    #[must_use]
    pub fn with_public_key(self, key: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.with_attribute(AttrId::PublicKey, key)
    }

    /// add the identity bytes of the subject the proof speaks for
    #[must_use]
    pub fn with_subject(self, subject: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.with_attribute(AttrId::Subject, subject)
    }

    /// add the purpose of the proven key: 0 signing, 1 dh, 2 kem, 3 encryption
    #[must_use]
    pub fn with_key_purpose(self, purpose: u8) -> Self {
        self.with_attribute(AttrId::KeyPurpose, &Vec::from(Varuint(purpose)))
    }

    /// add the application context, e.g. a publication path
    #[must_use]
    pub fn with_context(self, context: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.with_attribute(AttrId::Context, context)
    }

    /// add the position-derived freshness digest, exactly 32 raw bytes
    #[must_use]
    pub fn with_freshness(self, freshness: &[u8; 32]) -> Self {
        self.with_attribute(AttrId::Freshness, freshness.as_slice())
    }

    /// add the registry-registered scheme-suite string
    ///
    /// A statement of a built-in family resolves its proof system through
    /// this attribute; a statement of a site-local family carries none.
    #[must_use]
    pub fn with_scheme_suite(self, suite: &str) -> Self {
        self.with_attribute(AttrId::SchemeSuite, suite)
    }

    /// add the algorithm name of a site-local proof system
    ///
    /// A site-local family names its proof system through this attribute,
    /// mirroring the custom-protocol keys of the `multi-key` crate. A
    /// statement of a built-in family resolves its proof system through
    /// the scheme suite instead.
    #[must_use]
    pub fn with_algorithm_name(self, name: &str) -> Self {
        self.with_attribute(AttrId::AlgorithmName, name)
    }

    /// add the statement sponge mode the statement was built under
    ///
    /// The mode rides the wire as a varuint (0 Keccak, 1 Shake256); a proof
    /// built in one mode verifies only in that mode.
    #[must_use]
    pub fn with_sponge_mode(self, mode: SpongeMode) -> Self {
        self.with_attribute(AttrId::SpongeMode, &Vec::from(Varuint(mode.as_u8())))
    }

    /// add the entry sequence number of the log position the proof binds
    #[must_use]
    pub fn with_seq_no(self, seq_no: u64) -> Self {
        self.with_attribute(AttrId::SeqNo, &Vec::from(Varuint(seq_no)))
    }

    /// add the canonical multihash encoding of the entry's predecessor link
    #[must_use]
    pub fn with_prev_link(self, link: &Multihash) -> Self {
        self.with_attribute(AttrId::PrevLink, &Vec::from(link))
    }

    /// add the canonical multihash encoding of the entry's lipmaa link
    ///
    /// A position that is not a lipmaa position records the null link.
    #[must_use]
    pub fn with_lipmaa_link(self, link: &Multihash) -> Self {
        self.with_attribute(AttrId::LipmaaLink, &Vec::from(link))
    }

    /// add the canonical multihash encoding of the log's genesis entry link
    ///
    /// A genesis entry records the null link.
    #[must_use]
    pub fn with_genesis_link(self, link: &Multihash) -> Self {
        self.with_attribute(AttrId::GenesisLink, &Vec::from(link))
    }

    /// add the entry version of the log position
    #[must_use]
    pub fn with_entry_version(self, entry_version: u64) -> Self {
        self.with_attribute(AttrId::EntryVersion, &Vec::from(Varuint(entry_version)))
    }

    /// add the protocol version of the log position
    #[must_use]
    pub fn with_protocol_version(self, protocol_version: u64) -> Self {
        self.with_attribute(
            AttrId::ProtocolVersion,
            &Vec::from(Varuint(protocol_version)),
        )
    }

    /// build a base encoded multiproof
    ///
    /// # Errors
    ///
    /// Returns the [`Builder::try_build`] errors; the string encoding never
    /// fails beyond that.
    pub fn try_build_encoded(self) -> Result<EncodedMultiproof, Error> {
        Ok(BaseEncoded::new(
            self.base_encoding
                .unwrap_or_else(Multiproof::preferred_encoding),
            self.try_build()?,
        ))
    }

    /// try to build it
    ///
    /// The built statement is validated against the full cross-attribute
    /// rule set of [`Multiproof::validate_statement`].
    ///
    /// # Errors
    ///
    /// Returns the statement-rule errors of
    /// [`Multiproof::validate_statement`]: the sponge mode of the
    /// statement, the mandatory attributes of the container's purpose and
    /// family, the role-name and algorithm-name semantics of the family,
    /// a public-key attribute that decodes as a `Multikey` matching the
    /// key-algorithm attribute, and for a built-in family the registry
    /// pairing of the scheme suite with the family and purpose plus the
    /// per-suite proof cap of the family payload.
    pub fn try_build(self) -> Result<Multiproof, Error> {
        let mp = Multiproof {
            role: self.role,
            family: self.family,
            purpose: self.purpose,
            comment: self.comment.unwrap_or_default(),
            attributes: self.attributes.unwrap_or_default(),
            payload: self.payload.unwrap_or_default(),
        };
        mp.validate_statement()?;
        Ok(mp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_trait::{EncodeInto, TryDecodeFrom};
    use multi_util::{CodecInfo, Varbytes};

    const ROLE_NAME: &str = "site";

    /// the raw wire id of a site-local family used by these tests
    const SITE_LOCAL_ID: u64 = 1 << 32;

    /// a deterministic X25519 public key in canonical `Multikey` wire form,
    /// derived from a fixed private-key byte set
    fn x25519_pub_multikey() -> Vec<u8> {
        use multi_key::{Builder as MkBuilder, ViewBuilder};

        let sk = MkBuilder::new(multi_codec::Codec::X25519Priv)
            .with_key_bytes(&[0x42u8; 32])
            .try_build()
            .unwrap();
        let conv = ViewBuilder::new(&sk).conv().build().unwrap();
        conv.to_public_key().unwrap().into()
    }

    /// a complete authorization statement builder: every mandatory attribute
    /// of the log-event-authorization purpose in a built-in family
    fn authorization_builder() -> Builder {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0xCA, 0xFE]);
        Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_freshness(&freshness)
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
    }

    #[test]
    fn test_build_minimal() {
        let mp = authorization_builder()
            .with_payload(vec![0])
            .try_build()
            .unwrap();
        assert_eq!(mp.comment, "");
        assert_eq!(mp.attributes.len(), 3);
        assert_eq!(mp.codec(), Codec::EddsaMsig);
        assert_eq!(mp.role(), Role::Prover);
        assert_eq!(mp.family(), Family::SignedChallenge);
        assert_eq!(mp.purpose(), Purpose::LogEventAuthorization);
        assert_eq!(mp.payload(), &[0u8]);
    }

    #[test]
    fn test_build_missing_mandatory_attributes() {
        // a log-event-authorization statement without a freshness attribute
        let err = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(crate::error::MultiproofError::MissingAttribute(
                AttrId::Freshness
            ))
        ));
        // a key publication without the published key rejects the same
        // way: the mandatory gate names the first absent attribute, and
        // the published-key miss alone names itself once the key codec
        // rides
        let err = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_freshness(&[0u8; 32])
        .with_scheme_suite("xeddsa-x25519-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(crate::error::MultiproofError::MissingAttribute(
                AttrId::KeyAlgorithm
            ))
        ));
        let err = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_freshness(&[0u8; 32])
        .with_key_algorithm(Codec::Ed25519Pub)
        .with_scheme_suite("xeddsa-x25519-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(crate::error::MultiproofError::MissingAttribute(
                AttrId::PublicKey
            ))
        ));
    }

    #[test]
    fn test_build_sets_every_attribute() {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0xCA, 0xFE]);
        let public_key = x25519_pub_multikey();
        let mp = Builder::new(
            Role::Prover,
            Family::SiteLocal(SITE_LOCAL_ID + 7),
            Purpose::SiteLocal(SITE_LOCAL_ID),
        )
        .with_comment("full")
        .with_role_name(ROLE_NAME)
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&public_key)
        .with_subject(&[3; 8])
        .with_key_purpose(2)
        .with_context(&b"path"[..])
        .with_freshness(&freshness)
        .with_algorithm_name("site-local")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![1; 16])
        .try_build()
        .unwrap();

        assert_eq!(mp.attributes.len(), 9);
        assert_eq!(
            mp.attributes.get(&AttrId::KeyAlgorithm).unwrap(),
            &Vec::from(Codec::X25519Pub)
        );
        assert_eq!(
            mp.attributes.get(&AttrId::KeyPurpose).unwrap(),
            &Vec::from(Varuint(2u8))
        );
        assert_eq!(
            mp.attributes.get(&AttrId::SpongeMode).unwrap(),
            &Vec::from(Varuint(SpongeMode::ACTIVE.as_u8()))
        );
        assert_eq!(
            mp.attributes.get(&AttrId::Freshness).unwrap().as_slice(),
            freshness.as_slice()
        );
        // the public-key attribute is the real `Multikey` wire form its
        // key-algorithm attribute names
        let decoded_key = multi_key::Multikey::try_from(
            mp.attributes.get(&AttrId::PublicKey).unwrap().as_slice(),
        )
        .unwrap();
        assert_eq!(decoded_key.codec(), Codec::X25519Pub);

        // attributes re-decode through their wire framing
        let wire: Vec<u8> =
            Varbytes::new(mp.attributes.get(&AttrId::Context).unwrap().clone()).encode_into();
        let (vb, rest) = Varbytes::try_decode_from(wire.as_slice()).unwrap();
        assert_eq!(vb.to_inner(), b"path");
        let empty: &[u8] = &[];
        assert_eq!(rest, empty);
    }

    #[test]
    fn test_build_overwrites_attribute() {
        let mp = Builder::new(
            Role::Prover,
            Family::SiteLocal(SITE_LOCAL_ID),
            Purpose::SiteLocal(SITE_LOCAL_ID),
        )
        .with_role_name("site")
        .with_algorithm_name("site-local")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_attribute(AttrId::Subject, &[1])
        .with_attribute(AttrId::Subject, &[2, 2])
        .try_build()
        .unwrap();
        assert_eq!(mp.attributes.get(&AttrId::Subject).unwrap(), &vec![2, 2]);
    }

    #[test]
    fn test_build_encoded_string_round_trip() {
        let mp = authorization_builder()
            .with_payload(vec![0])
            .with_comment("encoded")
            .try_build_encoded()
            .unwrap();
        assert_eq!(mp.encoding(), Base::Base16Lower);
        let s = mp.to_string();
        let again = EncodedMultiproof::try_from(s.as_str()).unwrap();
        assert_eq!(again, mp);
        let inner: Multiproof = mp.to_inner();
        let bytes: Vec<u8> = inner.clone().into();
        let decoded = Multiproof::try_from(bytes.as_ref()).unwrap();
        assert_eq!(decoded, inner);
    }
}
