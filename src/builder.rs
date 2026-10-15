// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Attributes, Error, Multiproof, multiproof::EncodedMultiproof};
use multi_base::Base;
use multi_cid::Cid;
use multi_codec::Codec;
use multi_trait::EncodeInto;
use multi_transcript::TranscriptMode;
use multi_util::{BaseEncoded, EncodingInfo, Varuint};

/// Builder for evidence containers
///
/// A consuming builder: each `with_*` call takes ownership of the builder and
/// returns it, so calls chain into a single `try_build`. Attributes land in a
/// canonical b-tree keyed by [`AttrId`]; setting an id twice keeps the last
/// call's value on the built container. Decode rejects duplicate ids, the
/// builder simply overwrites them. The typed helpers stamp the canonical
/// value encoding of their attribute: the position helpers record the
/// canonical binary encoding of a `Cid` and the varuint of every counter.
#[derive(Clone, Default)]
pub struct Builder {
    codec: Codec,
    comment: Option<String>,
    base_encoding: Option<Base>,
    attributes: Option<Attributes>,
}

impl Builder {
    /// create a new multiproof for the given proof-system codec
    #[must_use]
    pub fn new(codec: Codec) -> Self {
        Self {
            codec,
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

    /// add the proof payload bytes
    ///
    /// The proof-data attribute is mandatory on every statement and must not
    /// be empty. Its per-suite size cap is enforced against the scheme-suite
    /// registry by statement validation, so `try_build` and every decode
    /// path reject an oversize payload.
    #[must_use]
    pub fn with_proof_data(self, data: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.with_attribute(AttrId::ProofData, data)
    }

    /// add the self-identifying proof role id
    ///
    /// The id rides the wire as a varuint; the protocol ids (0 authorization,
    /// 1 key-publication) and the site-local id base are defined by
    /// [`crate::ProofRole`]. Statement validation rejects ids in the
    /// reserved range with [`crate::MultiproofError::ReservedRole`] and
    /// non-canonical role encodings with
    /// [`crate::MultiproofError::InvalidAttribute`].
    #[must_use]
    pub fn with_proof_role(self, role: u64) -> Self {
        self.with_attribute(AttrId::ProofRole, &Vec::from(Varuint(role)))
    }

    /// add the site-local role name
    ///
    /// Only site-local proof roles carry a role name; a protocol role with a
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
    #[must_use]
    pub fn with_scheme_suite(self, suite: &str) -> Self {
        self.with_attribute(AttrId::SchemeSuite, suite)
    }

    /// add the algorithm name of a site-local proof system
    ///
    /// Site-local proof systems report [`Codec::Identity`] as their
    /// proof-system codec and identify themselves through this attribute,
    /// mirroring the custom-protocol keys of the `multi-key` crate.
    #[must_use]
    pub fn with_algorithm_name(self, name: &str) -> Self {
        self.with_attribute(AttrId::AlgorithmName, name)
    }

    /// add the transcript sponge mode the statement was built under
    ///
    /// The mode rides the wire as a varuint (0 Keccak, 1 Shake256); a proof
    /// built in one mode verifies only in that mode.
    #[must_use]
    pub fn with_transcript_mode(self, mode: TranscriptMode) -> Self {
        self.with_attribute(AttrId::TranscriptMode, &Vec::from(Varuint(mode.as_u8())))
    }

    /// add the entry sequence number of the log position the proof binds
    #[must_use]
    pub fn with_seq_no(self, seq_no: u64) -> Self {
        self.with_attribute(AttrId::SeqNo, &Vec::from(Varuint(seq_no)))
    }

    /// add the canonical binary encoding of the entry's predecessor CID
    #[must_use]
    pub fn with_prev_cid(self, cid: &Cid) -> Self {
        self.with_attribute(AttrId::PrevCid, &cid.encode_into())
    }

    /// add the canonical binary encoding of the entry's lipmaa link CID
    ///
    /// A position that is not a lipmaa position records the null CID.
    #[must_use]
    pub fn with_lipmaa_cid(self, cid: &Cid) -> Self {
        self.with_attribute(AttrId::LipmaaCid, &cid.encode_into())
    }

    /// add the canonical binary encoding of the log's genesis entry CID
    ///
    /// A genesis entry records the null CID.
    #[must_use]
    pub fn with_genesis_cid(self, cid: &Cid) -> Self {
        self.with_attribute(AttrId::GenesisCid, &cid.encode_into())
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
    /// Returns [`crate::MultiproofError::MissingProofData`] when the
    /// statement carries no proof-data attribute or carries an empty one,
    /// and the statement-rule errors from [`Multiproof::validate_statement`]
    /// for the role and scheme-suite semantics: a known proof role with
    /// consistent role naming, the mandatory attributes of the statement's
    /// role and proof-system codec, and a public-key attribute that decodes
    /// as a `Multikey` matching the key-algorithm attribute.
    pub fn try_build(self) -> Result<Multiproof, Error> {
        let mp = Multiproof {
            codec: self.codec,
            comment: self.comment.unwrap_or_default(),
            attributes: self.attributes.unwrap_or_default(),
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

    /// the raw wire id of a site-local role used by these tests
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
    /// of the authorization role and a non-`Identity` proof-system codec
    fn authorization_builder(codec: Codec) -> Builder {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0xCA, 0xFE]);
        Builder::new(codec)
            .with_proof_data(&[0xA5u8; 64])
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(multi_transcript::TranscriptMode::ACTIVE)
    }

    #[test]
    fn test_build_minimal() {
        let mp = authorization_builder(Codec::EddsaMsig).try_build().unwrap();
        assert_eq!(mp.comment, "");
        assert_eq!(mp.attributes.len(), 5);
        assert_eq!(mp.codec(), Codec::EddsaMsig);
    }

    #[test]
    fn test_build_missing_proof_data() {
        let cases = [
            None::<Builder>,
            Some(Builder::new(Codec::Identity).with_proof_data(&[])),
        ];
        for b in cases.into_iter().flatten() {
            let err = b.try_build().unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(crate::error::MultiproofError::MissingProofData)
                ),
                "unexpected error: {err:?}"
            );
            assert_eq!(err.kind(), "Multiproof");
        }
    }

    #[test]
    fn test_build_sets_every_attribute() {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0xCA, 0xFE]);
        let public_key = x25519_pub_multikey();
        let mp = Builder::new(Codec::XeddsaMsig)
            .with_comment("full")
            .with_proof_data(&[1; 16])
            .with_proof_role(SITE_LOCAL_ID + 7)
            .with_role_name(ROLE_NAME)
            .with_key_algorithm(Codec::X25519Pub)
            .with_public_key(&public_key)
            .with_subject(&[3; 8])
            .with_key_purpose(2)
            .with_context(&b"path"[..])
            .with_freshness(&freshness)
            .with_scheme_suite("xeddsa-x25519-v1")
            .with_algorithm_name("site-local")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        assert_eq!(mp.attributes.len(), 12);
        // every typed helper stamped its attribute with the right value form
        assert_eq!(
            mp.attributes.get(&AttrId::ProofRole).unwrap(),
            &Vec::from(Varuint(SITE_LOCAL_ID + 7))
        );
        assert_eq!(
            mp.attributes.get(&AttrId::KeyAlgorithm).unwrap(),
            &Vec::from(Codec::X25519Pub)
        );
        assert_eq!(
            mp.attributes.get(&AttrId::KeyPurpose).unwrap(),
            &Vec::from(Varuint(2u8))
        );
        assert_eq!(
            mp.attributes.get(&AttrId::TranscriptMode).unwrap(),
            &Vec::from(Varuint(TranscriptMode::ACTIVE.as_u8()))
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
            Varbytes::new(mp.attributes.get(&AttrId::ProofData).unwrap().clone()).encode_into();
        let (vb, rest) = Varbytes::try_decode_from(wire.as_slice()).unwrap();
        assert_eq!(vb.to_inner(), vec![1u8; 16]);
        let empty: &[u8] = &[];
        assert_eq!(rest, empty);
    }

    #[test]
    fn test_build_overwrites_attribute() {
        let mp = Builder::new(Codec::Identity)
            .with_proof_role(SITE_LOCAL_ID)
            .with_role_name(ROLE_NAME)
            .with_algorithm_name("site-local")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .with_proof_data(&[1])
            .with_proof_data(&[2, 2])
            .try_build()
            .unwrap();
        assert_eq!(mp.attributes.get(&AttrId::ProofData).unwrap(), &vec![2, 2]);
    }

    #[test]
    fn test_build_encoded_string_round_trip() {
        let mp = authorization_builder(Codec::EddsaMsig)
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
