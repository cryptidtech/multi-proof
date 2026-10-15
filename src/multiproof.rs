// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Error, error::MultiproofError};
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};
use std::{collections::BTreeMap, fmt};

/// the multicodec sigil of the multiproof evidence container
///
/// The evidence container is the self-describing statement object: it
/// carries the ordered attribute table, the proof payload, the kind
/// identifier (the proof-role attribute), and the position attributes the
/// freshness derivation binds. The retired statement sigil `0xd01330`
/// rejects at decode with [`MultiproofError::RemovedSigil`].
pub const SIGIL: Codec = Codec::MultiproofEvidence;

/// the raw varuint values of the retired container sigils
///
/// They left the multicodec table in the 2.0.0 sigil allocation, so a
/// decoder can no longer name them; their varint bytes map to
/// [`MultiproofError::RemovedSigil`] instead of an unknown-code error.
const REMOVED_SIGILS: [u64; 2] = [0xd0_1330, 0xd0_1331];

/// decode the container sigil that opens the wire bytes
///
/// The shared first step of every evidence-protocol container decoder: the
/// sigil varint splits off the payload, a retired sigil varint reports
/// [`MultiproofError::RemovedSigil`], and every other decode failure
/// propagates as the transparent multicodec error.
///
/// # Errors
///
/// Returns [`MultiproofError::RemovedSigil`] for the retired `0xd01330`
/// and `0xd01331` varint bytes, and the multicodec error of an unparseable
/// or unknown sigil varint otherwise.
pub(crate) fn decode_container_sigil(bytes: &[u8]) -> Result<(Codec, &[u8]), Error> {
    Codec::try_decode_from(bytes).map_err(|err| -> Error {
        if let Ok((raw, _)) = Varuint::<u64>::try_decode_from(bytes) {
            let inner = raw.to_inner();
            if REMOVED_SIGILS.contains(&inner) {
                return MultiproofError::RemovedSigil(inner).into();
            }
        }
        err.into()
    })
}

/// the evidence kind the proof-role attribute carries
///
/// The evidence container self-describes its kind through the proof-role
/// attribute (id 0x01): raw id 0 is authorization and raw id 1 is
/// proof-of-possession, keeping the current meaning of the two raw ids. The
/// uniform verification pipeline and every script export dispatch on the
/// kind; a site-local role or any other raw id has no kind, and every
/// kind-consuming surface rejects it with [`MultiproofError::UnknownKind`].
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum ProofKind {
    /// the authorization kind (raw id 0)
    Authorization,
    /// the proof-of-possession kind (raw id 1)
    ProofOfPossession,
}

impl ProofKind {
    /// the raw id the proof-role attribute carries
    #[must_use]
    pub const fn id(&self) -> u64 {
        match self {
            Self::Authorization => 0,
            Self::ProofOfPossession => 1,
        }
    }

    /// the proof role the kind rides as
    ///
    /// Raw id 0 is the authorization role and raw id 1 is the
    /// key-publication role, the statement role that publishes a key by
    /// proving possession of it.
    #[must_use]
    pub const fn role(&self) -> crate::ProofRole {
        match self {
            Self::Authorization => crate::ProofRole::Authorization,
            Self::ProofOfPossession => crate::ProofRole::KeyPublication,
        }
    }
}

/// Maximum number of attributes a single decoded [`Multiproof`] will accept.
///
/// Every legitimate multiproof carries at most a handful of attributes (proof
/// payload, role, key material, …). The 256 ceiling comfortably covers every
/// codec this crate emits while bounding the work a crafted input can force
/// the decoder to perform (mitigates CWE-400).
pub const MAX_ATTRIBUTES: usize = 256;

/// Maximum total decoded size (in bytes) a single [`Multiproof`] will accept
/// when decoding from untrusted wire data.
///
/// The 16 MiB ceiling comfortably exceeds every legitimate multiproof payload
/// in this stack while bounding the worst-case allocation an attacker can
/// trigger with a crafted length prefix. Each `Varbytes` attribute payload is
/// also individually capped by `multi_util::varbytes::DEFAULT_MAX` via the
/// `Varbytes::try_decode_from` path. Mitigates CWE-400.
pub const MAX_DECODED_SIZE: usize = 16 * 1024 * 1024;

/// A base encoded Multiproof structure
pub type EncodedMultiproof = BaseEncoded<Multiproof>;

/// The Multiproof attributes type
pub type Attributes = BTreeMap<AttrId, Vec<u8>>;

/// The main evidence structure: a proof-system codec, a comment, and the
/// attributes carrying the proof's facts.
///
/// The codec names the proof system that produced the proof payload (the
/// `proof-data` attribute); the sigil codec on the wire is always
/// [`SIGIL`] ([`Codec::MultiproofEvidence`]). Attributes sort canonically
/// by [`AttrId`], so the encoding is a canonical form of the content. The
/// container carries public evidence only — no secret material ever enters
/// a `Multiproof` — so equality is the derived structural comparison and no
/// constant-time equality exists. The kind identifier of the evidence is
/// the proof-role attribute, read by [`Multiproof::kind`].
#[derive(Clone, Default, Eq, PartialEq)]
pub struct Multiproof {
    /// proof-system codec
    pub(crate) codec: Codec,
    /// the comment for the proof
    pub comment: String,
    /// proof attributes, sorted by id
    pub attributes: Attributes,
}

impl CodecInfo for Multiproof {
    /// Returns that the preferred codec is the multiproof sigil
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Returns the proof-system codec for the Multiproof
    fn codec(&self) -> Codec {
        self.codec
    }
}

impl EncodingInfo for Multiproof {
    /// Returns the preferred string encoding
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    /// Returns the actual string encoding
    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

impl Multiproof {
    /// validate the statement rules of this container
    ///
    /// Every non-null evidence container must satisfy the cross-attribute
    /// statement rules: a known proof role with consistent role naming, a
    /// non-empty proof payload, the mandatory attributes of the statement's
    /// role and proof-system codec, and a public-key attribute that decodes
    /// as a `Multikey` matching the key-algorithm attribute. Decode and the
    /// builder enforce the same rules, so a `Multiproof` obtained from
    /// either path is already valid; this method exists for containers
    /// handed over from other sources and for verifiers that (re)validate
    /// before trusting.
    ///
    /// The structurally null container is the zero placeholder, not a
    /// statement: validating it reports the missing proof payload. Decode
    /// exempts it instead, because the zero value round-trips the wire.
    ///
    /// # Errors
    ///
    /// Returns every statement-rule error as a named variant, or as its
    /// transparent sibling error when the rule is about a byte value the
    /// rule checks (UTF-8 role names, codec and varuint encodings, and any
    /// `Multikey` payload the public-key attribute carries).
    pub fn validate_statement(&self) -> Result<(), Error> {
        crate::role::validate_statement(self)
    }

    /// the evidence kind this container carries
    ///
    /// The kind identifier is the proof-role attribute (id 0x01): raw id 0
    /// is [`ProofKind::Authorization`] and raw id 1 is
    /// [`ProofKind::ProofOfPossession`]. The value must ride as a canonical
    /// varuint, since no alternative encoding decodes into a kind its bytes
    /// do not say.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::MissingAttribute`] when the container
    /// carries no proof-role attribute, and
    /// [`MultiproofError::UnknownKind`] when the attribute value is
    /// neither kind — a site-local role included.
    pub fn kind(&self) -> Result<ProofKind, Error> {
        let value = self
            .attributes
            .get(&AttrId::ProofRole)
            .ok_or(MultiproofError::MissingAttribute(AttrId::ProofRole))?;
        let raw = crate::role::canonical_varuint::<u64>(
            value,
            AttrId::ProofRole,
            "not a canonical varuint",
        )?;
        match raw.to_inner() {
            0 => Ok(ProofKind::Authorization),
            1 => Ok(ProofKind::ProofOfPossession),
            other => Err(MultiproofError::UnknownKind(other).into()),
        }
    }
}

impl From<Multiproof> for Vec<u8> {
    fn from(mp: Multiproof) -> Self {
        let mut v = Self::default();
        // add in the sigil
        v.append(&mut SIGIL.into());
        // add in the proof-system codec
        v.append(&mut mp.codec.into());
        // add in the comment
        v.append(&mut Varbytes::new(mp.comment.as_bytes().to_vec()).into());
        // add in the number of attributes
        v.append(&mut Varuint(mp.attributes.len()).into());
        // add in the attributes, canonical order by id
        mp.attributes.iter().for_each(|(id, attr)| {
            v.append(&mut (*id).into());
            v.append(&mut Varbytes::new(attr.clone()).into());
        });
        v
    }
}

impl<'a> TryFrom<&'a [u8]> for Multiproof {
    type Error = Error;

    /// Decodes exactly one multiproof container from `s` and rejects any
    /// trailing bytes behind it.
    ///
    /// The strict form: a nonzero decode remainder fails with
    /// [`MultiproofError::TrailingBytes`], carrying the number of bytes
    /// left. The streaming form is [`TryDecodeFrom`], which decodes one
    /// container and returns the remainder for the next frame.
    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (mp, rest) = Self::try_decode_from(s)?;
        if !rest.is_empty() {
            return Err(MultiproofError::TrailingBytes(rest.len()).into());
        }
        Ok(mp)
    }
}

impl TryDecodeFrom<'_> for Multiproof {
    type Error = Error;

    fn try_decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), Self::Error> {
        // Track total consumed bytes to enforce MAX_DECODED_SIZE (CWE-400).
        let start_len = bytes.len();

        // decode the sigil; a retired sigil varint reports its removal
        let (sigil, ptr) = decode_container_sigil(bytes)?;
        if sigil != SIGIL {
            return Err(MultiproofError::MissingSigil.into());
        }
        // decode the proof-system codec
        let (codec, ptr) = Codec::try_decode_from(ptr)?;
        // decode the comment
        let (comment, ptr) = Varbytes::try_decode_from(ptr)?;
        let comment = String::from_utf8(comment.to_inner())?;
        // decode the number of attributes
        let (num_attr, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        // reject attribute counts that exceed the configured maximum to bound
        // the work a crafted input can force the decoder to perform (CWE-400);
        // the count is checked before any allocation
        if *num_attr > MAX_ATTRIBUTES {
            return Err(MultiproofError::TooManyAttributes(*num_attr, MAX_ATTRIBUTES).into());
        }
        // decode the attributes; an empty BTreeMap allocates nothing when the
        // declared count is zero, so the loop below simply runs zero times
        let mut attributes = Attributes::default();
        let mut p = ptr;
        for _ in 0..*num_attr {
            let (id, ptr) = AttrId::try_decode_from(p)?;
            let (attr, ptr) = Varbytes::try_decode_from(ptr)?;
            // Per-attribute size is already capped by Varbytes'
            // DEFAULT_MAX (16 MiB). The total decoded-size cap below
            // provides a second layer of protection.
            if attributes.insert(id, attr.to_inner()).is_some() {
                return Err(MultiproofError::DuplicateAttribute(id.code()).into());
            }
            // Enforce total decoded size cap
            let consumed = start_len - ptr.len();
            if consumed > MAX_DECODED_SIZE {
                return Err(MultiproofError::InputTooLarge {
                    claimed: consumed,
                    max: MAX_DECODED_SIZE,
                }
                .into());
            }
            p = ptr;
        }
        let decoded = Self {
            codec,
            comment,
            attributes,
        };
        // the structurally null container is the zero placeholder and not a
        // statement; everything else must satisfy the statement rules
        if !decoded.is_null() {
            crate::role::validate_statement(&decoded)?;
        }
        Ok((decoded, p))
    }
}

impl Null for Multiproof {
    /// returns the null multiproof
    fn null() -> Self {
        Self::default()
    }

    /// returns whether this multiproof is null
    fn is_null(&self) -> bool {
        *self == Self::null()
    }
}

impl fmt::Debug for Multiproof {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - {:?} - Attributes: {}",
            SIGIL,
            self.codec(),
            self.attributes.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use multi_trait::EncodeInto;
    use multi_transcript::TranscriptMode;

    #[test]
    fn test_default_is_null() {
        let mp1 = Multiproof::null();
        assert!(mp1.is_null());
        assert_eq!(mp1, Multiproof::default());
        let mp2 = Multiproof::null();
        assert_eq!(mp1, mp2);
    }

    #[test]
    fn test_debug() {
        let b = format!("{:?}", Multiproof::default());
        assert!(b.contains("multiproof"));
    }

    #[test]
    fn test_codec_info() {
        assert_eq!(Multiproof::preferred_codec(), SIGIL);
        assert_eq!(SIGIL, Codec::MultiproofEvidence);
        assert_eq!(SIGIL.code(), 0xd0_4001);
        let mp = Multiproof::default();
        assert_eq!(mp.codec(), Codec::Identity);
    }

    #[test]
    fn test_empty_encoding() {
        // null multiproof: sigil varint, identity codec, empty comment, 0 attributes
        let bytes: Vec<u8> = Multiproof::default().into();
        let (mp, rest) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
        assert!(mp.is_null());
        let empty: &[u8] = &[];
        assert_eq!(rest, empty);

        // a complete authorization statement: the last attribute on the wire
        // is the transcript mode, and the canonical form re-decodes to the
        // built container
        let built = Builder::new(Codec::EddsaMsig)
            .with_comment("hello")
            .with_proof_data(&[1u8; 32])
            .with_proof_role(0)
            .with_freshness(&[1u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let bytes: Vec<u8> = built.clone().into();
        let (mp, rest) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
        assert!(!mp.is_null());
        assert_eq!(mp, built);
        let empty: &[u8] = &[];
        assert_eq!(rest, empty);
    }

    /// a fixed CID over a sha2-256 multihash of the given bytes
    fn test_cid(data: &[u8]) -> multi_cid::Cid {
        let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
        builder.update(data);
        let hash = builder.try_build().unwrap();
        multi_cid::cid::Builder::new(Codec::Cidv1)
            .with_target_codec(Codec::MultiproofEvidence)
            .with_hash(&hash)
            .try_build()
            .unwrap()
    }

    /// a bare container with only a proof-role attribute value
    fn container_with_proof_role(role: u64) -> Multiproof {
        Multiproof {
            codec: Codec::Identity,
            comment: String::new(),
            attributes: BTreeMap::from([(AttrId::ProofRole, Vec::from(Varuint(role)))]),
        }
    }

    #[test]
    fn test_kind_reads_the_evidence_kind() {
        // raw id 0 is the authorization kind, raw id 1 the
        // proof-of-possession kind
        let auth = container_with_proof_role(0);
        assert_eq!(auth.kind().unwrap(), ProofKind::Authorization);
        let pop = container_with_proof_role(1);
        assert_eq!(pop.kind().unwrap(), ProofKind::ProofOfPossession);
        assert_eq!(ProofKind::Authorization.id(), 0);
        assert_eq!(ProofKind::Authorization.role().id(), 0);
        assert_eq!(ProofKind::ProofOfPossession.role().id(), 1);

        // the kind rides the proof-role attribute as a canonical varuint, so
        // a non-canonical value reports the value error, not a kind
        let mut sloppy = container_with_proof_role(0);
        sloppy.attributes.insert(AttrId::ProofRole, vec![0, 0]);
        let err = sloppy.kind().unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::ProofRole, _))
        ));

        // any other role value has no kind, a site-local role included
        for raw in [
            2u64,
            4,
            crate::ROLE_SITE_LOCAL_BASE,
            crate::ROLE_SITE_LOCAL_BASE + 7,
        ] {
            let err = container_with_proof_role(raw).kind().unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::UnknownKind(got)) if got == raw
                ),
                "unexpected error for {raw}: {err:?}"
            );
        }

        // a container without the proof-role attribute reports the absence
        let err = Multiproof::null().kind().unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::MissingAttribute(AttrId::ProofRole))
        ));
    }

    #[test]
    fn test_removed_sigils_report_their_removal() {
        // the varint bytes of the retired statement and relay sigils map to
        // the named removal error, not to an unknown-code error
        for raw in [0xd0_1330u64, 0xd0_1331] {
            let mut wire = Vec::from(Varuint(raw));
            wire.extend_from_slice(&[0x01, 0x02]);
            let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
                ),
                "unexpected error for {raw:x}: {err:?}"
            );
            assert_eq!(err.kind(), "Multiproof");
        }

        // an unknown code that is not a retired sigil keeps the transparent
        // multicodec error
        let mut wire = Vec::from(Varuint(0xff00_ff00u64));
        wire.extend_from_slice(&[0x01, 0x02]);
        let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
        assert!(
            !matches!(err, Error::Multiproof(MultiproofError::RemovedSigil(_))),
            "unexpected removal error: {err:?}"
        );
    }

    #[test]
    fn test_position_attributes_round_trip_and_order() {
        let genesis_cid = test_cid(b"test genesis entry");
        let prev_cid = test_cid(b"test previous entry");
        let lipmaa_cid = multi_cid::Cid::null();
        let mp = Builder::new(Codec::Identity)
            .with_proof_data(&[1u8; 8])
            .with_proof_role(0)
            .with_freshness(&[2u8; 32])
            .with_algorithm_name("test")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .with_seq_no(42)
            .with_prev_cid(&prev_cid)
            .with_lipmaa_cid(&lipmaa_cid)
            .with_genesis_cid(&genesis_cid)
            .with_entry_version(1)
            .with_protocol_version(2)
            .try_build()
            .unwrap();

        // the position attributes sort after every statement fact and in
        // ascending id order, so the attribute table serializes canonically
        let ids: Vec<u8> = mp.attributes.keys().map(AttrId::code).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        assert_eq!(*ids.last().unwrap(), AttrId::ProtocolVersion.code());

        // the wire round-trips the canonical encodings of the typed helpers
        let bytes: Vec<u8> = mp.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, mp);
        assert_eq!(
            decoded.attributes.get(&AttrId::SeqNo).unwrap(),
            &Vec::from(Varuint(42u64))
        );
        assert_eq!(
            decoded.attributes.get(&AttrId::PrevCid).unwrap(),
            &prev_cid.encode_into()
        );
        assert_eq!(
            decoded.attributes.get(&AttrId::LipmaaCid).unwrap(),
            &lipmaa_cid.encode_into()
        );
        assert_eq!(
            decoded.attributes.get(&AttrId::GenesisCid).unwrap(),
            &genesis_cid.encode_into()
        );
        assert_eq!(
            decoded.attributes.get(&AttrId::EntryVersion).unwrap(),
            &Vec::from(Varuint(1u64))
        );
        assert_eq!(
            decoded.attributes.get(&AttrId::ProtocolVersion).unwrap(),
            &Vec::from(Varuint(2u64))
        );
    }

    /// craft raw container wire: the evidence sigil, an `Identity` codec to
    /// stay registry-free, an empty comment, and the attribute pairs
    fn wire(attrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
        use multi_trait::EncodeInto;
        let mut v: Vec<u8> = Vec::new();
        v.append(&mut Vec::from(SIGIL));
        v.append(&mut Vec::from(Codec::Identity));
        v.append(&mut Varbytes::new(Vec::new()).encode_into());
        v.append(&mut Vec::from(Varuint(attrs.len())));
        for (id, value) in attrs {
            v.push(*id);
            v.append(&mut Varbytes::new(value.clone()).encode_into());
        }
        v
    }

    /// the shared valid prefix of the rejection fixtures: proof payload,
    /// proof role 0, freshness, algorithm name, transcript mode
    fn rejection_fixture(extra: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut attrs: Vec<(u8, Vec<u8>)> = vec![
            (0x00, vec![1, 2, 3]),
            (0x01, Vec::from(Varuint(0u64))),
            (0x08, vec![0u8; 32]),
            (0x0A, b"test".to_vec()),
        ];
        attrs.extend_from_slice(extra);
        attrs.push((0x0B, Vec::from(Varuint(TranscriptMode::ACTIVE.as_u8()))));
        wire(&attrs)
    }

    #[test]
    fn test_invalid_position_values_rejected() {
        // a seq-no value that is not a canonical, complete varuint
        let err =
            Multiproof::try_from(rejection_fixture([(0x0C, vec![1, 2])].as_slice()).as_slice())
                .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::SeqNo, _))
        ),);
        assert_eq!(err.kind(), "Multiproof");

        // an entry-version value that decodes with trailing bytes behind
        // the canonical varuint
        let err = Multiproof::try_from(
            rejection_fixture([(0x10, vec![0xff, 0x01, 0x00])].as_slice()).as_slice(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::EntryVersion, _))
        ));

        // a non-minimal varuint does not decode at all and surfaces as the
        // transparent multiutil error, not the named attribute error: the
        // varuint decoder itself rejects overlong encodings
        let err = Multiproof::try_from(
            rejection_fixture([(0x10, vec![0x80, 0x00])].as_slice()).as_slice(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), "Multiutil");

        // a prev-cid value that does not decode as a CID
        let err = Multiproof::try_from(
            rejection_fixture([(0x0D, vec![0xde, 0xad])].as_slice()).as_slice(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::PrevCid, _))
        ));

        // a genesis-cid value that decodes with trailing bytes behind it
        let cid_bytes = test_cid(b"trailing bytes probe").encode_into();
        let mut sloppy = cid_bytes.clone();
        sloppy.push(0x00);
        let err = Multiproof::try_from(rejection_fixture([(0x0F, sloppy)].as_slice()).as_slice())
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::GenesisCid, _))
        ));
    }
}
