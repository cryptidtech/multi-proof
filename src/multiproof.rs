// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Error, error::MultiproofError};
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};
use std::{collections::BTreeMap, fmt};

/// the multicodec sigil for multiproofs
pub const SIGIL: Codec = Codec::Multiproof;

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

/// The main multiproof structure: a proof-system codec, a comment, and the
/// attributes carrying the statement facts the proof speaks about.
///
/// The codec names the proof system that produced the proof payload (the
/// `proof-data` attribute); the sigil codec on the wire is always
/// [`SIGIL`]. Attributes sort canonically by [`AttrId`], so the encoding is
/// a canonical form of the content. The container carries public evidence
/// only — no secret material ever enters a `Multiproof` — so equality is the
/// derived structural comparison and no constant-time equality exists.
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
    /// Every non-null `Multiproof` must satisfy the cross-attribute statement
    /// rules: a known proof role with consistent role naming, a non-empty
    /// proof payload, the mandatory attributes of the statement's role and
    /// proof-system codec, and a public-key attribute that decodes as a
    /// `Multikey` matching the key-algorithm attribute. Decode and the builder
    /// enforce the same rules, so a `Multiproof` obtained from either path is
    /// already valid; this method exists for containers handed over from other
    /// sources and for verifiers that (re)validate before trusting.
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

        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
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
        assert_eq!(Multiproof::preferred_codec(), Codec::Multiproof);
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
}
