// SPDX-License-Identifier: Apache-2.0
use crate::role::{Family, Purpose, Role};
use crate::{AttrId, Error, error::MultiproofError};
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};
use std::{collections::BTreeMap, fmt};

/// the multicodec sigil of the multiproof evidence container
///
/// The evidence container is the self-describing statement object: it
/// carries the container header — the role, the family, and the purpose —
/// the ordered attribute table, and the framed family payload. The
/// retired statement sigil `0xd01330`, the retired relay sigil `0xd01331`,
/// and the retired script container sigils `0xd04000` and `0xd04002`
/// reject at decode with [`MultiproofError::RemovedSigil`].
pub const SIGIL: Codec = Codec::MultiproofEvidence;

/// the raw varuint values of the retired container sigils
///
/// They left the multicodec table in the 2.0.0 sigil allocation, so a
/// decoder can no longer name them; their varint bytes map to
/// [`MultiproofError::RemovedSigil`] instead of an unknown-code error.
const REMOVED_SIGILS: [u64; 2] = [0xd0_1330, 0xd0_1331];

/// the raw varuint values of the script container sigils the program
/// container redesign retired
///
/// The evidence decoder reports them as
/// [`MultiproofError::RemovedSigil`] like the retired statement and relay
/// sigils; the script container decoder of the component module keeps its
/// own sigil check until its removal.
const REMOVED_SCRIPT_SIGILS: [u64; 2] = [0xd0_4000, 0xd0_4002];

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

/// decode the evidence sigil that opens a multiproof container
///
/// The first wire step of the container decoder. The retired script
/// container sigils reject as removed sigils the same way the retired
/// statement and relay sigils do; every other value that is not the
/// evidence sigil — a removed sigil of another container, an unparseable
/// varint, or an unknown code — rejects as [`MultiproofError::MissingSigil`],
/// because an input whose first varuint is not a sigil the implementation
/// knows encodes no object.
///
/// # Errors
///
/// Returns [`MultiproofError::RemovedSigil`] for the retired container
/// sigils, and [`MultiproofError::MissingSigil`] for every other leading
/// varuint.
fn decode_evidence_sigil(bytes: &[u8]) -> Result<(Codec, &[u8]), Error> {
    if let Ok((raw, _)) = Varuint::<u64>::try_decode_from(bytes) {
        let inner = raw.to_inner();
        if REMOVED_SIGILS.contains(&inner) || REMOVED_SCRIPT_SIGILS.contains(&inner) {
            return Err(MultiproofError::RemovedSigil(inner).into());
        }
    }
    Codec::try_decode_from(bytes)
        .map_err(|_| MultiproofError::MissingSigil.into())
        .and_then(|(sigil, rest)| {
            if sigil == SIGIL {
                Ok((sigil, rest))
            } else {
                Err(MultiproofError::MissingSigil.into())
            }
        })
}

/// the container version that separates this container form from every
/// earlier one
///
/// The container version is not a codec row: it is the internal layout tag
/// the header carries behind the evidence sigil. A container whose version
/// field is another value rejects at decode with
/// [`MultiproofError::UnknownContainerVersion`], which is what makes the
/// retired 0.3.0 byte form reject at decode.
pub const CONTAINER_VERSION: u64 = 64;

/// Maximum number of attributes a single decoded [`Multiproof`] will accept.
///
/// Every legitimate multiproof carries at most a handful of attributes (key
/// material, position values, …). The 256 ceiling comfortably covers every
/// statement this crate emits while bounding the work a crafted input can
/// force the decoder to perform (mitigates CWE-400).
pub const MAX_ATTRIBUTES: usize = 256;

/// Maximum total decoded size (in bytes) a single [`Multiproof`] will accept
/// when decoding from untrusted wire data.
///
/// The 16 MiB ceiling comfortably exceeds every legitimate multiproof payload
/// in this stack while bounding the worst-case allocation an attacker can
/// trigger with a crafted length prefix. Each `Varbytes` attribute payload and
/// the family payload are also individually capped by
/// `multi_util::varbytes::DEFAULT_MAX` via the `Varbytes::try_decode_from`
/// path. Mitigates CWE-400.
pub const MAX_DECODED_SIZE: usize = 16 * 1024 * 1024;

/// A base encoded Multiproof structure
pub type EncodedMultiproof = BaseEncoded<Multiproof>;

/// The Multiproof attributes type
pub type Attributes = BTreeMap<AttrId, Vec<u8>>;

/// The main evidence structure: the role, family, and purpose header, a
/// comment, the attributes carrying the statement's facts, and the framed
/// family payload.
///
/// The header names the side the container is for, the proof family the
/// payload dispatches on, and the authorization semantics the pipeline and
/// the allowlists dispatch on. The proof-system codec is not a header
/// field: a statement of a built-in family resolves its proof system
/// through the `scheme-suite` attribute, and a statement of a site-local
/// family carries no built-in proof-system codec at all. Attributes sort
/// canonically by [`AttrId`], so the encoding is a canonical form of the
/// content. The container carries public evidence only — no secret
/// material ever enters a `Multiproof` — so equality is the derived
/// structural comparison and no constant-time equality exists.
///
/// A prover container's family payload carries the proof material; a
/// verifier container's family payload carries the challenge program the
/// executor runs and the family policy material. The role of a container
/// is a wire property of the container, not a statement attribute.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct Multiproof {
    /// the side of the proof the container is for
    pub(crate) role: Role,
    /// the proof family the container dispatches on
    pub(crate) family: Family,
    /// the authorization semantics the container carries
    pub(crate) purpose: Purpose,
    /// the comment for the proof
    pub comment: String,
    /// statement attributes, sorted by id
    pub attributes: Attributes,
    /// the framed family payload: the proof material of a prover
    /// container, the challenge program and family policy material of a
    /// verifier container
    pub(crate) payload: Vec<u8>,
}

impl Multiproof {
    /// the role of the container
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// the proof family the container dispatches on
    #[must_use]
    pub const fn family(&self) -> Family {
        self.family
    }

    /// the authorization semantics the container carries
    #[must_use]
    pub const fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// the framed family payload
    ///
    /// The proof material of a prover container, or the challenge program
    /// and family policy material of a verifier container.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// the multicodec of the statement's proof-system codec
    ///
    /// A built-in family resolves the codec through the suite the
    /// `scheme-suite` attribute names; a site-local family carries
    /// [`Codec::Identity`], the open dispatch code the site-local view
    /// factories key on. The codec names how the family payload verifies.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::MissingAttribute`] when the container
    /// carries no scheme-suite attribute, and
    /// [`MultiproofError::UnsupportedSuite`] when the attribute names no
    /// registered suite or a suite whose proof gate has not passed.
    pub fn proof_codec(&self) -> Result<Codec, Error> {
        if self.family.is_site_local() {
            return Ok(Codec::Identity);
        }
        let suite_value = self
            .attributes
            .get(&AttrId::SchemeSuite)
            .ok_or(MultiproofError::MissingAttribute(AttrId::SchemeSuite))?;
        let suite = String::from_utf8(suite_value.clone())?;
        let row = crate::registry::suite_for_name(&suite)
            .ok_or_else(|| MultiproofError::UnsupportedSuite(suite.clone()))?;
        row.proof_codec
            .ok_or_else(|| MultiproofError::UnsupportedSuite(suite).into())
    }

    /// replace the family payload and revalidate the full rule set
    ///
    /// The completion step of the prover flow: the prover builds the
    /// placeholder statement, derives its challenge over the proof-free
    /// framing, produces the proof material, and completes the statement
    /// — and a completed statement is valid by construction, because the
    /// completion revalidates the full rule set against the new payload.
    ///
    /// # Errors
    ///
    /// Returns every statement-rule error [`Multiproof::validate_statement`]
    /// reports, including the per-suite proof cap the completed payload
    /// must fit.
    pub fn set_payload(&mut self, payload: Vec<u8>) -> Result<(), Error> {
        self.payload = payload;
        self.validate_statement()
    }

    /// validate the statement rules of this container
    ///
    /// Every non-null evidence container must satisfy the cross-attribute
    /// statement rules: the mandatory attributes of the container's purpose
    /// and family, the role-name and algorithm-name rules of the family,
    /// the sponge mode of the statement, and for a built-in family the
    /// registry pairing of the scheme suite with the family and purpose
    /// plus the per-suite proof cap of the family payload. Decode and the
    /// builder enforce the same rules, so a `Multiproof` obtained from
    /// either path is already valid; this method exists for containers
    /// handed over from other sources and for verifiers that (re)validate
    /// before trusting.
    ///
    /// The structurally null container is the zero placeholder, not a
    /// statement: decoding exempts it from the rules, because the zero
    /// value round-trips the wire.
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

impl CodecInfo for Multiproof {
    /// Returns that the preferred codec is the multiproof sigil
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Returns the multicodec of the statement's proof-system codec
    ///
    /// The proof-system codec resolves through the scheme-suite attribute;
    /// the fallible resolution lives in [`Multiproof::proof_codec`], this
    /// trait method reports [`Codec::Identity`] for a statement that
    /// carries no resolvable suite.
    fn codec(&self) -> Codec {
        self.proof_codec().unwrap_or(Codec::Identity)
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

impl fmt::Debug for Multiproof {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - role {} - family {} - purpose {} - Attributes: {} - payload {} octets",
            SIGIL,
            self.role,
            self.family,
            self.purpose,
            self.attributes.len(),
            self.payload.len()
        )
    }
}

impl Null for Multiproof {
    /// returns the null multiproof
    ///
    /// The null value is the container with the evidence sigil, the
    /// container version, the verifier role, the signed-challenge family,
    /// the log-event-authorization purpose, an empty comment, zero
    /// attributes, and an empty family payload — its canonical encoding is
    /// the eleven octets `81 80 c1 06 40 00 00 00 00 00 00`.
    fn null() -> Self {
        Self::default()
    }

    /// returns whether this multiproof is null
    fn is_null(&self) -> bool {
        *self == Self::null()
    }
}

impl From<Multiproof> for Vec<u8> {
    fn from(mp: Multiproof) -> Self {
        let mut v = Self::default();
        // add in the sigil
        v.append(&mut SIGIL.into());
        // add in the container version
        v.append(&mut Vec::from(Varuint(CONTAINER_VERSION)));
        // add in the role, family, and purpose of the header
        v.append(&mut Vec::from(Varuint(mp.role.id())));
        v.append(&mut Vec::from(Varuint(mp.family.id())));
        v.append(&mut Varuint(mp.purpose.id()).into());
        // add in the comment
        v.append(&mut Varbytes::new(mp.comment.as_bytes().to_vec()).into());
        // add in the number of attributes
        v.append(&mut Varuint(mp.attributes.len()).into());
        // add in the attributes, canonical order by id
        mp.attributes.iter().for_each(|(id, attr)| {
            v.append(&mut (*id).into());
            v.append(&mut Varbytes::new(attr.clone()).into());
        });
        // add in the framed family payload
        v.append(&mut Varbytes::new(mp.payload.clone()).into());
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

        // decode the sigil; a retired container sigil reports its removal,
        // and every other non-evidence leading varuint is a missing sigil
        let (_, ptr) = decode_evidence_sigil(bytes)?;
        // decode the container version: the layout tag of this container form
        let (version, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let inner = version.to_inner();
        if inner != CONTAINER_VERSION {
            return Err(MultiproofError::UnknownContainerVersion(inner).into());
        }
        // decode the role, family, and purpose of the header
        let (role, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let role = Role::try_from_varuint(role)?;
        let (family, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let family = Family::try_from_varuint(family)?;
        let (purpose, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let purpose = Purpose::try_from_varuint(purpose)?;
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
        // decode the framed family payload
        let (payload, ptr) = Varbytes::try_decode_from(p)?;
        if start_len - ptr.len() > MAX_DECODED_SIZE {
            return Err(MultiproofError::InputTooLarge {
                claimed: start_len - ptr.len(),
                max: MAX_DECODED_SIZE,
            }
            .into());
        }
        let decoded = Self {
            role,
            family,
            purpose,
            comment,
            attributes,
            payload: payload.to_inner(),
        };
        // the structurally null container is the zero placeholder and not a
        // statement; everything else must satisfy the statement rules
        if !decoded.is_null() {
            crate::role::validate_statement(&decoded)?;
        }
        Ok((decoded, ptr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_sponge::SpongeMode;

    /// a prover statement in the ml-dsa-65 suite, the shape of the spec's
    /// signature authorization example
    fn sample() -> Multiproof {
        crate::Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_subject(b"kat-subject")
        .with_freshness(&[0x42u8; 32])
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![0u8; 1])
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_null_roundtrip() {
        let null = Multiproof::null();
        assert!(null.is_null());
        let bytes = Vec::from(null.clone());
        // the canonical encoding of the null value is the eleven documented
        // octets
        assert_eq!(
            bytes,
            vec![
                0x81u8, 0x80, 0xc1, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            ]
        );
        let (decoded, rest) = Multiproof::try_decode_from(&bytes).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        assert!(decoded.is_null());
    }

    #[test]
    fn test_header_roundtrip() {
        let mp = sample();
        let bytes = Vec::from(mp.clone());
        let (decoded, rest) = Multiproof::try_decode_from(&bytes).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        assert_eq!(decoded, mp);
        assert_eq!(decoded.role(), Role::Prover);
        assert_eq!(decoded.family(), Family::SignedChallenge);
        assert_eq!(decoded.purpose(), Purpose::LogEventAuthorization);
        assert_eq!(decoded.payload(), &[0u8; 1]);
    }

    #[test]
    fn test_retired_sigils_reject_as_removed() {
        for raw in [0xd0_1330u64, 0xd0_1331, 0xd0_4000, 0xd0_4002] {
            let mut bytes = Vec::from(Varuint(raw));
            bytes.extend_from_slice(&[0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            let err = Multiproof::try_decode_from(&bytes).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
                ),
                "sigil 0x{raw:x} reports as removed"
            );
        }
    }

    #[test]
    fn test_unknown_leading_varuint_rejects_as_missing_sigil() {
        // a leading varuint no codec names and no retired sigil carries
        let bytes = vec![0xfau8, 0xf9, 0xf8, 0xf7, 0x00];
        let err = Multiproof::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::MissingSigil)
        ));
    }

    #[test]
    fn test_unknown_version_rejects() {
        let mut bytes = Vec::from(SIGIL);
        bytes.push(65); // not the container version
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let err = Multiproof::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownContainerVersion(65))
        ));
    }

    #[test]
    fn test_reserved_header_ids_reject() {
        // a reserved family id between the built-ins and the site-local band
        let mut bytes = Vec::from(SIGIL);
        bytes.extend_from_slice(&[0x40, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let err = Multiproof::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::ReservedFamily(5))
        ));
        // a reserved purpose id the same way
        let mut bytes = Vec::from(SIGIL);
        bytes.extend_from_slice(&[0x40, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00]);
        let err = Multiproof::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::ReservedPurpose(5))
        ));
        // a reserved role id
        let mut bytes = Vec::from(SIGIL);
        bytes.extend_from_slice(&[0x40, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let err = Multiproof::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::ReservedRole(5))
        ));
    }
}
