// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Error, error::MultiproofError, multiproof::Multiproof};
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_sponge::SpongeMode;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::{CodecInfo, Varuint};
use std::fmt;

/// maximum byte length of a role-name attribute value
pub const ROLE_NAME_MAX: usize = 64;

/// maximum byte length of a scheme-suite attribute value
pub const SCHEME_SUITE_MAX: usize = 64;

/// the site-local band base of the family and purpose id spaces
///
/// Wire ids from this value upward are site-local ids; the ids between the
/// built-in ids and the base have no statement meaning and reject at
/// decode.
pub const SITE_LOCAL_BASE: u64 = 1 << 32;

/// the side of the proof the container is for
///
/// The container header carries the role: a container holds only the data
/// its role needs. A verifier container carries the challenge program the
/// executor runs and the family policy material; a prover container
/// carries the family proof material the prover produces.
///
/// Like the sibling `AttrId` and `SpongeMode` enums, this enum is a fixed
/// protocol table and ships exhaustively matchable, not
/// `#[non_exhaustive]`: the ids are protocol constants, and new ids take a
/// versioned spec and release change.
#[derive(Clone, Copy, Debug, Default, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum Role {
    /// the verifier role (wire id 0): the family payload carries the
    /// challenge program
    #[default]
    Verifier,
    /// the prover role (wire id 1): the family payload carries the proof
    /// material
    Prover,
}

impl Role {
    /// the raw wire id of the role
    #[must_use]
    pub const fn id(&self) -> u64 {
        match self {
            Self::Verifier => 0,
            Self::Prover => 1,
        }
    }

    /// whether the container of this role carries no proof material
    #[must_use]
    pub const fn is_verifier(&self) -> bool {
        matches!(self, Self::Verifier)
    }

    /// validate a varuint wire id into a role
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::ReservedRole`] for every wire id that is
    /// neither the verifier nor the prover id: the role space has no
    /// site-local band.
    pub fn try_from_varuint(value: Varuint<u64>) -> Result<Self, Error> {
        match value.to_inner() {
            0 => Ok(Self::Verifier),
            1 => Ok(Self::Prover),
            raw => Err(MultiproofError::ReservedRole(raw).into()),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Verifier => write!(f, "verifier"),
            Self::Prover => write!(f, "prover"),
        }
    }
}

/// the proof family the container dispatches on
///
/// The family field names the proof family the container's family payload
/// serves: the built-in families are the signed-challenge family and the
/// mpcith family, and the site-local band above [`SITE_LOCAL_BASE`] holds
/// the families a deployment defines for itself. A wire id in the reserved
/// range between them rejects with [`MultiproofError::ReservedFamily`].
#[derive(Clone, Copy, Debug, Default, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum Family {
    /// the signed-challenge family (wire id 0): the proof material is a
    /// signature over a challenge the program run derives
    #[default]
    SignedChallenge,
    /// the mpcith family (wire id 1): the proof material is a framed
    /// MPC-in-the-head proof of the statement's circuit relation
    Mpcith,
    /// a site-local family: the inner u64 is the family's raw wire id,
    /// which is [`SITE_LOCAL_BASE`] or larger for genuine site-local
    /// families. `From<u64>` is the lossless raw mapping and may carry ids
    /// below the base; such ids sit in the reserved range and reject with
    /// [`MultiproofError::ReservedFamily`] when a statement carrying one
    /// is validated.
    SiteLocal(u64),
}

impl Family {
    /// the raw wire id of the family
    #[must_use]
    pub const fn id(&self) -> u64 {
        match self {
            Self::SignedChallenge => 0,
            Self::Mpcith => 1,
            Self::SiteLocal(raw) => *raw,
        }
    }

    /// whether the family is a genuine site-local family
    ///
    /// A built-in family, or a raw [`Family::SiteLocal`] id below the base,
    /// is not site-local.
    #[must_use]
    pub const fn is_site_local(&self) -> bool {
        match self {
            Self::SignedChallenge | Self::Mpcith => false,
            Self::SiteLocal(raw) => *raw >= SITE_LOCAL_BASE,
        }
    }

    /// validate a varuint wire id into a family
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::ReservedFamily`] for wire ids in the
    /// reserved range.
    pub fn try_from_varuint(value: Varuint<u64>) -> Result<Self, Error> {
        match value.to_inner() {
            0 => Ok(Self::SignedChallenge),
            1 => Ok(Self::Mpcith),
            raw if raw >= SITE_LOCAL_BASE => Ok(Self::SiteLocal(raw)),
            raw => Err(MultiproofError::ReservedFamily(raw).into()),
        }
    }
}

impl From<u64> for Family {
    /// the lossless raw mapping, the inverse of [`Family::id`]
    fn from(id: u64) -> Self {
        match id {
            0 => Self::SignedChallenge,
            1 => Self::Mpcith,
            raw => Self::SiteLocal(raw),
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::SignedChallenge => write!(f, "signed-challenge"),
            Self::Mpcith => write!(f, "mpcith"),
            Self::SiteLocal(raw) => write!(f, "site-local({raw})"),
        }
    }
}

/// the authorization semantics the container carries
///
/// The purpose is the value the pipeline and the allowlists dispatch on.
/// The built-in purposes are log-event-authorization and
/// key-publication-authorization, and the site-local band above
/// [`SITE_LOCAL_BASE`] holds the purposes a deployment defines for itself.
/// A wire id in the reserved range between them rejects with
/// [`MultiproofError::ReservedPurpose`].
#[derive(Clone, Copy, Debug, Default, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum Purpose {
    /// log-event-authorization (wire id 0): the container authorizes an
    /// update event's claims against the key that already sits at the
    /// event's key path
    #[default]
    LogEventAuthorization,
    /// key-publication-authorization (wire id 1): the container publishes a
    /// new key at the event's key path
    KeyPublicationAuthorization,
    /// a site-local purpose: the inner u64 is the purpose's raw wire id,
    /// which is [`SITE_LOCAL_BASE`] or larger for genuine site-local
    /// purposes. `From<u64>` is the lossless raw mapping and may carry ids
    /// below the base; such ids sit in the reserved range and reject with
    /// [`MultiproofError::ReservedPurpose`] when a statement carrying one
    /// is validated.
    SiteLocal(u64),
}

impl Purpose {
    /// the raw wire id of the purpose
    #[must_use]
    pub const fn id(&self) -> u64 {
        match self {
            Self::LogEventAuthorization => 0,
            Self::KeyPublicationAuthorization => 1,
            Self::SiteLocal(raw) => *raw,
        }
    }

    /// whether the purpose is a genuine site-local purpose
    #[must_use]
    pub const fn is_site_local(&self) -> bool {
        match self {
            Self::LogEventAuthorization | Self::KeyPublicationAuthorization => false,
            Self::SiteLocal(raw) => *raw >= SITE_LOCAL_BASE,
        }
    }

    /// validate a varuint wire id into a purpose
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::ReservedPurpose`] for wire ids in the
    /// reserved range.
    pub fn try_from_varuint(value: Varuint<u64>) -> Result<Self, Error> {
        match value.to_inner() {
            0 => Ok(Self::LogEventAuthorization),
            1 => Ok(Self::KeyPublicationAuthorization),
            raw if raw >= SITE_LOCAL_BASE => Ok(Self::SiteLocal(raw)),
            raw => Err(MultiproofError::ReservedPurpose(raw).into()),
        }
    }
}

impl From<u64> for Purpose {
    /// the lossless raw mapping, the inverse of [`Purpose::id`]
    fn from(id: u64) -> Self {
        match id {
            0 => Self::LogEventAuthorization,
            1 => Self::KeyPublicationAuthorization,
            raw => Self::SiteLocal(raw),
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::LogEventAuthorization => write!(f, "log-event-authorization"),
            Self::KeyPublicationAuthorization => write!(f, "key-publication-authorization"),
            Self::SiteLocal(raw) => write!(f, "site-local({raw})"),
        }
    }
}

/// decode the canonical, complete varuint of an attribute value
///
/// The varuint decode accepts truncated and overlong encodings; a
/// statement value counts exactly when its bytes are the canonical
/// encoding of their value, with no trailing bytes after it. Shared by the
/// statement rules and the views that read attribute values.
///
/// # Errors
///
/// Returns [`MultiproofError::InvalidAttribute`] for every encoding that
/// is not the canonical varuint of its value.
pub(crate) fn canonical_varuint<T>(
    value: &Vec<u8>,
    id: AttrId,
    reason: &'static str,
) -> Result<Varuint<T>, Error>
where
    T: Clone + EncodeInto,
    for<'a> Varuint<T>: TryDecodeFrom<'a, Error = multi_util::Error>,
{
    let (raw, rest) = Varuint::<T>::try_decode_from(value)?;
    if !rest.is_empty() || Vec::from(raw.clone()) != *value {
        return Err(MultiproofError::InvalidAttribute(id, reason).into());
    }
    Ok(raw)
}

/// decode the canonical, complete codec encoding of an attribute value
///
/// Shared by the statement rules and the views that read codec-typed
/// attribute values.
///
/// # Errors
///
/// Returns the multicodec error of an unknown codec, and
/// [`MultiproofError::InvalidAttribute`] for a valid codec carried in an
/// encoding that is not its canonical varuint.
pub(crate) fn canonical_codec(value: &Vec<u8>) -> Result<Codec, Error> {
    let (codec, rest) = Codec::try_decode_from(value)?;
    if !rest.is_empty() || Vec::from(codec) != *value {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::KeyAlgorithm,
            "not a canonical codec encoding",
        )
        .into());
    }
    Ok(codec)
}

/// decode the canonical multihash encoding of a position link attribute value
///
/// The prev-link, lipmaa-link, and genesis-link attributes carry the
/// canonical multihash encoding of a [`Multihash`]. A position link is
/// only comparable when every holder of the same link emits the same
/// bytes, so the value must decode as a multihash, consume the whole
/// value, and re-encode to the exact bytes it came from.
///
/// # Errors
///
/// Returns [`MultiproofError::InvalidAttribute`] when the value does not
/// decode as a multihash, carries trailing bytes behind the multihash, or
/// does not re-encode to its own bytes.
pub(crate) fn canonical_multihash(value: &Vec<u8>, id: AttrId) -> Result<Multihash, Error> {
    const REASON: &str = "not a canonical multihash encoding";
    let (link, rest) = Multihash::try_decode_from(value)
        .map_err(|_| MultiproofError::InvalidAttribute(id, REASON))?;
    if !rest.is_empty() || Vec::from(&link) != *value {
        return Err(MultiproofError::InvalidAttribute(id, REASON).into());
    }
    Ok(link)
}

/// the canonical multihash encoding of the null link
///
/// The default multihash encoding: the identity-code multihash of the
/// empty digest, the two octets `0x00 0x00`. A genesis position supplies
/// the null link for the genesis field, and a position off the lipmaa
/// chain supplies it for the lipmaa field.
#[must_use]
pub fn null_link() -> Multihash {
    // the default multihash encoding is the two-octet identity form; the
    // decode of the two octets is total for the identity codec of the
    // multihash table, so the expect documents an invariant instead of a
    // branch
    let (link, rest) = <Multihash as TryDecodeFrom>::try_decode_from(&[0x00u8, 0x00])
        .expect("the default multihash encoding is always decodable");
    // the decode is exact: the two octets carry nothing beyond the links
    debug_assert_eq!(rest, [] as [u8; 0]);
    link
}

/// validates the statement rules of a container
///
/// Enforces the cross-attribute statement rules in the order the rules
/// bind: the sponge mode first, then the mandatory attributes of the
/// purpose and of the family, then the role-name and algorithm-name rules
/// of the family, then per-attribute value rules, then the registry
/// pairing of the scheme suite with the container's family and purpose and
/// the per-suite proof cap.
///
/// The registry pairing consults the registered suite's purpose table: a
/// statement whose purpose the suite does not serve rejects with
/// [`MultiproofError::RoleNotAllowed`]. That consult is build-independent —
/// a statement whose suite names a compat signature codec still builds and
/// transcribes in a PQ-only build, and a verifier separately consults
/// [`crate::allowlist::authorize_purpose`] before trusting a statement of
/// a purpose the build does not authorize.
///
/// A site-local family statement skips the registry consult and carries no
/// built-in verification surface: the statement rules hold for it, and
/// every purpose-consuming surface rejects it fail-closed.
///
/// # Errors
///
/// Returns every statement-rule error as a named variant, or as its
/// transparent sibling error when the rule is about a byte value the rule
/// checks (UTF-8 role names, codec and varuint encodings, and any
/// `Multikey` payload the public-key attribute carries).
pub fn validate_statement(mp: &Multiproof) -> Result<(), Error> {
    let attributes = &mp.attributes;
    let purpose = mp.purpose();
    let family = mp.family();

    // the sponge mode is mandatory in every statement, and the canonical
    // varuint encoding of a known sponge mode equal to the active mode of
    // this build rejects nothing: a proof made in one mode verifies only
    // in that mode, so a known mode other than the active mode rejects as
    // a mode mismatch, and every derived challenge diverges between the
    // two modes
    match attributes.get(&AttrId::SpongeMode) {
        Some(value) => {
            let mode =
                canonical_varuint::<u8>(value, AttrId::SpongeMode, "not a canonical varuint")?;
            let mode = SpongeMode::try_from(mode.to_inner())?;
            if mode != SpongeMode::ACTIVE {
                return Err(MultiproofError::SpongeModeMismatch {
                    claimed: mode.as_u8(),
                    active: SpongeMode::ACTIVE.as_u8(),
                }
                .into());
            }
        }
        None => return Err(MultiproofError::MissingAttribute(AttrId::SpongeMode).into()),
    }

    // the mandatory attribute set depends on the purpose: a log-event
    // authorization binds its freshness, and a key publication binds the
    // published key and its position
    let mandatory: &[AttrId] = match purpose {
        Purpose::LogEventAuthorization => &[AttrId::Freshness],
        Purpose::KeyPublicationAuthorization => &[
            AttrId::KeyAlgorithm,
            AttrId::PublicKey,
            AttrId::Context,
            AttrId::Freshness,
        ],
        Purpose::SiteLocal(_) => &[],
    };
    for id in mandatory {
        if !attributes.contains_key(id) {
            return Err(MultiproofError::MissingAttribute(*id).into());
        }
    }

    // the family names the statement rules that apply: a site-local family
    // names its deployment role and its proof system, and a built-in
    // family carries no role name
    if family.is_site_local() {
        if attributes.get(&AttrId::RoleName).is_none() {
            return Err(MultiproofError::MissingRoleName.into());
        }
        if attributes.get(&AttrId::AlgorithmName).is_none() {
            return Err(MultiproofError::MissingAttribute(AttrId::AlgorithmName).into());
        }
        if attributes.contains_key(&AttrId::SchemeSuite) {
            return Err(MultiproofError::UnexpectedSchemeSuite.into());
        }
    } else if attributes.get(&AttrId::RoleName).is_some() {
        return Err(MultiproofError::UnexpectedRoleName(family.id()).into());
    }

    // a present role-name attribute is non-empty UTF-8 of bounded length;
    // non-UTF-8 values surface as the transparent UTF-8 error
    if let Some(name) = attributes.get(&AttrId::RoleName) {
        let name = String::from_utf8(name.clone())?;
        if name.is_empty() || name.len() > ROLE_NAME_MAX {
            return Err(MultiproofError::InvalidRoleName.into());
        }
    }

    // a present freshness attribute carries exactly the 32 raw bytes the
    // position-derived freshness digest produces
    if let Some(fresh) = attributes.get(&AttrId::Freshness)
        && fresh.len() != 32
    {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::Freshness,
            "must be exactly 32 bytes",
        )
        .into());
    }

    // present position attributes carry values the path, key, and freshness
    // bindings compare byte for byte, so each value rides in one exact
    // form: the counters as the canonical, complete varuint of a u64, and
    // the links as the canonical multihash encoding that re-encodes to its
    // own bytes
    for id in [AttrId::SeqNo, AttrId::EntryVersion, AttrId::ProtocolVersion] {
        if let Some(value) = attributes.get(&id) {
            canonical_varuint::<u64>(value, id, "not a canonical varuint")?;
        }
    }
    for id in [AttrId::PrevLink, AttrId::LipmaaLink, AttrId::GenesisLink] {
        if let Some(value) = attributes.get(&id) {
            canonical_multihash(value, id)?;
        }
    }

    // a present key-algorithm attribute decodes as a codec from a
    // canonical, complete varuint encoding, and a present public-key
    // attribute decodes as a Multikey whose codec matches it
    let key_algorithm = attributes
        .get(&AttrId::KeyAlgorithm)
        .map(canonical_codec)
        .transpose()?;
    if let Some(bytes) = attributes.get(&AttrId::PublicKey) {
        let key = multi_key::Multikey::try_from(bytes.as_slice())?;
        if let Some(algorithm) = key_algorithm {
            let key_codec = key.codec();
            if algorithm != key_codec {
                return Err(MultiproofError::KeyAlgorithmMismatch {
                    key_algorithm: algorithm,
                    public_key: key_codec,
                }
                .into());
            }
        }
    }

    // a present algorithm-name attribute is valid UTF-8; emptiness and
    // length stay unbounded, mirroring the multi-key custom-key handling
    if let Some(name) = attributes.get(&AttrId::AlgorithmName) {
        String::from_utf8(name.clone())?;
    }

    // a present scheme-suite attribute is non-empty lowercase ASCII of
    // bounded length, the shape of a registry-registered suite string;
    // digits and dashes shape names like "eddsa-msig-v1"
    if let Some(suite) = attributes.get(&AttrId::SchemeSuite)
        && (suite.is_empty()
            || suite.len() > SCHEME_SUITE_MAX
            || suite
                .iter()
                .any(|byte| byte.is_ascii_uppercase() || !byte.is_ascii()))
    {
        return Err(MultiproofError::InvalidSchemeSuite.into());
    }

    // a built-in family pairs its scheme suite with the registry: the suite
    // must be registered and past its proof gate, the suite's registered
    // purpose table must allow the statement's purpose, the suite must
    // serve the container's family, the suite must pair a proof-system
    // codec, and the family payload must fit the suite cap; the checks run
    // fail-closed in this order, so an unknown or gate-pending suite
    // rejects first, and a gate-pending suite never reaches the purpose
    // consult
    if !family.is_site_local() {
        let suite_value = attributes
            .get(&AttrId::SchemeSuite)
            .ok_or(MultiproofError::MissingAttribute(AttrId::SchemeSuite))?;
        let suite = String::from_utf8(suite_value.clone())?;
        let row = crate::registry::suite_for_name(&suite)
            .ok_or_else(|| MultiproofError::UnsupportedSuite(suite.clone()))?;
        if matches!(row.status, crate::registry::SuiteStatus::GatePending) {
            return Err(MultiproofError::UnsupportedSuite(suite).into());
        }
        if row.family != family {
            return Err(MultiproofError::FamilyMismatch { suite, family }.into());
        }

        // the statement's purpose must be one the suite's registered
        // purpose table serves; the consult is build-independent, and the
        // feature-gated codec allowlists run in the verifier afterwards
        if !row.roles.allows(purpose) {
            return Err(MultiproofError::RoleNotAllowed { suite, purpose }.into());
        }
        row.proof_codec
            .ok_or_else(|| MultiproofError::UnsupportedSuite(suite.clone()))?;

        // the family payload of a prover container is the proof material:
        // it fits the suite cap before any proof work spends on it. A
        // verifier container carries the challenge program, whose bound is
        // the program cap of the transcript crate and not this cap.
        if !mp.role().is_verifier() {
            let payload_size = mp.payload().len();
            if row.cap != crate::registry::CAP_UNSET && payload_size > row.cap {
                return Err(MultiproofError::ProofTooLarge {
                    size: payload_size,
                    max: row.cap,
                }
                .into());
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_role_round_trip() {
        assert_eq!(Role::Verifier.id(), 0);
        assert_eq!(Role::Prover.id(), 1);
        assert_eq!(
            Role::try_from_varuint(Varuint(0u64)).unwrap(),
            Role::Verifier
        );
        assert_eq!(Role::try_from_varuint(Varuint(1u64)).unwrap(), Role::Prover);
        for id in [2u64, 7, SITE_LOCAL_BASE, SITE_LOCAL_BASE + 1] {
            let err = Role::try_from_varuint(Varuint(id)).unwrap_err();
            assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::ReservedRole(got)) if got == id
            ));
        }
    }

    #[test]
    fn test_family_round_trip() {
        assert_eq!(Family::SignedChallenge.id(), 0);
        assert_eq!(Family::Mpcith.id(), 1);
        assert_eq!(
            Family::try_from_varuint(Varuint(0u64)).unwrap(),
            Family::SignedChallenge
        );
        assert_eq!(
            Family::try_from_varuint(Varuint(1u64)).unwrap(),
            Family::Mpcith
        );
        // the reserved band rejects; the site-local band accepts
        for id in 2u64..=16 {
            let err = Family::try_from_varuint(Varuint(id)).unwrap_err();
            assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::ReservedFamily(got)) if got == id
            ));
        }
        assert_eq!(
            Family::try_from_varuint(Varuint(SITE_LOCAL_BASE)).unwrap(),
            Family::SiteLocal(SITE_LOCAL_BASE)
        );
        assert!(!Family::SignedChallenge.is_site_local());
        assert!(Family::SiteLocal(SITE_LOCAL_BASE).is_site_local());
        assert!(!Family::SiteLocal(SITE_LOCAL_BASE - 1).is_site_local());
    }

    #[test]
    fn test_purpose_round_trip() {
        assert_eq!(Purpose::LogEventAuthorization.id(), 0);
        assert_eq!(Purpose::KeyPublicationAuthorization.id(), 1);
        assert_eq!(
            Purpose::try_from_varuint(Varuint(0u64)).unwrap(),
            Purpose::LogEventAuthorization
        );
        assert_eq!(
            Purpose::try_from_varuint(Varuint(1u64)).unwrap(),
            Purpose::KeyPublicationAuthorization
        );
        for id in 2u64..=16 {
            let err = Purpose::try_from_varuint(Varuint(id)).unwrap_err();
            assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::ReservedPurpose(got)) if got == id
            ));
        }
        assert_eq!(
            Purpose::try_from_varuint(Varuint(SITE_LOCAL_BASE)).unwrap(),
            Purpose::SiteLocal(SITE_LOCAL_BASE)
        );
        assert!(!Purpose::LogEventAuthorization.is_site_local());
        assert!(Purpose::SiteLocal(SITE_LOCAL_BASE).is_site_local());
    }

    #[test]
    fn test_null_link_is_the_default_encoding() {
        let link = null_link();
        assert_eq!(Vec::from(&link), vec![0x00u8, 0x00]);
    }

    #[test]
    fn test_display() {
        assert_eq!(Role::Verifier.to_string(), "verifier");
        assert_eq!(Role::Prover.to_string(), "prover");
        assert_eq!(Family::SignedChallenge.to_string(), "signed-challenge");
        assert_eq!(Family::Mpcith.to_string(), "mpcith");
        assert_eq!(
            Family::SiteLocal(SITE_LOCAL_BASE).to_string(),
            "site-local(4294967296)"
        );
        assert_eq!(
            Purpose::LogEventAuthorization.to_string(),
            "log-event-authorization"
        );
        assert_eq!(
            Purpose::KeyPublicationAuthorization.to_string(),
            "key-publication-authorization"
        );
        assert_eq!(
            Purpose::SiteLocal(SITE_LOCAL_BASE).to_string(),
            "site-local(4294967296)"
        );
    }
}
