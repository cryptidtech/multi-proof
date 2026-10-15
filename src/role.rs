// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Error, error::MultiproofError, multiproof::Multiproof};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::TranscriptMode;
use multi_util::{CodecInfo, Varuint};
use std::fmt;

/// the site-local proof role id base
pub const ROLE_SITE_LOCAL_BASE: u64 = 1 << 32;

/// maximum byte length of a role-name attribute value
pub const ROLE_NAME_MAX: usize = 64;

/// maximum byte length of a scheme-suite attribute value
pub const SCHEME_SUITE_MAX: usize = 64;

/// the self-identifying proof role of a multiproof statement
///
/// A statement names the role its proof plays. The two protocol roles are
/// fixed here; a site-local role identifies itself from
/// [`ROLE_SITE_LOCAL_BASE`] upward and carries its human-readable name in
/// the `role-name` attribute. Wire ids between the protocol roles and the
/// base have no statement meaning and reject at validation.
///
/// The `proof-role` attribute carries the varuint of [`ProofRole::id`].
///
/// Like the sibling `AttrId` and `TranscriptMode` enums, this enum is a
/// fixed protocol table and ships exhaustively matchable, not
/// `#[non_exhaustive]`: the ids are protocol constants, new ids take a
/// versioned spec and release change, and [`ProofRole::SiteLocal`] is the
/// open dimension of the id space.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum ProofRole {
    /// the authorization role (id 0)
    Authorization,
    /// the key-publication role (id 1)
    KeyPublication,
    /// a site-local role: the inner u64 is the role's raw wire id, which is
    /// [`ROLE_SITE_LOCAL_BASE`] or larger for genuine site-local roles.
    /// `From<u64>` is the lossless raw mapping and may carry ids below the
    /// base; such ids sit in the reserved range and reject with
    /// [`MultiproofError::ReservedRole`] when a statement carrying one is
    /// validated.
    SiteLocal(u64),
}

impl ProofRole {
    /// the raw wire id of the role
    ///
    /// The lossless inverse of the `From<u64>` mapping: every raw id maps
    /// back to the same role. Reserved-range ids keep their raw value here
    /// and only reject when a statement is validated.
    #[must_use]
    pub const fn id(&self) -> u64 {
        match self {
            Self::Authorization => 0,
            Self::KeyPublication => 1,
            Self::SiteLocal(raw) => *raw,
        }
    }

    /// whether the role is a genuine site-local role
    ///
    /// A protocol role, or a raw [`ProofRole::SiteLocal`] id below the
    /// base, is not site-local.
    #[must_use]
    pub const fn is_site_local(&self) -> bool {
        match self {
            Self::Authorization | Self::KeyPublication => false,
            Self::SiteLocal(raw) => *raw >= ROLE_SITE_LOCAL_BASE,
        }
    }

    /// validate a varuint wire id into a proof role
    ///
    /// The validating constructor for the `proof-role` attribute: ids `0`
    /// and `1` are the protocol roles, ids equal to [`ROLE_SITE_LOCAL_BASE`]
    /// or higher are site-local roles, and everything between is reserved.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::ReservedRole`] for wire ids in the
    /// reserved range.
    pub fn try_from_varuint(value: Varuint<u64>) -> Result<Self, Error> {
        match value.to_inner() {
            0 => Ok(Self::Authorization),
            1 => Ok(Self::KeyPublication),
            raw if raw >= ROLE_SITE_LOCAL_BASE => Ok(Self::SiteLocal(raw)),
            raw => Err(MultiproofError::ReservedRole(raw).into()),
        }
    }
}

impl From<u64> for ProofRole {
    /// the lossless raw mapping, the inverse of [`ProofRole::id`]
    ///
    /// Total by construction: it never fails. Ids in the reserved range map
    /// to [`ProofRole::SiteLocal`] and reject with
    /// [`MultiproofError::ReservedRole`] at statement validation, not here.
    fn from(id: u64) -> Self {
        match id {
            0 => Self::Authorization,
            1 => Self::KeyPublication,
            raw => Self::SiteLocal(raw),
        }
    }
}

impl fmt::Display for ProofRole {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Authorization => write!(f, "authorization"),
            Self::KeyPublication => write!(f, "key-publication"),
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

/// decode the canonical CID encoding of a position link attribute value
///
/// The prev-cid, lipmaa-cid, and genesis-cid attributes carry the canonical
/// binary encoding of a [`Cid`]. A position link is only comparable when
/// every holder of the same link emits the same bytes, so the value must
/// decode as a CID, consume the whole value, and re-encode to the exact
/// bytes it came from.
///
/// The crate error has no multi-cid variant, so every failure — an
/// unparseable value included — surfaces as
/// [`MultiproofError::InvalidAttribute`] like the other malformed position
/// values, and the multi-cid error detail does not survive.
///
/// # Errors
///
/// Returns [`MultiproofError::InvalidAttribute`] when the value does not
/// decode as a CID, carries trailing bytes behind the CID, or does not
/// re-encode to its own bytes.
pub(crate) fn canonical_cid(value: &Vec<u8>, id: AttrId) -> Result<Cid, Error> {
    const REASON: &str = "not a canonical CID encoding";
    let (cid, rest) =
        Cid::try_decode_from(value).map_err(|_| MultiproofError::InvalidAttribute(id, REASON))?;
    if !rest.is_empty() || cid.encode_into() != *value {
        return Err(MultiproofError::InvalidAttribute(id, REASON).into());
    }
    Ok(cid)
}

/// validates the statement rules of a container
///
/// Enforces the cross-attribute statement rules in the order the rules
/// bind: the proof payload first, then the proof role and its paired
/// role-name, then per-attribute value rules, then the mandatory and
/// codec-conditional attribute sets, then the registry pairing of the
/// scheme suite with the statement's proof role, the proof codec, and the
/// per-suite proof cap, and the transcript mode last.
///
/// The registry pairing consults the registered suite's role table: a
/// statement whose proof role the suite does not allow rejects with
/// [`MultiproofError::RoleNotAllowed`]. That consult is
/// build-independent — a statement whose proof codec is a compat
/// signature codec still builds and transcribes in a PQ-only build, and a
/// verifier separately consults
/// [`crate::allowlist::authorize_authorization_role`] before trusting an
/// authorization statement.
pub fn validate_statement(mp: &Multiproof) -> Result<(), Error> {
    let attributes = &mp.attributes;

    // the proof payload is the one mandatory attribute of every statement,
    // so a missing or empty one rejects before any other rule
    if attributes.get(&AttrId::ProofData).is_none_or(Vec::is_empty) {
        return Err(MultiproofError::MissingProofData.into());
    }

    // the proof role must be a known protocol role or a genuine site-local
    // role; only canonical varuint encodings count, so no alternative
    // encoding decodes into a role its bytes do not say. Ids in the
    // reserved range reject here.
    let role = match attributes.get(&AttrId::ProofRole) {
        Some(value) => {
            let raw = canonical_varuint(value, AttrId::ProofRole, "not a canonical varuint")?;
            ProofRole::try_from_varuint(raw)?
        }
        None => return Err(MultiproofError::MissingAttribute(AttrId::ProofRole).into()),
    };

    // only site-local roles may name themselves with a role-name attribute
    if role.is_site_local() {
        if attributes.get(&AttrId::RoleName).is_none() {
            return Err(MultiproofError::MissingRoleName.into());
        }
    } else if attributes.get(&AttrId::RoleName).is_some() {
        return Err(MultiproofError::UnexpectedRoleName(role.id()).into());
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
    // the links as the canonical binary encoding of a CID that re-encodes
    // to its own bytes
    for id in [AttrId::SeqNo, AttrId::EntryVersion, AttrId::ProtocolVersion] {
        if let Some(value) = attributes.get(&id) {
            canonical_varuint::<u64>(value, id, "not a canonical varuint")?;
        }
    }
    for id in [AttrId::PrevCid, AttrId::LipmaaCid, AttrId::GenesisCid] {
        if let Some(value) = attributes.get(&id) {
            canonical_cid(value, id)?;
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

    // the mandatory attribute set depends on the proof role: the
    // key-publication role publishes a key in an application context, and
    // both protocol roles carry a freshness digest
    let mandatory: &[AttrId] = match role {
        ProofRole::KeyPublication => &[
            AttrId::KeyAlgorithm,
            AttrId::PublicKey,
            AttrId::Context,
            AttrId::Freshness,
        ],
        ProofRole::Authorization => &[AttrId::Freshness],
        ProofRole::SiteLocal(_) => &[],
    };
    for id in mandatory {
        if !attributes.contains_key(id) {
            return Err(MultiproofError::MissingAttribute(*id).into());
        }
    }

    // the proof-system codec names how the statement is interpreted: a
    // registered proof codec is bound to its registry suite string, while
    // the identity codec is bound to a site-local algorithm name
    if mp.codec() != Codec::Identity && !attributes.contains_key(&AttrId::SchemeSuite) {
        return Err(MultiproofError::MissingAttribute(AttrId::SchemeSuite).into());
    }
    if mp.codec() == Codec::Identity && !attributes.contains_key(&AttrId::AlgorithmName) {
        return Err(MultiproofError::MissingAttribute(AttrId::AlgorithmName).into());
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

    // a non-identity statement pairs its scheme suite with the registry:
    // the suite must be registered and past its proof gate, the suite's
    // registered role table must allow the statement's proof role, its
    // proof codec must be the statement's codec, and the proof payload
    // must fit the suite cap; the checks run fail-closed in this order, so
    // an unknown or gate-pending suite rejects first, and a gate-pending
    // suite never reaches the role consult
    if mp.codec() != Codec::Identity {
        let suite_value = attributes
            .get(&AttrId::SchemeSuite)
            .ok_or(MultiproofError::MissingAttribute(AttrId::SchemeSuite))?;
        let suite = String::from_utf8(suite_value.clone())?;
        let row = crate::registry::suite_for_name(&suite)
            .ok_or_else(|| MultiproofError::UnsupportedSuite(suite.clone()))?;
        if matches!(row.status, crate::registry::SuiteStatus::GatePending) {
            return Err(MultiproofError::UnsupportedSuite(suite).into());
        }

        // the statement's proof role must be one the suite's registered
        // role table allows; the consult is build-independent, and the
        // feature-gated codec allowlists run in the verifier afterwards
        if !row.roles.allows(role) {
            return Err(MultiproofError::RoleNotAllowed {
                suite: suite.clone(),
                role,
            }
            .into());
        }
        if row.proof_codec != Some(mp.codec()) {
            return Err(MultiproofError::UnknownSchemeSuite(suite).into());
        }
        let proof_size = attributes.get(&AttrId::ProofData).map_or(0, Vec::len);
        if row.cap != crate::registry::CAP_UNSET && proof_size > row.cap {
            return Err(MultiproofError::ProofTooLarge {
                size: proof_size,
                max: row.cap,
            }
            .into());
        }
    }

    // a present algorithm-name attribute is valid UTF-8; emptiness and
    // length stay unbounded, mirroring the multi-key custom-key handling
    if let Some(name) = attributes.get(&AttrId::AlgorithmName) {
        String::from_utf8(name.clone())?;
    }

    // every statement binds a transcript mode; the mode byte is the
    // canonical varuint encoding of a known sponge mode, an unknown or
    // non-canonical encoding surfaces as the named attribute error or the
    // transparent multitranscript error, and a known mode other than the
    // active mode of this build rejects as a mode mismatch, since every
    // derived challenge diverges between the two modes
    match attributes.get(&AttrId::TranscriptMode) {
        Some(value) => {
            let mode =
                canonical_varuint::<u8>(value, AttrId::TranscriptMode, "not a canonical varuint")?;
            let mode = TranscriptMode::try_from(mode.to_inner())?;
            if mode != TranscriptMode::ACTIVE {
                return Err(MultiproofError::TranscriptModeMismatch {
                    claimed: mode.as_u8(),
                    active: TranscriptMode::ACTIVE.as_u8(),
                }
                .into());
            }
        }
        None => return Err(MultiproofError::MissingAttribute(AttrId::TranscriptMode).into()),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_id_and_from_round_trip() {
        let cases = [0, 1, ROLE_SITE_LOCAL_BASE, ROLE_SITE_LOCAL_BASE + 1];
        for id in cases {
            let role = ProofRole::from(id);
            assert_eq!(role.id(), id);
            assert_eq!(ProofRole::try_from_varuint(Varuint(id)).unwrap(), role);
        }
        assert_eq!(ProofRole::Authorization.id(), 0);
        assert_eq!(ProofRole::KeyPublication.id(), 1);
    }

    #[test]
    fn test_is_site_local() {
        assert!(!ProofRole::Authorization.is_site_local());
        assert!(!ProofRole::KeyPublication.is_site_local());
        assert!(!ProofRole::SiteLocal(0).is_site_local());
        assert!(!ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE - 1).is_site_local());
        assert!(ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE).is_site_local());
        assert!(ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE + 1).is_site_local());
        assert!(ProofRole::from(ROLE_SITE_LOCAL_BASE).is_site_local());
    }

    #[test]
    fn test_try_from_varuint_valid() {
        assert_eq!(
            ProofRole::try_from_varuint(Varuint(0u64)).unwrap(),
            ProofRole::Authorization
        );
        assert_eq!(
            ProofRole::try_from_varuint(Varuint(1u64)).unwrap(),
            ProofRole::KeyPublication
        );
        assert_eq!(
            ProofRole::try_from_varuint(Varuint(ROLE_SITE_LOCAL_BASE)).unwrap(),
            ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE)
        );
        assert_eq!(
            ProofRole::try_from_varuint(Varuint(ROLE_SITE_LOCAL_BASE + 1)).unwrap(),
            ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE + 1)
        );
    }

    #[test]
    fn test_try_from_varuint_base_boundary() {
        let reserved = ROLE_SITE_LOCAL_BASE - 1;
        let err = ProofRole::try_from_varuint(Varuint(reserved)).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::ReservedRole(id)) if id == reserved
        ));
        assert_eq!(
            ProofRole::try_from_varuint(Varuint(ROLE_SITE_LOCAL_BASE)).unwrap(),
            ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE)
        );
        let role = ProofRole::try_from_varuint(Varuint(ROLE_SITE_LOCAL_BASE + 1)).unwrap();
        assert!(role.is_site_local());
    }

    #[test]
    fn test_reserved_range_rejected() {
        for id in 2u64..=16 {
            let err = ProofRole::try_from_varuint(Varuint(id)).unwrap_err();
            assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::ReservedRole(got)) if got == id
            ));
            // the reserved id stays lossless through the raw mapping
            assert_eq!(ProofRole::from(id).id(), id);
        }
    }

    #[test]
    fn test_display() {
        assert_eq!(ProofRole::Authorization.to_string(), "authorization");
        assert_eq!(ProofRole::KeyPublication.to_string(), "key-publication");
        assert_eq!(
            ProofRole::SiteLocal(ROLE_SITE_LOCAL_BASE).to_string(),
            "site-local(4294967296)"
        );
        assert_eq!(ProofRole::SiteLocal(7).to_string(), "site-local(7)");
    }

    /// The registry KEM list and the suite role logic agree: every KEM
    /// codec publishes through exactly one gate-pending suite row whose
    /// role logic denies the authorization role, and every other suite row
    /// whose role logic denies the authorization role is the
    /// key-publication-only XEdDSA suite. The codec list and the role
    /// tables cannot drift apart silently, in either direction.
    #[test]
    fn test_registry_kem_list_consistency() {
        use crate::allowlist::{KEM_POP_CODECS, is_kem_pop_codec};
        use crate::registry::{SuiteStatus, suite_for_key_codec};

        // every KEM codec registers through exactly one gate-pending suite
        // row with no proof system, and the row's role logic denies the
        // authorization role while admitting key publication
        for codec in KEM_POP_CODECS {
            let row = suite_for_key_codec(codec)
                .unwrap_or_else(|| panic!("KEM codec {codec:?} is not registered"));
            assert_eq!(
                row.status,
                SuiteStatus::GatePending,
                "suite `{}` of KEM codec {codec:?} must stay gate-pending",
                row.suite
            );
            assert!(
                row.proof_codec.is_none(),
                "gate-pending suite `{}` publishes no proof codec",
                row.suite
            );
            assert!(
                !row.roles.allows(ProofRole::Authorization),
                "suite `{}` must not allow the authorization role",
                row.suite
            );
            assert!(
                row.roles.allows(ProofRole::KeyPublication),
                "suite `{}` must allow the key-publication role",
                row.suite
            );
        }

        // every suite row whose role logic denies the authorization role is
        // a KEM codec's gate-pending row or the XEdDSA suite, and the
        // gate-pending rows are exactly the KEM list's rows
        let pending = crate::registry::SCHEME_SUITES
            .iter()
            .filter(|row| row.status == SuiteStatus::GatePending)
            .count();
        assert_eq!(
            pending,
            KEM_POP_CODECS.len(),
            "the gate-pending rows are exactly the KEM list's rows"
        );
        for row in crate::registry::SCHEME_SUITES.iter() {
            if row.roles.allows(ProofRole::Authorization) {
                continue;
            }
            if is_kem_pop_codec(row.key_codec) {
                assert_eq!(
                    row.status,
                    SuiteStatus::GatePending,
                    "suite `{}` denies the authorization role and must stay gate-pending",
                    row.suite
                );
            } else {
                assert_eq!(
                    row.suite, "xeddsa-x25519-v1",
                    "suite `{}` denies the authorization role outside the KEM list",
                    row.suite
                );
                assert_eq!(
                    row.status,
                    SuiteStatus::Active,
                    "suite `{}` must stay active",
                    row.suite
                );
            }
        }
    }
}
