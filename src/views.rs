// SPDX-License-Identifier: Apache-2.0
//! Typed views over a [`Multiproof`].
//!
//! A "view" is an abstract interface over the attributes and statement facts
//! of a [`Multiproof`]. The traits cover statement attribute inspection
//! ([`AttrView`]), the family payload and key data ([`DataView`]), and
//! statement mutation ([`StatementView`]).
//!
//! Construct views with [`crate::views::builder::ViewBuilder`]:
//! a fluent kind selector plus optional local-codec factories for
//! site-local proof systems. A site-local proof system stores
//! [`multi_codec::Codec::Identity`] as its proof-system codec and names
//! itself through
//! the `algorithm-name` attribute, mirroring the custom-protocol keys of the
//! `multi-key` crate; it has no built-in views, so it dispatches to the
//! factory registered for its kind. The full site-local factory example is
//! in the [`builder`](crate::views::builder) module docs.
//!
//! ```
//! use multi_proof::{Builder, Family, Purpose, Role, ViewBuilder};
//!
//! # fn main() -> Result<(), multi_proof::Error> {
//! let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
//!     .with_payload(b"proof material".to_vec())
//!     .with_freshness(&[0u8; 32])
//!     .with_subject(b"subject identity")
//!     .with_scheme_suite("eddsa-msig-v1")
//!     .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
//!     .try_build()?;
//!
//! let attrs = ViewBuilder::new(&mp).attr().build()?;
//! assert_eq!(attrs.role()?, Role::Prover);
//! assert_eq!(attrs.family()?, Family::SignedChallenge);
//! assert_eq!(attrs.purpose()?, Purpose::LogEventAuthorization);
//! assert_eq!(attrs.subject()?, b"subject identity");
//! assert_eq!(attrs.attribute_count(), 4);
//! # Ok(())
//! # }
//! ```

use crate::role::{Family, Purpose, Role};
use crate::{AttrId, Multiproof};
use multi_codec::Codec;

/// Built-in basic-attributes view implementation.
pub(crate) mod attr;
/// Builder-pattern construction of the view types.
pub mod builder;
/// Built-in family-payload view implementation.
pub(crate) mod data;
/// Crate-internal per-kind view dispatch shared by view entry points.
pub(crate) mod dispatch;
/// Built-in statement-mutation view implementation.
pub(crate) mod statement;

/// the built-in proof-system codecs the built-in views serve
///
/// The list holds the proof-system codecs of the proof families this crate
/// implements itself: the post-quantum signature codecs registered for all
/// protocol purposes (XMSS, ML-DSA, SLH-DSA, MAYO, Fn-DSA, and
/// Lamport-Merkle), the six classic signature codecs the `compat` feature
/// additionally admits for the log-event-authorization purpose, and the
/// XEdDSA proof codec for X25519 keys.
///
/// View construction dispatches through this list: a container whose
/// proof-system codec is listed builds every view kind through the built-in
/// implementations, and every other codec — the site-local
/// [`Codec::Identity`] systems included — falls through to the local
/// factories registered for the kind. The statement protocol layer pairs
/// listed codecs with their registered scheme suites and enforces the
/// purpose policy on top of the list.
pub const PROOF_CODECS: [Codec; 40] = [
    Codec::XmssSha210256Msig,
    Codec::XmssSha216256Msig,
    Codec::XmssSha220256Msig,
    Codec::MlDsa65Msig,
    Codec::MlDsa87Msig,
    Codec::SlhDsaSha2128FMsig,
    Codec::SlhDsaSha2128SMsig,
    Codec::SlhDsaSha2192FMsig,
    Codec::SlhDsaSha2192SMsig,
    Codec::SlhDsaSha2256FMsig,
    Codec::SlhDsaSha2256SMsig,
    Codec::SlhDsaShake128FMsig,
    Codec::SlhDsaShake128SMsig,
    Codec::SlhDsaShake192FMsig,
    Codec::SlhDsaShake192SMsig,
    Codec::SlhDsaShake256FMsig,
    Codec::SlhDsaShake256SMsig,
    Codec::Mayo1Msig,
    Codec::Mayo3Msig,
    Codec::Mayo5Msig,
    Codec::FnDsa512Msig,
    Codec::FnDsa1024Msig,
    Codec::LamportMerkleSha3512Sig,
    Codec::LamportMerkleSha3384Sig,
    Codec::LamportMerkleSha3256Sig,
    Codec::LamportMerkleSha2512Sig,
    Codec::LamportMerkleSha2384Sig,
    Codec::LamportMerkleSha2256Sig,
    Codec::LamportMerkleBlake2B512Sig,
    Codec::LamportMerkleBlake2S256Sig,
    Codec::LamportMerkleBlake3256Sig,
    Codec::LamportMerkleShake128Sig,
    Codec::LamportMerkleShake256Sig,
    Codec::EddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
    Codec::XeddsaMsig,
];

///
/// Attributes views let you inquire about the Multiproof and retrieve the
/// statement facts associated with the particular view.
///
/// trait for returning basic, general attributes about a Multiproof
///
/// The role, family, and purpose reads surface the container header
/// directly: they are wire fields of the container, not attributes. Every
/// attribute read names its miss: an attribute the statement does not carry
/// reports [`crate::MultiproofError::MissingAttribute`]. A container built
/// by [`crate::Builder`] or decoded from wire data always satisfies the
/// statement rules, so only containers assembled by other means can report
/// these misses.
pub trait AttrView {
    /// the role of the container header
    fn role(&self) -> Result<Role, crate::Error>;
    /// the family of the container header
    fn family(&self) -> Result<Family, crate::Error>;
    /// the purpose of the container header
    fn purpose(&self) -> Result<Purpose, crate::Error>;
    /// get the key codec of the proven public key
    fn key_algorithm(&self) -> Result<Codec, crate::Error>;
    /// get the registry-registered scheme-suite string
    fn scheme_suite(&self) -> Result<String, crate::Error>;
    /// get the identity bytes of the subject the proof speaks for
    fn subject(&self) -> Result<&[u8], crate::Error>;
    /// get the purpose of the proven key: 0 signing, 1 dh, 2 kem, 3 encryption
    fn key_purpose(&self) -> Result<u8, crate::Error>;
    /// get the application context, e.g. a publication path
    fn context(&self) -> Result<&[u8], crate::Error>;
    /// get the position-derived freshness digest, exactly 32 bytes
    fn freshness(&self) -> Result<&[u8], crate::Error>;
    /// get the raw value bytes of the passed-in attribute id
    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], crate::Error>;
    /// get the number of attributes the viewed Multiproof carries
    fn attribute_count(&self) -> usize;
}

/// trait for viewing the family payload and key data of a Multiproof
pub trait DataView {
    /// get the family payload bytes of the viewed Multiproof
    ///
    /// The proof material of a prover container, or the challenge program
    /// and family policy material of a verifier container.
    fn payload(&self) -> Result<&[u8], crate::Error>;
    /// get the proven public key decoded from its canonical `Multikey`
    /// wire form
    fn public_key(&self) -> Result<multi_key::Multikey, crate::Error>;
    /// get the raw value bytes of the passed-in attribute id
    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], crate::Error>;
}

/// trait for mutating a Multiproof into a new one
///
/// Every method takes the viewed Multiproof by shared reference and returns
/// a new `Multiproof` carrying the single change; the viewed container is
/// never touched. The result is revalidated against the complete
/// cross-attribute statement rule set, so a mutation that would leave the
/// statement inconsistent reports the named error instead of producing an
/// invalid container.
///
/// A `Multiproof` obtained this way is **evidence-neutral**: it is a new
/// statement whose facts changed, and the proof a prover attached to the
/// original does not speak for the mutated container until the prover
/// signs it again. The proof bytes of the original belong to the original
/// statement only.
pub trait StatementView {
    /// set the role of a copy of the viewed Multiproof's header
    ///
    /// A site-local family keeps carrying the role name the statement
    /// already has; a built-in family must not carry one. Conversions a
    /// statement cannot make in one change — a built-in family gaining a
    /// role name it does not have, a site-local family losing its name —
    /// report the named statement error.
    fn with_role(&self, role: Role) -> Result<Multiproof, crate::Error>;
    /// set the application context on a copy of the viewed Multiproof,
    /// replacing any context the statement carries
    fn with_context(&self, context: &[u8]) -> Result<Multiproof, crate::Error>;
    /// set an attribute value by id on a copy of the viewed Multiproof,
    /// replacing any value the statement carries for the id
    ///
    /// The value must satisfy the value rules of the attribute table, since
    /// the mutated container revalidates.
    fn set_attribute(&self, attr: AttrId, value: &[u8]) -> Result<Multiproof, crate::Error>;
    /// remove an attribute by id from a copy of the viewed Multiproof
    ///
    /// Removing an attribute the statement rules make mandatory for the
    /// statement's purpose or family reports the named error.
    fn remove_attribute(&self, attr: AttrId) -> Result<Multiproof, crate::Error>;
}

/// the raw value bytes of an attribute, shared by the built-in views
pub(crate) fn attribute_bytes(mp: &Multiproof, attr: AttrId) -> Result<&[u8], crate::Error> {
    mp.attributes
        .get(&attr)
        .map(Vec::as_slice)
        .ok_or_else(|| crate::error::MultiproofError::MissingAttribute(attr).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Family as F, Purpose as P, Role as R};
    use multi_trait::Null as _;

    #[test]
    fn test_proof_codecs_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for codec in PROOF_CODECS {
            assert!(
                seen.insert(codec),
                "duplicate codec in PROOF_CODECS: {codec:?}"
            );
        }
        assert_eq!(seen.len(), PROOF_CODECS.len());
    }

    #[test]
    fn test_attribute_bytes_named_missing() {
        let err = attribute_bytes(&Multiproof::null(), AttrId::Subject).unwrap_err();
        assert!(matches!(
            err,
            crate::Error::Multiproof(crate::error::MultiproofError::MissingAttribute(
                AttrId::Subject
            ))
        ));
        assert_eq!(err.kind(), "Multiproof");
    }

    #[test]
    fn test_null_container_carries_default_header() {
        // the null container is the zero placeholder: its header reads as
        // the wire defaults, the verifier role, the signed-challenge
        // family, and the log-event-authorization purpose
        let null = Multiproof::null();
        assert_eq!(null.role(), R::Verifier);
        assert_eq!(null.family(), F::SignedChallenge);
        assert_eq!(null.purpose(), P::LogEventAuthorization);
    }
}
