// SPDX-License-Identifier: Apache-2.0

//! Canonical statement framings absorbed by the protocol transcript.
//!
//! The statement protocol binds two canonical byte forms to the transcript:
//! the canonical attributes framing of the statement, and the canonical
//! statement bytes. Both are defined here so every absorb site — prover and
//! verifier — produces identical bytes from the same statement. Neither
//! carries the proof material: the transcript binds the proof-free
//! statement, and the proof payload binds at verification through the
//! canonical re-encode rule of the proof family
//! ([`crate::signature`]).
//!
//! ## The canonical attributes framing
//!
//! ```text
//! canonical_attributes(attrs) = b"wacc-pop-attrs-v1"
//!                               || Varuint(carried attribute count)
//!                               || (attribute-code-u8 || Varbytes(value))*
//! ```
//!
//! The pair list carries the remaining attributes: the attributes the
//! statement carries that the transcript does not absorb individually under
//! their own labels — the labels of the `key-algorithm`, `public-key`,
//! `subject`, `key-purpose`, `context`, `freshness`, and `scheme-suite`
//! steps. The individually absorbed attributes bind through their labels
//! instead, with every absent one absorbing as a zero-length value. The
//! remaining pairs serialize in ascending attribute-code order, the
//! `BTreeMap` iteration order of the statement's attribute set, and the
//! count names every carried attribute of the statement. The count and the
//! pair list together make the framing canonical: two statements with the
//! same attribute set produce the same remainder bytes regardless of
//! construction order. The domain prefix separates proof-of-possession
//! attributes from the attribute streams of the signature objects inside
//! the proof.
//!
//! ## The canonical statement framing
//!
//! ```text
//! canonical_statement(mp) = SIGIL || Varuint(container version)
//!                           || Varuint(role) || Varuint(family) || Varuint(purpose)
//!                           || Varbytes(comment)
//!                           || Varuint(num attributes) || (code || Varbytes(value))*
//! ```
//!
//! The canonical statement bytes are the wire form of the proof-free
//! statement: the container production — the evidence sigil, the container
//! version, the role, family, and purpose fields, the varbytes comment, and
//! the attribute table — with the family payload dropped. Absorbing them
//! binds every statement field the proof speaks for, including the exact
//! attribute order, to the transcript.

use crate::multiproof::CONTAINER_VERSION;
use crate::{AttrId, Error, Multiproof, SIGIL};
use multi_trait::EncodeInto;
use multi_util::{Varbytes, Varuint};

/// domain prefix of the canonical attributes remainder encoding
pub const ATTRS_FRAMING: &[u8] = b"wacc-pop-attrs-v1";

/// the attributes the transcript absorbs individually under their own labels
///
/// The `attributes` framing step carries every attribute those labels do
/// not: the attributes outside this set ride the framing of
/// [`canonical_attributes`].
const INDIVIDUALLY_ABSORBED: [AttrId; 7] = [
    AttrId::KeyAlgorithm,
    AttrId::PublicKey,
    AttrId::Subject,
    AttrId::KeyPurpose,
    AttrId::Context,
    AttrId::Freshness,
    AttrId::SchemeSuite,
];

/// canonical remainder encoding of the statement's attribute set
///
/// Emits [`ATTRS_FRAMING`], the varuint count of the statement's carried
/// attributes, then every remaining attribute — the attributes the
/// transcript does not absorb individually under their own labels — as its
/// code byte followed by the length-framed value, in ascending
/// attribute-code order. The individually absorbed attributes bind through
/// their labels; this framing binds the attribute remainder.
///
/// # Examples
///
/// ```
/// use multi_proof::{Builder, Role, Family, Purpose, statement};
/// use multi_sponge::SpongeMode;
///
/// let mp = Builder::new(
///         Role::Prover,
///         Family::SignedChallenge,
///         Purpose::LogEventAuthorization,
///     )
///     .with_freshness(&[0u8; 32])
///     .with_scheme_suite("eddsa-msig-v1")
///     .with_sponge_mode(SpongeMode::ACTIVE)
///     .with_payload(vec![0u8; 1])
///     .try_build()
///     .unwrap();
///
/// let bytes = statement::canonical_attributes(&mp);
/// assert!(bytes.starts_with(statement::ATTRS_FRAMING));
/// ```
#[must_use]
pub fn canonical_attributes(mp: &Multiproof) -> Vec<u8> {
    let count = mp.attributes.len().encode_into();
    let mut v = Vec::with_capacity(ATTRS_FRAMING.len() + count.len() + 2 * mp.attributes.len());
    v.extend_from_slice(ATTRS_FRAMING);
    v.extend_from_slice(&count);
    for (id, value) in &mp.attributes {
        // the individually absorbed attributes bind under their own labels;
        // the framing carries the attribute remainder only
        if INDIVIDUALLY_ABSORBED.contains(id) {
            continue;
        }
        // an attribute id emits the canonical varuint of its code
        v.extend_from_slice(&Vec::from(*id));
        v.extend_from_slice(&Varbytes::new(value.clone()).encode_into());
    }
    v
}

/// the canonical statement bytes absorbed by the transcript
///
/// The bytes are the wire form of the proof-free statement: the container
/// production — the evidence sigil, the container version, the role,
/// family, and purpose fields, the varbytes comment, and the full attribute
/// table in canonical order — with the family payload dropped. The proof
/// material binds at verification through the canonical re-encode rule of
/// the proof family instead, so a prover derives the `sign-message`
/// challenge from the placeholder statement and a verifier derives the
/// identical challenge from the completed statement: both absorb the same
/// proof-free bytes.
///
/// The framing carries the container's own role field — a prover statement
/// frames with the prover role and a verifier statement frames with the
/// verifier role — so the role the proof speaks from is bound like every
/// other header field.
#[must_use]
pub fn canonical_statement(mp: &Multiproof) -> Vec<u8> {
    let mut v = Vec::with_capacity(suggest_capacity(mp));
    // the sigil and the container version, as the container wire emits them
    v.extend_from_slice(&Vec::from(SIGIL));
    v.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
    // the role, family, and purpose of the header
    v.extend_from_slice(&Vec::from(Varuint(mp.role().id())));
    v.extend_from_slice(&Vec::from(Varuint(mp.family().id())));
    v.extend_from_slice(&Vec::from(Varuint(mp.purpose().id())));
    // the length-framed comment
    v.extend_from_slice(&Varbytes::new(mp.comment.as_bytes().to_vec()).encode_into());
    // the count and pairs of the full attribute set
    v.extend_from_slice(&mp.attributes.len().encode_into());
    for (id, value) in &mp.attributes {
        v.extend_from_slice(&Vec::from(*id));
        v.extend_from_slice(&Varbytes::new(value.clone()).encode_into());
    }
    v
}

/// capacity suggestion for the canonical statement bytes
///
/// The wire form is the sigil varuint, the container version varuint, the
/// three header varuints, the length-framed comment, and the length-framed
/// attribute set, so a capacity of the attribute bytes plus a generous
/// fixed prefix eliminates repeated reallocation without any exactness
/// claim.
fn suggest_capacity(mp: &Multiproof) -> usize {
    mp.attributes
        .values()
        .map(Vec::len)
        .sum::<usize>()
        .saturating_add(mp.comment.len())
        .saturating_add(64)
}

/// the length of the statement digest the mpcith family's suite rule binds
pub const STATEMENT_DIGEST_LEN: usize = 32;

/// digest the canonical statement bytes
///
/// The blake3 digest over [`canonical_statement`]'s exact octets — the
/// statement the `statement` absorb step carries, byte for byte. The
/// mpcith family's suite rule pairs this digest with the family program's
/// `mpcith-seed` challenge squeeze as the engine's two binding inputs, and
/// the suite layer's duty is to digest the same statement octets it
/// presents to the engine, so a proof made over one sponge verifies only
/// against the statement octets that sponge absorbed. The digest covers
/// the statement's role, family, and purpose fields like the wire form
/// does, so two statements that differ in any bound byte derive different
/// digests.
///
/// # Errors
///
/// Returns the transparent multi-hash error when the blake3 digest build
/// fails; the codec's digest policy fixes exactly
/// [`STATEMENT_DIGEST_LEN`] octets, and a shorter or longer digest is a
/// derivation failure, not a digest to accept.
/// Returns the transparent multi-hash error when the blake3 digest build
/// fails; the codec's digest policy fixes exactly
/// [`STATEMENT_DIGEST_LEN`] octets, and a shorter or longer digest is a
/// derivation failure, not a digest to accept.
pub fn statement_digest(mp: &Multiproof) -> Result<[u8; STATEMENT_DIGEST_LEN], Error> {
    let canonical = canonical_statement(mp);
    let mut builder = multi_hash::Builder::new(multi_codec::Codec::Blake3)?;
    builder.update(&canonical);
    builder.output_len(STATEMENT_DIGEST_LEN);
    let digest = builder.try_build()?.as_ref().to_vec();
    <[u8; STATEMENT_DIGEST_LEN]>::try_from(digest.as_slice()).map_err(|_| {
        crate::Error::from(multi_hash::Error::hash_compute_failed(
            multi_codec::Codec::Blake3,
            "the statement digest is not exactly 32 bytes",
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use crate::role::{Family, Purpose, Role};
    use multi_sponge::SpongeMode;
    use multi_trait::TryDecodeFrom;
    use multi_util::{Varbytes, Varuint};

    fn sample() -> Multiproof {
        Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment("framing tests")
        .with_freshness(&[0x42u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![0u8; 1])
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_attrs_prefix_and_count() {
        let mp = sample();
        let bytes = canonical_attributes(&mp);
        assert!(bytes.starts_with(ATTRS_FRAMING));
        // the count varuint follows the prefix and counts the carried
        // attributes, not the emitted remainder pairs
        let (count, rest) =
            Varuint::<usize>::try_decode_from(&bytes[ATTRS_FRAMING.len()..]).unwrap();
        assert_eq!(count.to_inner(), mp.attributes.len());
        // the remainder carries only the pairs of the remaining attributes
        // a two-attribute count is a one-byte varuint
        let header = ATTRS_FRAMING.len() + 1;
        assert_eq!(rest, &bytes[header..]);
    }

    #[test]
    fn test_attrs_carries_the_remaining_attributes_only() {
        let mp = sample();
        let bytes = canonical_attributes(&mp);
        let mut seen: Vec<u8> = Vec::new();
        let mut rest = &bytes[ATTRS_FRAMING.len() + 1..];
        while !rest.is_empty() {
            let (id, next) = Varuint::<u8>::try_decode_from(rest).unwrap();
            seen.push(id.to_inner());
            let (_, next) = Varbytes::try_decode_from(next).unwrap();
            rest = next;
        }
        // the individually absorbed attributes ride their own labels; the
        // framing carries the remainder: here the sponge-mode attribute
        assert_eq!(seen, vec![AttrId::SpongeMode.code()]);
    }

    #[test]
    fn test_attrs_construction_order_invariance() {
        // the same attribute values in a different construction order
        // produce the same remainder bytes
        let a = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_freshness(&[0x42u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_seq_no(7)
        .with_payload(vec![0u8; 1])
        .try_build()
        .unwrap();
        let b = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_seq_no(7)
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_scheme_suite("eddsa-msig-v1")
        .with_freshness(&[0x42u8; 32])
        .with_payload(vec![0u8; 1])
        .try_build()
        .unwrap();
        assert_eq!(canonical_attributes(&a), canonical_attributes(&b));
    }

    #[test]
    fn test_canonical_statement_is_the_proof_free_wire() {
        // the canonical statement follows the container production with the
        // family payload dropped
        let mp = sample();
        let bytes = canonical_statement(&mp);

        let (sigil, rest) = multi_codec::Codec::try_decode_from(&bytes).unwrap();
        assert_eq!(sigil, crate::SIGIL);
        let (version, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
        assert_eq!(version.to_inner(), CONTAINER_VERSION);
        let (role, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
        assert_eq!(role.to_inner(), Role::Prover.id());
        let (family, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
        assert_eq!(family.to_inner(), Family::SignedChallenge.id());
        let (purpose, rest) = Varuint::<u64>::try_decode_from(rest).unwrap();
        assert_eq!(purpose.to_inner(), Purpose::LogEventAuthorization.id());
        let (comment, rest) = Varbytes::try_decode_from(rest).unwrap();
        assert_eq!(comment.to_inner(), mp.comment.as_bytes());
        let (count, mut rest) = Varuint::<usize>::try_decode_from(rest).unwrap();
        assert_eq!(count.to_inner(), mp.attributes.len());

        let mut seen: Vec<(u8, Vec<u8>)> = Vec::new();
        while !rest.is_empty() {
            let (id, next) = Varuint::<u8>::try_decode_from(rest).unwrap();
            let (value, next) = Varbytes::try_decode_from(next).unwrap();
            seen.push((id.to_inner(), value.to_inner()));
            rest = next;
        }
        let expected: Vec<(u8, Vec<u8>)> = mp
            .attributes
            .iter()
            .map(|(id, value)| (id.code(), value.clone()))
            .collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn test_payload_never_enters_the_framing() {
        // two statements that differ only in their family payload produce
        // identical bytes in both canonical framings
        let a = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_freshness(&[0x11u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![1u8; 8])
        .try_build()
        .unwrap();
        let b = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_freshness(&[0x11u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![0xEDu8; 4096])
        .try_build()
        .unwrap();
        assert_ne!(a.payload(), b.payload());
        assert_eq!(canonical_attributes(&a), canonical_attributes(&b));
        assert_eq!(canonical_statement(&a), canonical_statement(&b));
    }

    #[test]
    fn test_statement_framing_binds_the_role_field() {
        // a verifier statement frames with the verifier role: the role the
        // proof speaks from is a bound header field
        let prover = sample();
        let verifier = Builder::new(
            Role::Verifier,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment("framing tests")
        .with_freshness(&[0x42u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![0u8; 1])
        .try_build()
        .unwrap();
        assert_ne!(canonical_statement(&prover), canonical_statement(&verifier));
    }

    #[test]
    fn test_attrs_id_encoding_is_varuint() {
        // an attribute id emits the same bytes as the varuint of its code
        for id in sample().attributes.keys() {
            assert_eq!(
                Vec::from(*id),
                Vec::<u8>::from(multi_util::Varuint(id.code()))
            );
        }
    }
}
