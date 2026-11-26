// SPDX-License-Identifier: Apache-2.0

//! Position-derived freshness for publication entries.
//!
//! The freshness attribute of a statement binds the proof to the entry's
//! committed position in the log it publishes into. `multi-proof` defines
//! the derivation; a caller supplies the values. The provenance-log
//! integration later binds the position fields to committed log data, and
//! until then nothing in this crate can substitute for a caller value: the
//! derivation reads [`PositionContext`], and the statement's freshness
//! attribute must equal the result.
//!
//! ## The derivation (version 3)
//!
//! The freshness digest of this derivation version is a blake3 digest over
//!
//! ```text
//! b"wacc-pop-freshness-v3"
//! || len(log_genesis_link) || log_genesis_link
//! || len(prev_link)        || prev_link
//! || Varuint(seqno)
//! || len(lipmaa_link)      || lipmaa_link
//! || Varuint(entry_version)
//! || Varuint(protocol_version)
//! || len(subject)          || subject
//! || len(log_vlad)         || log_vlad
//! || len(update_content)   || update_content
//! ```
//!
//! The `len(x) || x` framing is the canonical varuint length prefix of the
//! value, and every link hashes in its canonical multihash encoding. The
//! `wacc-pop-freshness-v3` domain changes only the domain octets and the
//! link encodings of the position inputs against the version-2 order of
//! the 0.3.0 release: the input order and the framing stay the version-2
//! order. The two appended inputs — the record's `log_vlad` bytes and the
//! record's `update_content` bytes — frame after the subject, and the
//! composing host derives both from the pending entry per the Provenance
//! Logs Specification — the log's VLAD canonical bytes and the proposal
//! content, the canonical encoding of the entry's `ops`, `locks`, and
//! `unlock` regions in the entry's binary layout order, with the proofs
//! map excluded — and the host owns their values: it supplies both from its
//! own composed record, and a script-supplied record whose values differ
//! rejects before any check runs. The `wacc-pop-freshness-v1` and
//! `wacc-pop-freshness-v2` domains of the earlier releases derive no
//! digest in this version.
//!
//! Every input is fixed before the proof exists, so the freshness exists before
//! the proof, is not prover-chosen, and moves when the entry moves to a
//! different position.
//!
//! The digest always computes through `multi-hash` with the `Blake3` codec:
//! recomputations in other implementations must reproduce the multihash
//! framing of the same input. The `fips` feature does not switch this
//! digest; the transcript sponge is what the feature moves.
//!
//! ## Genesis positions
//!
//! A genesis entry has no genesis link and no predecessor yet, and a
//! position that is not a lipmaa position carries no lipmaa link: callers
//! supply [`crate::role::null_link`] for those fields and the null link's
//! canonical encoding hashes. The provenance-log integration fixes the
//! exact values a committed log uses for these fields.

use crate::{AttrId, Error, Multiproof};
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_trait::EncodeInto;
use multi_util::{Varbytes, Varuint};

/// domain prefix of the freshness derivation
///
/// The domain is the `v3` prefix: it carries the version, and the link
/// encodings of the position inputs are canonical multihash encodings. The
/// `wacc-pop-freshness-v1` and `wacc-pop-freshness-v2` domains of the
/// earlier releases derive no digest in this version.
pub const FRESHNESS_DOMAIN: &[u8] = b"wacc-pop-freshness-v3";

/// freshness digest size in bytes
pub const FRESHNESS_LEN: usize = 32;

/// the caller-supplied position values a publication entry binds
///
/// Every field is fixed before the proof exists. The derivation reads the
/// struct as-is: no field has a default, and no field of the derivation is
/// ever blank. The record's `log_vlad` and `update_content` are host-owned
/// values: the composing host derives both from the pending entry and
/// supplies them from its own composed record, and a script-supplied
/// record whose values differ rejects before any check runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionContext {
    /// the canonical multihash of the genesis entry link of the log, or
    /// the null link for a genesis position
    pub log_genesis_link: Multihash,
    /// the canonical multihash of the entry's predecessor link
    pub prev_link: Multihash,
    /// the entry sequence number
    pub seqno: u64,
    /// the canonical multihash of the entry's lipmaa link, or the null
    /// link when the position is not a lipmaa position
    pub lipmaa_link: Multihash,
    /// the entry version
    pub entry_version: u64,
    /// the protocol version
    pub protocol_version: u64,
    /// the identity bytes of the log's subject
    pub subject: Vec<u8>,
    /// the canonical bytes of the log's VLAD identifier, host-owned
    ///
    /// The value is the log's VLAD canonical bytes the composing host
    /// derives from the pending entry; the caller supplies it through the
    /// record.
    pub log_vlad: Vec<u8>,
    /// the proposal content bytes of the pending entry, host-owned
    ///
    /// The value is the canonical encoding of the entry's `ops`, `locks`,
    /// and `unlock` regions in the entry's binary layout order, with the
    /// proofs map excluded; the caller supplies it through the record.
    pub update_content: Vec<u8>,
}

impl PositionContext {
    /// derive the position freshness digest
    ///
    /// # Errors
    ///
    /// Returns [`crate::MultiproofError::InvalidAttribute`] for a freshness
    /// attribute contract: the blake3 policy of `multi-hash` produces
    /// exactly [`FRESHNESS_LEN`] bytes, and a digest of any other length is
    /// a derivation failure, not a smaller digest to accept.
    pub fn derive_freshness(&self) -> Result<[u8; FRESHNESS_LEN], Error> {
        let framed = self.framed();
        let mut builder = multi_hash::Builder::new(Codec::Blake3)?;
        builder.update(&framed);
        // blake3 is an XOF in the multihash table: the freshness policy
        // fixes a 32-byte digest, so the output length is set explicitly
        builder.output_len(FRESHNESS_LEN);
        let digest = builder.try_build()?.as_ref().to_vec();
        let digest = <[u8; FRESHNESS_LEN]>::try_from(digest.as_slice()).map_err(|_| {
            Error::Multiproof(crate::MultiproofError::InvalidAttribute(
                AttrId::Freshness,
                "the derived freshness digest is not exactly 32 bytes",
            ))
        })?;
        Ok(digest)
    }

    /// the length-framed hash input of the derivation
    ///
    /// The seven position inputs keep their version-2 order — the links
    /// through their canonical multihash encodings — and the two appended
    /// inputs, the log VLAD and the proposal content, frame after the
    /// subject as the last two bytes of the input: no value introduces a
    /// separator, so the framing alone carries the field boundaries.
    fn framed(&self) -> Vec<u8> {
        let mut v =
            Vec::with_capacity(FRESHNESS_DOMAIN.len() + self.subject.len().saturating_add(200));
        v.extend_from_slice(FRESHNESS_DOMAIN);
        v.extend_from_slice(&Varbytes::new(Vec::from(&self.log_genesis_link)).encode_into());
        v.extend_from_slice(&Varbytes::new(Vec::from(&self.prev_link)).encode_into());
        v.extend_from_slice(&Vec::from(Varuint(self.seqno)));
        v.extend_from_slice(&Varbytes::new(Vec::from(&self.lipmaa_link)).encode_into());
        v.extend_from_slice(&Vec::from(Varuint(self.entry_version)));
        v.extend_from_slice(&Vec::from(Varuint(self.protocol_version)));
        v.extend_from_slice(&Varbytes::new(self.subject.clone()).encode_into());
        v.extend_from_slice(&Varbytes::new(self.log_vlad.clone()).encode_into());
        v.extend_from_slice(&Varbytes::new(self.update_content.clone()).encode_into());
        v
    }
}

/// derive the position freshness digest of a publication position
///
/// The free-function form of [`PositionContext::derive_freshness`].
///
/// # Errors
///
/// See [`PositionContext::derive_freshness`].
pub fn derive_freshness(ctx: &PositionContext) -> Result<[u8; FRESHNESS_LEN], Error> {
    ctx.derive_freshness()
}

/// check a statement's freshness attribute against a caller-supplied position
///
/// The statement must carry the freshness attribute, and its value must
/// equal the position-derived digest exactly: a statement that publishes
/// into a different position fails here, before any proof is examined.
///
/// # Errors
///
/// Returns [`crate::MultiproofError::MissingAttribute`] when the statement
/// carries no freshness attribute and
/// [`crate::MultiproofError::FreshnessMismatch`] when the attribute value
/// differs from the derived digest.
pub fn check_freshness(mp: &Multiproof, ctx: &PositionContext) -> Result<(), Error> {
    let derived = ctx.derive_freshness()?;
    let attribute = mp
        .attributes
        .get(&AttrId::Freshness)
        .ok_or(crate::MultiproofError::MissingAttribute(AttrId::Freshness))?;
    if attribute.as_slice() != derived.as_slice() {
        return Err(crate::MultiproofError::FreshnessMismatch.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use crate::role::null_link;
    use crate::role::{Family, Purpose, Role};
    use multi_sponge::SpongeMode;

    /// a fixed context with two real links, two null links, a subject, and
    /// the host-owned appended inputs
    fn ctx() -> PositionContext {
        PositionContext {
            log_genesis_link: fixed_multihash(b"genesis entry"),
            prev_link: fixed_multihash(b"previous entry"),
            seqno: 42,
            lipmaa_link: null_link(),
            entry_version: 1,
            protocol_version: 2,
            subject: b"subject-of-the-log".to_vec(),
            log_vlad: b"freshness-unit log vlad".to_vec(),
            update_content: b"freshness-unit proposal content".to_vec(),
        }
    }

    /// a sha2-256 multihash over fixed bytes
    fn fixed_multihash(data: &[u8]) -> Multihash {
        let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
        builder.update(data);
        builder.try_build().unwrap()
    }

    fn sample_statement() -> Multiproof {
        Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_freshness(&ctx().derive_freshness().unwrap())
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_payload(vec![0u8; 1])
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_derive_deterministic() {
        let ctx = ctx();
        let a = derive_freshness(&ctx).unwrap();
        let b = ctx.derive_freshness().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), FRESHNESS_LEN);
    }

    #[test]
    fn test_position_change_diverges() {
        // each position field moves the digest
        let base = ctx();
        let mut changed = base.clone();
        changed.seqno += 1;
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.entry_version = 0;
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.protocol_version = 0;
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.subject = b"another-subject".to_vec();
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.lipmaa_link = changed.prev_link.clone();
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.prev_link = fixed_multihash(b"another previous entry");
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.log_genesis_link = fixed_multihash(b"another genesis entry");
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        // the two appended inputs move the digest on their own
        let mut changed = base.clone();
        changed.log_vlad = b"another log vlad".to_vec();
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
        let mut changed = base.clone();
        changed.update_content = b"another proposal content".to_vec();
        assert_ne!(
            derive_freshness(&base).unwrap(),
            derive_freshness(&changed).unwrap()
        );
    }

    #[test]
    fn test_null_link_positions_derive() {
        // a genesis position hashes the null link for its genesis field and
        // a position off the lipmaa chain hashes it for its lipmaa field
        let mut genesis = ctx();
        genesis.log_genesis_link = null_link();
        genesis.prev_link = null_link();
        genesis.lipmaa_link = null_link();
        genesis.seqno = 1;
        assert_eq!(derive_freshness(&genesis).unwrap().len(), FRESHNESS_LEN);
    }

    #[test]
    fn test_check_freshness() {
        let mp = sample_statement();
        check_freshness(&mp, &ctx()).unwrap();
        // a mismatched position reports the named error
        let mut changed = ctx();
        changed.seqno += 1;
        let err = check_freshness(&mp, &changed).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(crate::MultiproofError::FreshnessMismatch)
        ));
        assert_eq!(err.kind(), "Multiproof");
    }
}
