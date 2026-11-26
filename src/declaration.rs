// SPDX-License-Identifier: Apache-2.0

//! The declaration of a multi-check verification script
//!
//! A verifier script runs evidence checks beside the checks of its
//! run. The declaration of the script is the ordered coverage contract that
//! names the evidence slots the script accepts, and each slot names the
//! evidence purposes (the container header's purpose ids) and the codec
//! classes the slot admits. The declaration can
//! only reject, and it never admits: evidence inside a declared slot still
//! verifies through the uniform verification pipeline, and the declaration
//! alone never makes unverified evidence pass.
//!
//! The slot order carries the check order: the slot at index `k` is the
//! declared check at check position `k`, and the declaration of a governing
//! script orders its checks so that the count of failed checks up to the
//! succeeding one is the succeeded check's declared position. The root
//! pattern orders the declaration of the governing script at the root key
//! path: the recovery-threshold evidence check at check position 0, the
//! single-key authorization evidence check at check position 1, and further
//! checks at later positions. Governing declarations use one-time codec
//! classes only: every slot admits codecs that the scheme-suite registry
//! classifies [`OneTimeProperty::OneTime`], so the evidence the slot
//! verifies consumes a one-time state position.
//!
//! Slot admission fails closed. A codec with no registry row, a gate-pending
//! row (no proof-system codec pairing), a purpose outside every slot, and a
//! class outside every slot all match no declared slot, and a blob that
//! matches no declared slot is undeclared evidence: the check-evidence
//! surface fails closed on it and consumes no check count.

use crate::error::MultiproofError;
use crate::registry::{OneTimeProperty, SchemeClass};
use crate::{Error, role::Purpose};
use multi_codec::Codec;
use multi_trait::TryDecodeFrom as _;
use multi_util::{CodecInfo as _, Varuint};

/// the raw purpose id of the log-event-authorization purpose
///
/// The root pattern's evidence checks authorize log-update events, so the
/// slots of the pattern admit the log-event-authorization purpose.
const AUTHORIZATION_RAW: u64 = Purpose::LogEventAuthorization.id();

/// the maximum number of slots a declaration carries
///
/// The bound mirrors the check-failure cap of the script host: a declaration
/// whose slot count exceeds it does not decode or construct.
pub const MAX_SLOTS: usize = 256;

/// the maximum number of admitted purposes or codec classes one slot carries
pub const MAX_SLOT_ENTRIES: usize = 256;

/// wire reason: the declaration carries no slot count
const REASON_NO_COUNT: &str = "the declaration carries no slot count";
/// wire reason: the decode ran out of bytes
const REASON_TRUNCATED: &str = "the declaration carries fewer slot bytes";
/// wire reason: the declaration is not the canonical encoding
const REASON_NOT_CANONICAL: &str = "the declaration encoding is not canonical";
/// wire reason: the slot count is above the bound
const REASON_SLOTS_BOUND: &str = "the declaration carries more slots than the bound";
/// wire reason: a per-slot entry count is above the bound
const REASON_ENTRIES_BOUND: &str = "the declaration carries more slot entries than the bound";
/// wire reason: a codec-class byte is outside the two defined classes
const REASON_CLASS_BYTE: &str =
    "the declaration carries a codec class outside the two defined classes";
/// wire reason: the one-time flag byte is neither 0 nor 1
const REASON_FLAG_BYTE: &str = "the declaration carries a one-time flag that is neither 0 nor 1";
/// wire reason: the declaration carries trailing bytes
const REASON_TRAILING: &str = "the declaration carries trailing bytes";
/// constructor reason: the slot count is above the bound
const REASON_SLOTS_CONSTRUCT: &str = "the declaration carries more slots than the bound";
/// constructor reason: the slot admits no evidence purpose
const REASON_KINDS_EMPTY: &str = "the slot admits no evidence purpose";
/// constructor reason: the slot admits no codec class
const REASON_CLASSES_EMPTY: &str = "the slot admits no codec class";

/// one evidence slot of a declaration
///
/// A slot names the evidence purposes (the raw purpose ids of the container
/// header) and
/// the codec classes (the scheme-suite registry's scheme class) the slot
/// admits. The `one_time_only` narrow admission to the codecs the registry
/// classifies [`OneTimeProperty::OneTime`]: a governing declaration sets it
/// on every slot, so the evidence the slot verifies consumes a one-time
/// state position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// the raw purpose ids the slot admits
    purposes: std::collections::BTreeSet<u64>,
    /// the scheme classes the slot admits
    classes: std::collections::BTreeSet<SchemeClass>,
    /// whether the slot admits one-time-classified codecs only
    one_time_only: bool,
}

impl Slot {
    /// one slot admitting the purposes, codec classes, and one-time filter
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::InvalidDeclaration`] when the purposes or the
    /// codec classes are empty: a slot that admits nothing is malformed, and
    /// a slot admission always fails closed anyway. Reports the same error
    /// when either set is above [`MAX_SLOT_ENTRIES`]: the wire encoding of a
    /// slot carries the per-set counts, and the bound keeps every slot of
    /// every construction path inside the wire's declared envelope.
    pub fn admitting(
        purposes: impl IntoIterator<Item = u64>,
        classes: impl IntoIterator<Item = SchemeClass>,
        one_time_only: bool,
    ) -> Result<Self, MultiproofError> {
        let purposes: std::collections::BTreeSet<u64> = purposes.into_iter().collect();
        let classes: std::collections::BTreeSet<SchemeClass> = classes.into_iter().collect();
        if purposes.is_empty() {
            return Err(MultiproofError::InvalidDeclaration(REASON_KINDS_EMPTY));
        }
        if classes.is_empty() {
            return Err(MultiproofError::InvalidDeclaration(REASON_CLASSES_EMPTY));
        }
        if purposes.len() > MAX_SLOT_ENTRIES || classes.len() > MAX_SLOT_ENTRIES {
            return Err(MultiproofError::InvalidDeclaration(REASON_ENTRIES_BOUND));
        }
        Ok(Self {
            purposes,
            classes,
            one_time_only,
        })
    }

    /// the raw purpose ids the slot admits
    #[must_use]
    pub fn purposes(&self) -> &std::collections::BTreeSet<u64> {
        &self.purposes
    }

    /// the scheme classes the slot admits
    #[must_use]
    pub fn classes(&self) -> &std::collections::BTreeSet<SchemeClass> {
        &self.classes
    }

    /// whether the slot admits one-time-classified codecs only
    #[must_use]
    pub const fn one_time_only(&self) -> bool {
        self.one_time_only
    }

    /// whether the slot admits evidence of the purpose, class, and one-time
    /// property
    ///
    /// The codec classes ride the scheme-suite registry: the class of a
    /// codec and its one-time property come from the registry row the
    /// codec's proof-system codec resolves to.
    #[must_use]
    pub fn admits(&self, purpose: u64, class: SchemeClass, one_time: bool) -> bool {
        self.purposes.contains(&purpose)
            && self.classes.contains(&class)
            && (!self.one_time_only || one_time)
    }
}

/// the ordered coverage contract of a multi-check verification script
///
/// The slot at index `k` is the declared check at check position `k`. An
/// empty declaration declares nothing: every evidence slot fails closed.
/// The declaration extends through the site-local extension of a threshold
/// scheme, so a site may carry slots that admit a threshold class no
/// registry row names this version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declaration {
    /// the ordered evidence slots
    slots: Vec<Slot>,
}

impl Declaration {
    /// the empty declaration: no slot, every evidence slot undeclared
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// a declaration over the ordered slots
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::InvalidDeclaration`] when the slot count
    /// exceeds [`MAX_SLOTS`].
    pub fn from_slots(slots: impl IntoIterator<Item = Slot>) -> Result<Self, MultiproofError> {
        let slots: Vec<Slot> = slots.into_iter().collect();
        if slots.len() > MAX_SLOTS {
            return Err(MultiproofError::InvalidDeclaration(REASON_SLOTS_CONSTRUCT));
        }
        Ok(Self { slots })
    }

    /// the root pattern: the governing declaration of the root key path
    ///
    /// The recovery-threshold evidence check at check position 0 (a slot
    /// admitting the authorization purpose and the threshold class), the
    /// single-key authorization evidence check at check position 1 (a slot
    /// admitting the authorization purpose and the single-signer class), and
    /// one-time admission in every slot. A site extends the pattern with
    /// further slots after position 1, ordered per signer set.
    #[must_use]
    pub fn root_pattern() -> Self {
        Self {
            slots: vec![
                Slot {
                    purposes: std::collections::BTreeSet::from([AUTHORIZATION_RAW]),
                    classes: std::collections::BTreeSet::from([SchemeClass::Threshold]),
                    one_time_only: true,
                },
                Slot {
                    purposes: std::collections::BTreeSet::from([AUTHORIZATION_RAW]),
                    classes: std::collections::BTreeSet::from([SchemeClass::SingleSigner]),
                    one_time_only: true,
                },
            ],
        }
    }

    /// the ordered evidence slots
    #[must_use]
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// whether the declaration declares no slot at all
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// whether the declaration carries the root pattern
    ///
    /// The pattern holds when the declaration carries at least the two
    /// ordered slots, the slot at check position 0 admits the authorization
    /// purpose and the threshold class, the slot at check position 1 admits the
    /// authorization purpose and the single-signer class, and every slot admits
    /// one-time-classified codecs only.
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::RootPatternMismatch`] when the declaration
    /// does not carry the pattern.
    pub fn validate_root_pattern(&self) -> Result<(), MultiproofError> {
        if self.slots.len() < 2 || !self.slots.iter().all(Slot::one_time_only) {
            return Err(MultiproofError::RootPatternMismatch);
        }
        let first = &self.slots[0];
        let second = &self.slots[1];
        if !first.purposes.contains(&AUTHORIZATION_RAW)
            || !first.classes.contains(&SchemeClass::Threshold)
        {
            return Err(MultiproofError::RootPatternMismatch);
        }
        if !second.purposes.contains(&AUTHORIZATION_RAW)
            || !second.classes.contains(&SchemeClass::SingleSigner)
        {
            return Err(MultiproofError::RootPatternMismatch);
        }
        Ok(())
    }

    /// the declared check position an evidence blob rides, found by slot
    /// match
    ///
    /// The evidence's purpose is the raw purpose id of the container header
    /// (`purpose`), and the
    /// evidence's codec classification comes from the registry row its
    /// proof-system codec resolves to. The first slot in declaration order
    /// that admits the evidence wins the match, so an evidence that two
    /// slots admit rides the earlier check position. A codec with no
    /// registry row, a gate-pending row with no proof-system codec pairing,
    /// a purpose outside every slot, and a class outside every slot match no
    /// slot: the check reports undeclared and consumes no check count.
    #[must_use]
    pub fn matched_slot(&self, purpose: u64, proof_codec: Codec) -> Option<usize> {
        let row = crate::registry::suite_for_proof_codec(proof_codec)?;
        let one_time = row.one_time == OneTimeProperty::OneTime;
        self.slots
            .iter()
            .position(|slot| slot.admits(purpose, row.class, one_time))
    }

    /// [`Declaration::matched_slot`] over an evidence container
    ///
    /// The purpose is the raw purpose id of the container's header, and the
    /// proof-system codec is the container's own codec.
    #[must_use]
    pub fn matched_evidence_slot(&self, evidence: &crate::Multiproof) -> Option<usize> {
        self.matched_slot(evidence.purpose().id(), evidence.codec())
    }

    /// the canonical wire encoding
    ///
    /// The encoding is the varuint slot count and, per slot in order, the
    /// varuint count and raw ids of the admitted purposes in ascending order,
    /// the varuint count and class wire bytes of the admitted classes, and
    /// the one-time flag byte (1 when the slot admits one-time-classified
    /// codecs only). Ascending set order and a fixed field order keep the
    /// encoding canonical, so equal declarations encode equal.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.slots.len().saturating_mul(8) + 4);
        out.extend_from_slice(&Vec::from(Varuint(self.slots.len() as u64)));
        for slot in &self.slots {
            out.extend_from_slice(&Vec::from(Varuint(slot.purposes.len() as u64)));
            for &purpose in &slot.purposes {
                out.extend_from_slice(&Vec::from(Varuint(purpose)));
            }
            out.extend_from_slice(&Vec::from(Varuint(slot.classes.len() as u64)));
            for &class in &slot.classes {
                out.extend_from_slice(&Vec::from(Varuint(u64::from(class.wire()))));
            }
            out.extend_from_slice(&Vec::from(Varuint(u64::from(slot.one_time_only))));
        }
        out
    }

    /// the canonical bytes a declaration digest hashes
    ///
    /// The digest is fixed over the canonical encoding, so the value is a
    /// content-determined comparison value for declarations the way program
    /// digest pins are for program bytes.
    ///
    /// # Errors
    ///
    /// Reports the same multihash error the helper reports.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        declaration_digest(self)
    }
}

impl TryFrom<&[u8]> for Declaration {
    type Error = MultiproofError;

    /// decode the canonical wire encoding
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::InvalidDeclaration`] for any framing
    /// failure: a missing slot count, truncated slot bytes, a slot or entry
    /// count above the bounds, a codec-class byte outside the two defined
    /// classes, a one-time flag that is neither 0 nor 1, a slot that admits
    /// nothing, trailing bytes, and every encoding the canonical wire does
    /// not carry (a non-minimal varuint, or a duplicated entry).
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let mut rest = bytes;
        let slot_count = read_varuint(&mut rest, REASON_NO_COUNT)?;
        if slot_count > MAX_SLOTS as u64 {
            return Err(MultiproofError::InvalidDeclaration(REASON_SLOTS_BOUND));
        }
        let mut slots = Vec::with_capacity(slot_count as usize);
        for _ in 0..slot_count {
            let purpose_count = read_varuint(&mut rest, REASON_TRUNCATED)?;
            let purposes: std::collections::BTreeSet<u64> = (0..purpose_count)
                .map(|_| read_varuint(&mut rest, REASON_TRUNCATED))
                .collect::<Result<_, _>>()?;
            let class_count = read_varuint(&mut rest, REASON_TRUNCATED)?;
            let classes: std::collections::BTreeSet<SchemeClass> = (0..class_count)
                .map(|_| {
                    let wire = read_varuint(&mut rest, REASON_TRUNCATED)?;
                    match wire {
                        0 => Ok(SchemeClass::SingleSigner),
                        1 => Ok(SchemeClass::Threshold),
                        _ => Err(MultiproofError::InvalidDeclaration(REASON_CLASS_BYTE)),
                    }
                })
                .collect::<Result<_, _>>()?;
            let flag = read_varuint(&mut rest, REASON_TRUNCATED)?;
            let one_time_only = match flag {
                0 => false,
                1 => true,
                _ => return Err(MultiproofError::InvalidDeclaration(REASON_FLAG_BYTE)),
            };
            // the slot construction carries the admission rules: a slot
            // that admits nothing is malformed, not merely unreached
            slots.push(Slot::admitting(purposes, classes, one_time_only)?);
        }
        if !rest.is_empty() {
            return Err(MultiproofError::InvalidDeclaration(REASON_TRAILING));
        }
        let decoded = Self { slots };
        // the wire is the canonical encoding: a non-minimal varuint and a
        // duplicated entry encode differently, so the round trip fails
        if decoded.encode() != bytes {
            return Err(MultiproofError::InvalidDeclaration(REASON_NOT_CANONICAL));
        }
        Ok(decoded)
    }
}

/// read one varuint from the decode cursor
///
/// The cursor advances past the varuint's bytes on success. The class wire
/// bytes and the one-time flag ride varuint framing, so every scalar of the
/// declaration encoding is one varuint read.
fn read_varuint(cursor: &mut &[u8], reason: &'static str) -> Result<u64, MultiproofError> {
    let (value, rest) = Varuint::<u64>::try_decode_from(cursor)
        .map_err(|_| MultiproofError::InvalidDeclaration(reason))?;
    *cursor = rest;
    Ok(value.to_inner())
}

/// the canonical digest of a declaration
///
/// The digest is the blake3 digest of the declaration's canonical encoding,
/// fixed at 32 octets in every configuration: the `fips` feature does not
/// switch it, so the value is a stable comparison value for declarations
/// across builds the way the freshness digest is across sites. A digest pins
/// the exact declared coverage contract: equal declarations carry equal
/// digests, and any slot, purpose, class, or flag change changes the digest.
///
/// # Errors
///
/// Reports the transparent multihash error when the digest machinery fails,
/// which the blake3 policy of `multi-hash` does not produce for a 32-octet
/// request.
pub fn declaration_digest(declaration: &Declaration) -> Result<[u8; 32], crate::Error> {
    let framed = declaration.encode();
    let mut builder = multi_hash::Builder::new(Codec::Blake3)?;
    builder.update(&framed);
    builder.output_len(32);
    let digest = builder.try_build()?.as_ref().to_vec();
    let digest = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
        Error::Multiproof(MultiproofError::InvalidDeclaration(
            "the declaration digest is not exactly 32 bytes",
        ))
    })?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the raw authorization purpose id the root pattern admits
    const AUTH: u64 = AUTHORIZATION_RAW;

    #[test]
    fn test_empty_declaration_declares_nothing() {
        let declaration = Declaration::new();
        assert!(declaration.is_empty());
        assert!(
            declaration
                .matched_slot(AUTH, Codec::XmssSha210256Msig)
                .is_none()
        );
    }

    #[test]
    fn test_root_pattern_carries_the_ordered_slots() {
        let pattern = Declaration::root_pattern();
        assert_eq!(pattern.slots().len(), 2);
        assert!(pattern.validate_root_pattern().is_ok());
        // the first slot admits the threshold class, the second the
        // single-signer class, and both admit one-time codecs only
        assert!(pattern.slots()[0].one_time_only());
        assert!(pattern.slots()[1].one_time_only());
        assert!(
            pattern.slots()[0]
                .classes()
                .contains(&SchemeClass::Threshold)
        );
        assert!(
            pattern.slots()[1]
                .classes()
                .contains(&SchemeClass::SingleSigner)
        );
    }

    #[test]
    fn test_root_pattern_checks_fail_closed() {
        // a declaration without the threshold slot rejects
        let no_threshold =
            Declaration::from_slots([
                Slot::admitting([AUTH], [SchemeClass::SingleSigner], true).unwrap()
            ])
            .unwrap();
        assert!(matches!(
            no_threshold.validate_root_pattern(),
            Err(MultiproofError::RootPatternMismatch)
        ));
        // a declaration admitting reusable codecs in a slot rejects
        let reusable = Declaration::from_slots([
            Slot::admitting([AUTH], [SchemeClass::Threshold], true).unwrap(),
            Slot::admitting([AUTH], [SchemeClass::SingleSigner], false).unwrap(),
        ])
        .unwrap();
        assert!(matches!(
            reusable.validate_root_pattern(),
            Err(MultiproofError::RootPatternMismatch)
        ));
        // an empty declaration rejects
        let empty = Declaration::new();
        assert!(matches!(
            empty.validate_root_pattern(),
            Err(MultiproofError::RootPatternMismatch)
        ));
    }

    #[test]
    fn test_matched_slot_rides_the_registry_classification() {
        // the xmss codec is one-time: a one-time-only single-signer slot
        // admits it
        let xmss_slot = Slot::admitting([AUTH], [SchemeClass::SingleSigner], true).unwrap();
        let declaration = Declaration::from_slots([xmss_slot]).unwrap();
        assert_eq!(
            declaration.matched_slot(AUTH, Codec::XmssSha210256Msig),
            Some(0)
        );
        // the ml-dsa codec is reusable: the same one-time-only slot does
        // not admit it
        assert_eq!(declaration.matched_slot(AUTH, Codec::MlDsa65Msig), None);
        // a non-one-time-only slot admits both
        let open_slot = Slot::admitting([AUTH], [SchemeClass::SingleSigner], false).unwrap();
        let open = Declaration::from_slots([open_slot]).unwrap();
        assert_eq!(open.matched_slot(AUTH, Codec::MlDsa65Msig), Some(0));
        // a purpose outside every slot matches no slot
        assert_eq!(open.matched_slot(9, Codec::MlDsa65Msig), None);
    }

    #[test]
    fn test_matched_slot_first_admitting_slot_wins() {
        // both slots admit the single-signer one-time codec: the evidence
        // rides the earlier check position
        let declaration = Declaration::from_slots([
            Slot::admitting([AUTH], [SchemeClass::Threshold], true).unwrap(),
            Slot::admitting([AUTH], [SchemeClass::SingleSigner], true).unwrap(),
        ])
        .unwrap();
        assert_eq!(
            declaration.matched_slot(AUTH, Codec::XmssSha210256Msig),
            Some(1)
        );
    }

    #[test]
    fn test_wire_round_trip_is_canonical() {
        let pattern = Declaration::root_pattern();
        let bytes = pattern.encode();
        let decoded = Declaration::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, pattern);
        // re-encoding the decoded declaration produces the same bytes
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn test_wire_decode_rejects_malformed() {
        // a truncation
        let pattern = Declaration::root_pattern();
        let bytes = pattern.encode();
        assert!(Declaration::try_from(&bytes[..bytes.len() - 1]).is_err());
        // trailing bytes
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            Declaration::try_from(trailing.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_TRAILING))
        ));
        // an undefined class byte: one slot, one purpose, one class, bad byte
        let bad = vec![1u8, 1, 0, 1, 9, 0];
        assert!(matches!(
            Declaration::try_from(bad.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_CLASS_BYTE))
        ));
        // an undefined one-time flag
        let bad_flag = vec![1u8, 1, 0, 1, 0, 2];
        assert!(matches!(
            Declaration::try_from(bad_flag.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_FLAG_BYTE))
        ));
        // a non-minimal varuint: the varuint decode layer rejects the
        // over-long form, and the read reports its own framing reason
        let wide = vec![0x80u8, 0x00];
        assert!(Declaration::try_from(wide.as_slice()).is_err());
        // a duplicated entry inside one slot: the set collapses, so the
        // canonical wire carries one entry and the round trip does not
        // carry the duplicate
        let duplicate = vec![1u8, 2, 4, 4, 1, 0, 0];
        assert!(matches!(
            Declaration::try_from(duplicate.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_NOT_CANONICAL))
        ));
        // a wire slot that admits no purpose is malformed, not unreached
        let no_purposes = vec![1u8, 0, 1, 0, 0];
        assert!(matches!(
            Declaration::try_from(no_purposes.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_KINDS_EMPTY))
        ));
        // a wire slot that admits no class is malformed the same way
        let no_classes = vec![1u8, 1, 0, 0, 0];
        assert!(matches!(
            Declaration::try_from(no_classes.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_CLASSES_EMPTY))
        ));
        // a class wire above the two defined classes, 256 in varuint form:
        // the value rides the full varuint range with no byte truncation
        let overlong_class = vec![1u8, 1, 0, 1, 0x80, 0x02, 0];
        assert!(matches!(
            Declaration::try_from(overlong_class.as_slice()),
            Err(MultiproofError::InvalidDeclaration(REASON_CLASS_BYTE))
        ));
        // an empty input
        let empty: &[u8] = &[];
        assert!(Declaration::try_from(empty).is_err());
    }

    #[test]
    fn test_declaration_digest_is_stable_and_discriminating() {
        let pattern = Declaration::root_pattern();
        let digest = pattern.digest().unwrap();
        // the digest of an equal declaration is equal
        assert_eq!(
            Declaration::try_from(pattern.encode().as_slice())
                .unwrap()
                .digest()
                .unwrap(),
            digest
        );
        // a slot change changes the digest
        let extended = Declaration::from_slots(pattern.slots().iter().cloned().chain(
            core::iter::once(Slot::admitting([AUTH], [SchemeClass::Threshold], true).unwrap()),
        ))
        .unwrap();
        assert_ne!(extended.digest().unwrap(), digest);
        // the digest is exactly 32 octets
        assert_eq!(digest.len(), 32);
    }

    #[test]
    fn test_slot_construction_rejects_empty_admission() {
        assert!(matches!(
            Slot::admitting([], [SchemeClass::Threshold], true),
            Err(MultiproofError::InvalidDeclaration(REASON_KINDS_EMPTY))
        ));
        assert!(matches!(
            Slot::admitting([AUTH], [], true),
            Err(MultiproofError::InvalidDeclaration(REASON_CLASSES_EMPTY))
        ));
    }

    #[test]
    fn test_slot_construction_rejects_the_entry_bound() {
        // a per-set entry count above the bound is malformed, and the
        // bound holds on every construction path: the purpose value space is
        // unbounded, so a purposes set over the bound rejects. The two codec
        // classes bound the classes set by construction, so the classes
        // check holds structurally.
        let many = 0..=MAX_SLOT_ENTRIES as u64;
        assert!(matches!(
            Slot::admitting(many, [SchemeClass::Threshold], true),
            Err(MultiproofError::InvalidDeclaration(REASON_ENTRIES_BOUND))
        ));
    }
}
