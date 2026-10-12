// SPDX-License-Identifier: Apache-2.0

//! Canonical statement framings absorbed by the protocol transcript.
//!
//! The statement protocol binds two canonical byte forms to the transcript:
//! the canonical remainder encoding of the statement's attribute set, and
//! the canonical statement bytes. Both are defined here so every absorb
//! site — prover and verifier — produces identical bytes from the same
//! statement.
//!
//! The attribute remainder encoding is
//!
//! ```text
//! canonical_attributes(attrs) = b"wacc-pop-attrs-v1" || Varuint(num_attr)
//!                               || (attribute-id-u8 || Varbytes(value))*
//! ```
//!
//! Attributes serialize in ascending attribute-code order, the `BTreeMap`
//! iteration order of the statement's attribute set, which makes the
//! encoding canonical: two statements with the same attribute values
//! produce the same remainder bytes regardless of construction order. The
//! domain prefix separates proof-of-possession attributes from the
//! attribute streams of the signature objects inside the proof.
//!
//! The canonical statement bytes are the statement's canonical wire
//! encoding, the same bytes a container produces for itself. Absorbing them
//! binds every statement field the container carries, including the exact
//! attribute order, to the transcript.

use crate::Multiproof;
use multi_trait::EncodeInto;
use multi_util::Varbytes;

/// domain prefix of the canonical attributes remainder encoding
pub const ATTRS_FRAMING: &[u8] = b"wacc-pop-attrs-v1";

/// canonical remainder encoding of the statement's attribute set
///
/// Emits [`ATTRS_FRAMING`], the attribute count as a canonical varuint, then
/// every attribute as its id byte followed by the length-framed value, in
/// ascending attribute-code order.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_proof::{Builder, statement};
/// use multi_transcript::TranscriptMode;
///
/// let mp = Builder::new(Codec::EddsaMsig)
///     .with_proof_data(&[0x42u8; 32])
///     .with_proof_role(0)
///     .with_freshness(&[0u8; 32])
///     .with_scheme_suite("eddsa-msig-v1")
///     .with_transcript_mode(TranscriptMode::ACTIVE)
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
        // an attribute id emits the canonical varuint of its code
        v.extend_from_slice(&Vec::from(*id));
        v.extend_from_slice(&Varbytes::new(value.clone()).encode_into());
    }
    v
}

/// the canonical statement bytes absorbed by the transcript
///
/// The bytes are the statement's canonical wire encoding: the sigil, the
/// proof-system codec, the comment, and the attribute set in canonical
/// order. Two verifiers rebuilding the transcript from the same statement
/// absorb identical bytes.
#[must_use]
pub fn canonical_statement(mp: &Multiproof) -> Vec<u8> {
    let mut v = Vec::with_capacity(suggest_capacity(mp));
    v.extend_from_slice(&Vec::from(mp.clone()));
    v
}

/// capacity suggestion for the canonical statement bytes
///
/// The wire form is the sigil varuint, the proof-system codec varuint, the
/// length-framed comment, and the length-framed attribute set, so a capacity
/// of the attribute bytes plus a generous fixed prefix eliminates repeated
/// reallocation without any exactness claim.
fn suggest_capacity(mp: &Multiproof) -> usize {
    mp.attributes
        .values()
        .map(Vec::len)
        .sum::<usize>()
        .saturating_add(mp.comment.len())
        .saturating_add(64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use multi_codec::Codec;
    use multi_trait::TryDecodeFrom;
    use multi_transcript::TranscriptMode;
    use multi_util::{Varbytes, Varuint};

    fn sample() -> Multiproof {
        Builder::new(Codec::EddsaMsig)
            .with_comment("framing tests")
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_freshness(&[0u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap()
    }

    #[test]
    fn test_attrs_prefix_and_count() {
        let mp = sample();
        let bytes = canonical_attributes(&mp);
        assert!(bytes.starts_with(ATTRS_FRAMING));
        // the count varuint follows the prefix and counts five attributes
        let (count, rest) =
            Varuint::<usize>::try_decode_from(&bytes[ATTRS_FRAMING.len()..]).unwrap();
        assert_eq!(count.to_inner(), 5);
        // the remainder carries only the framed attribute pairs
        // a five-attribute count is a one-byte varuint
        let header = ATTRS_FRAMING.len() + 1;
        assert_eq!(rest, &bytes[header..]);
    }

    #[test]
    fn test_attrs_canonical_order() {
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
        assert_eq!(seen, [0x00, 0x01, 0x08, 0x09, 0x0B]);
    }

    #[test]
    fn test_attrs_construction_order_invariance() {
        // the same attribute values in a different construction order
        // produce the same remainder bytes
        let a = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_freshness(&[0u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let b = Builder::new(Codec::EddsaMsig)
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .with_scheme_suite("eddsa-msig-v1")
            .with_freshness(&[0u8; 32])
            .with_proof_role(0)
            .with_proof_data(&[0x42u8; 32])
            .try_build()
            .unwrap();
        assert_eq!(canonical_attributes(&a), canonical_attributes(&b));
    }

    #[test]
    fn test_canonical_statement_is_wire_form() {
        let mp = sample();
        let wire: Vec<u8> = mp.clone().into();
        assert_eq!(canonical_statement(&mp), wire);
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
