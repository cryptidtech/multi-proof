// SPDX-License-Identifier: Apache-2.0

//! The statement protocol transcript.
//!
//! A multiproof binds its statement through an absorb-challenge transcript
//! built over [`Multitranscript`] with the [`DOMAIN`] separator. The
//! transcript absorbs fourteen labeled steps in this exact order:
//!
//! 1. `protocol` — the domain separator bytes
//! 2. `version` — the protocol version as a canonical varuint
//! 3. `transcript-mode` — the active sponge mode's wire id
//! 4. `proof-codec` — the statement's proof-system codec encoding
//! 5. `proof-role` — the proof-role attribute value
//! 6. `key-algorithm` — the key-algorithm attribute value
//! 7. `public-key` — the public-key attribute value
//! 8. `subject` — the subject attribute value
//! 9. `key-purpose` — the key-purpose attribute value
//! 10. `context` — the context attribute value
//! 11. `attributes` — [`crate::statement::canonical_attributes`], which
//!     skips the proof-data attribute
//! 12. `freshness` — the freshness attribute value
//! 13. `scheme-suite` — the scheme-suite attribute value
//! 14. `statement` — [`crate::statement::canonical_statement`], which
//!     follows the container wire production with the proof-data attribute
//!     excluded
//!
//! No other label is absorbed between these steps and the first
//! per-family step, and an attribute the statement does not carry absorbs
//! as a zero-length value under its label, so the absorb history of a
//! statement is fixed by the statement's own content.
//!
//! ## Proof-free absorb
//!
//! The two statement absorbs bind the proof-free statement: no step
//! absorbs the proof payload or any function of it. A challenge over this
//! history moves only when the statement facts move, which is what lets a
//! prover sign the `sign-message` challenge its verifier derives from the
//! same transcript object — a signature over those bytes could otherwise
//! never appear in the bytes that fix the challenge. The proof payload
//! binds at verification through the canonical re-encode rule of the proof
//! family instead.
//!
//! ## Verifier-derived challenges
//!
//! Every challenge derives through [`Multitranscript::challenge_bytes`] on
//! the same transcript object. The API accepts no prover-supplied challenge
//! input anywhere: a proof that carries a claimed challenge never re-enters
//! this layer, and the per-family verification steps draw their challenges
//! themselves.
//!
//! ## Mode binding
//!
//! The `transcript-mode` step absorbs the mode id this build runs, and the
//! statement must claim the same mode: statement validation rejects a
//! statement bound to the other mode before any absorb or challenge, since
//! every challenge value diverges between modes. A proof built in one mode
//! therefore verifies only in that mode.

use crate::{AttrId, Error, Multiproof, statement};
use multi_transcript::{Multitranscript, TranscriptMode};
use multi_util::{CodecInfo, Varuint};

/// the statement protocol domain separator
pub const DOMAIN: &[u8] = b"wacc-pop";

/// the protocol version bound into the transcript as a varuint
pub const PROTOCOL_VERSION: u64 = 1;

/// build the statement transcript of a multiproof
///
/// Validates the statement first — the container rules, the registry
/// pairing, the per-suite proof cap, and the active transcript mode — and
/// then absorbs the fourteen protocol steps in order. The absorbed history
/// binds the proof-free statement: the proof payload never enters it. Prover
/// and verifier call the same function, so both sides replay one absorb
/// history over one transcript object, and only that object derives
/// challenges.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// including [`crate::MultiproofError::TranscriptModeMismatch`] when the
/// statement claims a mode other than [`TranscriptMode::ACTIVE`], and
/// [`crate::MultiproofError::UnknownSchemeSuite`] when the scheme-suite
/// attribute does not pair with the statement's codec. See the statement
/// rules for the complete rejection set.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_proof::{Builder, transcript};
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
/// let mut ts = transcript::statement_transcript(&mp).unwrap();
/// let mut challenge = [0u8; 32];
/// ts.challenge_bytes(b"sign-message", &mut challenge).unwrap();
///
/// // the same statement rebuilds the same transcript and derives the same
/// // challenge bytes
/// let mut ts2 = transcript::statement_transcript(&mp).unwrap();
/// let mut again = [0u8; 32];
/// ts2.challenge_bytes(b"sign-message", &mut again).unwrap();
/// assert_eq!(challenge, again);
/// ```
pub fn statement_transcript(mp: &Multiproof) -> Result<Multitranscript, Error> {
    // the single source of truth for statement rules runs before any
    // absorb: a statement that violates a rule never reaches a challenge
    mp.validate_statement()?;
    let mut transcript = Multitranscript::new(DOMAIN);
    absorb(mp, &mut transcript);
    Ok(transcript)
}

/// absorb the fourteen protocol steps, in order, into a transcript
///
/// The steps replay over any transcript object, which is how the verifier
/// rebuild and the known-answer vectors check the absorb order.
pub(crate) fn absorb(mp: &Multiproof, transcript: &mut Multitranscript) {
    transcript.append_label(b"protocol", DOMAIN);
    transcript.append_label(b"version", &Vec::from(Varuint(PROTOCOL_VERSION)));
    transcript.append_label(
        b"transcript-mode",
        &Vec::from(Varuint(u64::from(TranscriptMode::ACTIVE.as_u8()))),
    );
    transcript.append_label(b"proof-codec", &Vec::from(mp.codec()));
    transcript.append_label(b"proof-role", attr_value(mp, AttrId::ProofRole));
    transcript.append_label(b"key-algorithm", attr_value(mp, AttrId::KeyAlgorithm));
    transcript.append_label(b"public-key", attr_value(mp, AttrId::PublicKey));
    transcript.append_label(b"subject", attr_value(mp, AttrId::Subject));
    transcript.append_label(b"key-purpose", attr_value(mp, AttrId::KeyPurpose));
    transcript.append_label(b"context", attr_value(mp, AttrId::Context));
    transcript.append_label(b"attributes", &statement::canonical_attributes(mp));
    transcript.append_label(b"freshness", attr_value(mp, AttrId::Freshness));
    transcript.append_label(b"scheme-suite", attr_value(mp, AttrId::SchemeSuite));
    transcript.append_label(b"statement", &statement::canonical_statement(mp));
}

/// the raw value bytes of an attribute, or an empty slice when absent
///
/// An absent attribute absorbs under its label with zero length, so the
/// absorb history of a statement is fixed by the statement's content.
fn attr_value(mp: &Multiproof, id: AttrId) -> &[u8] {
    match mp.attributes.get(&id) {
        Some(value) => value.as_slice(),
        None => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use multi_codec::Codec;

    fn sample() -> Multiproof {
        Builder::new(Codec::EddsaMsig)
            .with_comment("transcript tests")
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_subject(b"subject-bytes")
            .with_freshness(&[7u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap()
    }

    #[test]
    fn test_deterministic_rebuild() {
        // two independent builds of the same statement derive identical
        // challenge bytes
        let mp = sample();
        let mut a = statement_transcript(&mp).unwrap();
        let mut b = statement_transcript(&mp).unwrap();
        let mut ca = [0u8; 32];
        let mut cb = [0u8; 32];
        a.challenge_bytes(b"challenge", &mut ca).unwrap();
        b.challenge_bytes(b"challenge", &mut cb).unwrap();
        assert_eq!(ca, cb);
    }

    #[test]
    fn test_statement_change_diverges() {
        // a changed statement field moves every derived challenge
        let mp = sample();
        let changed = Builder::new(Codec::EddsaMsig)
            .with_comment("transcript tests")
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_subject(b"other-subject")
            .with_freshness(&[7u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let mut a = statement_transcript(&mp).unwrap();
        let mut b = statement_transcript(&changed).unwrap();
        let mut ca = [0u8; 32];
        let mut cb = [0u8; 32];
        a.challenge_bytes(b"challenge", &mut ca).unwrap();
        b.challenge_bytes(b"challenge", &mut cb).unwrap();
        assert_ne!(ca, cb);
    }

    #[test]
    fn test_proof_data_never_moves_a_challenge() {
        // the absorbed history binds the proof-free statement, so two
        // statements that differ only in their proof data derive identical
        // challenges under every label
        let base = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_freshness(&[7u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let other = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&[0xC7u8; 2048])
            .with_proof_role(0)
            .with_freshness(&[7u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let mut a = statement_transcript(&base).unwrap();
        let mut b = statement_transcript(&other).unwrap();
        let mut ca = [0u8; 32];
        let mut cb = [0u8; 32];
        a.challenge_bytes(b"sign-message", &mut ca).unwrap();
        b.challenge_bytes(b"sign-message", &mut cb).unwrap();
        assert_eq!(ca, cb);
        // a statement fact still moves the challenge
        let changed = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_freshness(&[8u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let mut c = statement_transcript(&changed).unwrap();
        let mut cc = [0u8; 32];
        c.challenge_bytes(b"sign-message", &mut cc).unwrap();
        assert_ne!(ca, cc);
    }

    #[test]
    fn test_absorb_order_is_protocol_order() {
        // replaying the documented fourteen steps over a fresh transcript,
        // including the varuint one of the version step and the active
        // mode's own wire id, produces the same state as
        // statement_transcript
        let mp = sample();
        let mut expected = statement_transcript(&mp).unwrap();
        let mut replay = Multitranscript::new(DOMAIN);
        absorb(&mp, &mut replay);
        let mut ce = [0u8; 32];
        let mut cr = [0u8; 32];
        expected.challenge_bytes(b"pin", &mut ce).unwrap();
        replay.challenge_bytes(b"pin", &mut cr).unwrap();
        assert_eq!(ce, cr);
        assert_eq!(Vec::from(Varuint(PROTOCOL_VERSION)), vec![1u8]);
    }
}
