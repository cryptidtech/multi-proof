// SPDX-License-Identifier: Apache-2.0

//! The statement protocol transcript.
//!
//! A multiproof binds its statement through an absorb-challenge transcript
//! built over [`multi_sponge::Multisponge`] with the
//! [`transcript::DOMAIN`] separator. The
//! transcript absorbs fourteen labeled steps in this exact order:
//!
//! 1. `protocol` — the domain separator bytes
//! 2. `version` — the protocol version as a canonical varuint
//! 3. `sponge-mode` — the active sponge mode's wire id as a varuint
//! 4. `proof-codec` — the statement's proof-system codec encoding
//! 5. `proof-role` — the varuint octets of the container header's role
//!     field
//! 6. `key-algorithm` — the key-algorithm attribute value
//! 7. `public-key` — the public-key attribute value
//! 8. `subject` — the subject attribute value
//! 9. `key-purpose` — the key-purpose attribute value
//! 10. `context` — the context attribute value
//! 11. `attributes` — [`crate::statement::canonical_attributes`], which
//!     excludes the family payload
//! 12. `freshness` — the freshness attribute value
//! 13. `scheme-suite` — the scheme-suite attribute value
//! 14. `statement` — [`crate::statement::canonical_statement`], which
//!     follows the container wire production with the family payload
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
//! Every challenge derives through
//! [`multi_sponge::Multisponge::challenge_bytes`] on
//! the same transcript object. The API accepts no prover-supplied challenge
//! input anywhere: a proof that carries a claimed challenge never re-enters
//! this layer, and the per-family verification steps draw their challenges
//! themselves.
//!
//! ## Mode binding
//!
//! The `sponge-mode` step absorbs the mode id this build runs, and the
//! statement must claim the same mode: statement validation rejects a
//! statement bound to the other mode before any absorb or challenge, since
//! every challenge value diverges between modes. A proof built in one mode
//! therefore verifies only in that mode.

use crate::{AttrId, Error, Multiproof, statement};
use multi_sponge::{Multisponge, SpongeMode};
use multi_util::{CodecInfo, Varuint};

/// the statement protocol domain separator
pub const DOMAIN: &[u8] = b"wacc-pop";

/// the protocol version bound into the transcript as a varuint
pub const PROTOCOL_VERSION: u64 = 2;

/// the canonical labels of the protocol's fourteen base absorb steps, in
/// absorb order
///
/// The list is the sequence-guard surface of the transcript: the host's
/// script operations validate a script's re-trace against these labels, and
/// the known-answer tests replay the same list. The XEdDSA families add the
/// two steps of `crate::xeddsa::SPECIALIZATION_LABELS` behind the last base
/// step; no other label is absorbed between them.
pub const STEP_LABELS: [&[u8]; 14] = [
    b"protocol",
    b"version",
    b"sponge-mode",
    b"proof-codec",
    b"proof-role",
    b"key-algorithm",
    b"public-key",
    b"subject",
    b"key-purpose",
    b"context",
    b"attributes",
    b"freshness",
    b"scheme-suite",
    b"statement",
];

/// one labeled `(label, data)` absorb step of a canonical statement trace
pub type StepBytes = (&'static [u8], Vec<u8>);

/// build the statement transcript of a multiproof
///
/// Validates the statement first — the container rules, the registry
/// pairing, the per-suite proof cap, and the statement sponge mode — and
/// then absorbs the fourteen protocol steps in order. The absorbed history
/// binds the proof-free statement: the proof payload never enters it. Prover
/// and verifier call the same function, so both sides replay one absorb
/// history over one transcript object, and only that object derives
/// challenges.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// including [`crate::MultiproofError::SpongeModeMismatch`] when the
/// statement claims a mode other than [`SpongeMode::ACTIVE`], and the
/// registry-pairing errors [`crate::MultiproofError::UnsupportedSuite`],
/// [`crate::MultiproofError::FamilyMismatch`], and
/// [`crate::MultiproofError::RoleNotAllowed`] when the scheme-suite
/// attribute does not pair with the statement's family and purpose. See
/// the statement rules for the complete rejection set.
///
/// # Examples
///
/// ```
/// use multi_proof::{Builder, Family, Purpose, Role, transcript};
/// use multi_sponge::SpongeMode;
///
/// let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
///     .with_payload(vec![0x42u8; 32])
///     .with_freshness(&[0u8; 32])
///     .with_scheme_suite("eddsa-msig-v1")
///     .with_sponge_mode(SpongeMode::ACTIVE)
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
pub fn statement_transcript(mp: &Multiproof) -> Result<Multisponge, Error> {
    // the single source of truth for statement rules runs before any
    // absorb: a statement that violates a rule never reaches a challenge
    mp.validate_statement()?;
    let mut transcript = Multisponge::new(DOMAIN);
    absorb(mp, &mut transcript);
    Ok(transcript)
}

/// the labeled absorb steps of a statement's base transcript trace
///
/// Returns the fourteen `(label, data)` pairs of the canonical statement
/// transcript, in absorb order. The function is the single source of the
/// step bytes: `absorb` replays it into a transcript, and the host's
/// `evidence-step-values` operation reports it to the scripts that re-trace
/// the statement. The proof-free absorb rule stays: no step carries the
/// proof payload or any function of it.
#[must_use]
pub fn statement_steps(mp: &Multiproof) -> Vec<StepBytes> {
    vec![
        (STEP_LABELS[0], DOMAIN.to_vec()),
        (STEP_LABELS[1], Vec::from(Varuint(PROTOCOL_VERSION))),
        (
            STEP_LABELS[2],
            Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
        ),
        (STEP_LABELS[3], Vec::from(mp.codec())),
        // the protocol-role step binds the container header's role field:
        // the varuint octets the wire carries, not an attribute value
        (STEP_LABELS[4], Vec::from(Varuint(mp.role().id()))),
        (
            STEP_LABELS[5],
            attr_value(mp, AttrId::KeyAlgorithm).to_vec(),
        ),
        (STEP_LABELS[6], attr_value(mp, AttrId::PublicKey).to_vec()),
        (STEP_LABELS[7], attr_value(mp, AttrId::Subject).to_vec()),
        (STEP_LABELS[8], attr_value(mp, AttrId::KeyPurpose).to_vec()),
        (STEP_LABELS[9], attr_value(mp, AttrId::Context).to_vec()),
        (STEP_LABELS[10], crate::statement::canonical_attributes(mp)),
        (STEP_LABELS[11], attr_value(mp, AttrId::Freshness).to_vec()),
        (
            STEP_LABELS[12],
            attr_value(mp, AttrId::SchemeSuite).to_vec(),
        ),
        (STEP_LABELS[13], statement::canonical_statement(mp)),
    ]
}

/// absorb the fourteen protocol steps, in order, into a transcript
///
/// The steps replay over any transcript object, which is how the verifier
/// rebuild and the known-answer vectors check the absorb order. The steps
/// come from [`statement_steps`], the single source of the step bytes.
pub(crate) fn absorb(mp: &Multiproof, transcript: &mut Multisponge) {
    for (label, data) in statement_steps(mp) {
        transcript.append_label(label, &data);
    }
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
    use crate::{Family, Purpose, Role};

    fn sample() -> Multiproof {
        Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment("transcript tests")
        .with_payload(vec![0x42u8; 32])
        .with_subject(b"subject-bytes")
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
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
        let changed = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment("transcript tests")
        .with_payload(vec![0x42u8; 32])
        .with_subject(b"other-subject")
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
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
    fn test_family_payload_never_moves_a_challenge() {
        // the absorbed history binds the proof-free statement, so two
        // statements that differ only in their family payload derive
        // identical challenges under every label
        let base = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(vec![0x42u8; 32])
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        let other = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(vec![0xC7u8; 2048])
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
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
        let changed = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(vec![0x42u8; 32])
        .with_freshness(&[8u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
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
        let mut replay = Multisponge::new(DOMAIN);
        absorb(&mp, &mut replay);
        let mut ce = [0u8; 32];
        let mut cr = [0u8; 32];
        expected.challenge_bytes(b"pin", &mut ce).unwrap();
        replay.challenge_bytes(b"pin", &mut cr).unwrap();
        assert_eq!(ce, cr);
        assert_eq!(Vec::from(Varuint(PROTOCOL_VERSION)), vec![2u8]);
    }

    #[test]
    fn test_statement_steps_carry_the_canonical_labels() {
        // the step list carries the fourteen canonical labels in order, and
        // replaying it reproduces the statement transcript's state
        let mp = sample();
        let steps = statement_steps(&mp);
        assert_eq!(steps.len(), STEP_LABELS.len());
        for (step, label) in steps.iter().zip(STEP_LABELS.iter()) {
            assert_eq!(step.0, *label);
        }
        let mut traced = statement_transcript(&mp).unwrap();
        let mut replay = Multisponge::new(DOMAIN);
        for (label, data) in &steps {
            replay.append_label(label, data);
        }
        let mut ce = [0u8; 32];
        let mut cr = [0u8; 32];
        traced.challenge_bytes(b"pin", &mut ce).unwrap();
        replay.challenge_bytes(b"pin", &mut cr).unwrap();
        assert_eq!(ce, cr);
    }
}
