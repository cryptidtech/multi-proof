// SPDX-License-Identifier: Apache-2.0

//! The statement protocol transcript.
//!
//! A multiproof binds its statement through an absorb-challenge transcript
//! built over [`multi_sponge::Multisponge`] with the [`DOMAIN`] separator.
//! The canonical default program of [`crate::program`] fixes the absorb
//! list: the transcript absorbs fourteen labeled steps in program order,
//! each under its label as the absorb data id:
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

use crate::{Error, Multiproof};
use multi_sponge::Multisponge;

/// the statement protocol domain separator
pub const DOMAIN: &[u8] = b"wacc-pop";

/// the protocol version bound into the transcript as a varuint
pub const PROTOCOL_VERSION: u64 = 2;

/// the canonical labels of the protocol's fourteen base absorb steps, in
/// absorb order
///
/// The list re-exports the data-id source of the canonical default
/// program; see [`crate::program::STEP_LABELS`] for the full contract.
pub use crate::program::STEP_LABELS;

/// one labeled `(label, data)` absorb step of a canonical statement trace
pub type StepBytes = (&'static [u8], Vec<u8>);

/// build the statement transcript of a multiproof
///
/// Validates the statement first — the container rules, the registry
/// pairing, the per-suite proof cap, and the statement sponge mode — and
/// then executes the canonical default program: every absorb instruction
/// resolves its data id and absorbs under its label, in program order. The
/// absorbed history binds the proof-free statement: the proof payload never
/// enters it. Prover and verifier call the same function, so both sides
/// replay one absorb history over one transcript object, and only that
/// object derives challenges.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// including [`crate::MultiproofError::SpongeModeMismatch`] when the
/// statement claims a mode other than [`multi_sponge::SpongeMode::ACTIVE`],
/// and the registry-pairing errors [`crate::MultiproofError::UnsupportedSuite`],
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
    crate::program::statement_history(mp)
}

/// the labeled absorb steps of a statement's base transcript trace
///
/// Returns the fourteen `(label, data)` pairs of the canonical statement
/// transcript, in absorb order. The function is the single source of the
/// step bytes: the program executor replays it into a transcript, and the
/// host's `evidence-step-values` operation reports it to the scripts that
/// re-trace the statement. The proof-free absorb rule stays: no step
/// carries the proof payload or any function of it.
#[must_use]
pub fn statement_steps(mp: &Multiproof) -> Vec<StepBytes> {
    crate::program::base_trace(mp)
}
