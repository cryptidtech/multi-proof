// SPDX-License-Identifier: Apache-2.0

//! The canonical default program and the two-stage derivation.
//!
//! The statement protocol pins its absorb list and challenge specification
//! as a program of the `multi-transcript` crate: a verifier role whose
//! absorb instructions carry the fourteen labeled steps of [`STEP_LABELS`]
//! in order under their labels as data ids, plus the `sign-message`
//! challenge step. The executor resolves every absorb
//! instruction's data id to the labeled value's octets — the attribute
//! value octets for the attribute steps, the container header octets for
//! the `proof-role` step, and the derivation's own octets for the
//! `protocol`, `version`, `sponge-mode`, `proof-codec`, `attributes`, and
//! `statement` steps. The mode step's data id is the octet label
//! `b"sponge-mode"`, and the challenge step squeezes the `sign-message`
//! challenge.
//!
//! The XEdDSA suite adds its two key-point specialization steps
//! ([`crate::xeddsa::SPECIALIZATION_LABELS`]) after the base fourteen by
//! suite rule, before the challenge squeeze, so the program carries the
//! full absorb history of the family in both its Montgomery and Edwards
//! forms.
//!
//! The mpcith family runs by its own suite rule: the family's canonical
//! program keeps the fourteen base absorb steps and squeezes the shared
//! `mpcith-seed` challenge instead of the `sign-message` challenge. The
//! squeeze yields the family engine's 32-octet `fs_seed`, and the suite
//! layer derives the engine's second binding input, the statement digest,
//! over the exact statement octets the `statement` step absorbs, so the
//! proof binds to the statement the program replayed.
//!
//! ## Absorb sequence and the derivation rule
//!
//! Derivation is the only source of a prover program:
//! [`derive_prover_program`] over a verifier program copies the absorb
//! list and the challenge specification unchanged, appends the seal, and
//! reports the value checklist the prover run resolves from its own
//! context. A prover-chosen absorb sequence has no source anywhere in the
//! API, and the executor never diffs a run's sequence against a reference
//! list: the two-stage seal checkpoints carry the absorb history of the
//! run that made them, so a program whose verifier side opens rejects a
//! divergent sequence when the checkpoints pair, and every sequence binds
//! its challenge — the `sign-message` squeeze the proof signature verifies
//! over derives from the executed history, so a surviving divergence
//! rejects at the family check.

use crate::transcript::{DOMAIN, PROTOCOL_VERSION};
use crate::{AttrId, Error, Family, Multiproof, MultiproofError, Role, statement, xeddsa};
use multi_sponge::{Multisponge, SpongeMode};
use multi_transcript::{Instruction, Program, ProgramRole};
use multi_util::{CodecInfo as _, Varuint};

/// the canonical labels of the protocol's fourteen base absorb steps, in
/// absorb order
///
/// The list is the data-id source of the canonical default program: every
/// absorb instruction of the program carries one label as its data id, and
/// the executor resolves the id to the labeled step's octets. The host's
/// script operations validate a script's re-trace against these labels,
/// and the known-answer tests replay the same list. The XEdDSA families
/// add the two steps of [`crate::xeddsa::SPECIALIZATION_LABELS`] behind the
/// last base step; no other label is absorbed between them.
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

/// the label the `sign-message` challenge squeeze records under
///
/// The canonical default program's challenge step squeezes this label, the
/// prover signs over the challenge bytes, and the uniform pipeline's
/// signature check verifies the payload against the same squeeze.
pub const SIGN_MESSAGE_LABEL: &[u8] = b"sign-message";

/// the octet length of the `sign-message` challenge squeeze
pub const SIGN_MESSAGE_LEN: usize = 32;

/// the two canonical framings that escape the run's value cap
///
/// The `attributes` and `statement` steps absorb the proof-free framings
/// of the container under verification, and those framings are made of
/// the 16 MiB-bounded attribute values and the decoded container: the
/// program container's cap rules exempt exactly them from the run's
/// 1 MiB absorb value cap. Every other resolved value rejects.
pub(crate) const RUN_VALUE_CAP_EXEMPT: [&[u8]; 2] = [b"attributes", b"statement"];

/// the indexes of the derivation's own absorb steps in [`STEP_LABELS`]
///
/// The executor computes these values from build constants and the
/// container alone: the domain, the protocol version, the active sponge
/// mode, the proof codec varuint, the header role varuint, the canonical
/// attributes framing, and the canonical statement framing.
const DERIVATION_INDEXES: [usize; 7] = [0, 1, 2, 3, 4, 10, 13];

/// the attribute-sourced absorb steps: label index and the attribute the
/// value resolves to
const ATTRIBUTE_INDEXES: [(usize, AttrId); 7] = [
    (5, AttrId::KeyAlgorithm),
    (6, AttrId::PublicKey),
    (7, AttrId::Subject),
    (8, AttrId::KeyPurpose),
    (9, AttrId::Context),
    (11, AttrId::Freshness),
    (12, AttrId::SchemeSuite),
];

/// whether the absorb id is one of the derivation's own steps
fn derivation_constant(id: &[u8]) -> bool {
    DERIVATION_INDEXES
        .iter()
        .any(|index| STEP_LABELS[*index] == id)
}

/// the attribute a caller-supplied absorb id resolves to
fn attribute_value(id: &[u8]) -> Option<AttrId> {
    ATTRIBUTE_INDEXES
        .iter()
        .find(|(index, _)| STEP_LABELS[*index] == id)
        .map(|(_, attr)| *attr)
}

/// whether the executor resolves the absorb id without caller-supplied
/// material
///
/// The derivation constants and the attribute values resolve from the
/// container and the build, and the XEdDSA specialization steps derive
/// canonically from the statement's public-key attribute, so only ids
/// outside these classes land in a derived run's value checklist.
#[must_use]
pub fn is_derivation_resolved(id: &[u8]) -> bool {
    derivation_constant(id)
        || attribute_value(id).is_some()
        || xeddsa::SPECIALIZATION_LABELS.contains(&id)
}

/// the absorb ids of a program, in instruction order
///
/// The sequence the executor re-checks: the executed absorb labels of a
/// program run are the ids of the program's absorb instructions, and
/// derivation copies them unchanged, so an executed sequence that differs
/// from [`absorb_ids`] of the canonical or policy program is the
/// prover-chosen divergence the derivation rule rejects.
#[must_use]
pub fn absorb_ids(program: &Program) -> Vec<Vec<u8>> {
    program
        .instructions()
        .iter()
        .filter_map(|instruction| match instruction {
            Instruction::Absorb { data_id } => Some(data_id.clone()),
            _ => None,
        })
        .collect()
}

/// the canonical default program of the statement protocol
///
/// A verifier role whose instruction list carries the fourteen labeled
/// absorb steps under their labels as data ids, in protocol order, plus
/// the `sign-message` challenge step squeezing [`SIGN_MESSAGE_LEN`] octets.
/// Executed over the resolver, the program reproduces the statement
/// transcript's absorb history byte for byte.
#[must_use]
pub fn default_program() -> Program {
    canonical_program(false)
}

/// the XEdDSA suite's canonical default program
///
/// The suite rule of the canonical default program: the two key-point
/// specialization steps of [`crate::xeddsa::SPECIALIZATION_LABELS`] ride
/// behind the base fourteen and before the challenge squeeze, so the
/// program binds the statement's key in both its Montgomery and Edwards
/// forms.
#[must_use]
pub fn xeddsa_program() -> Program {
    canonical_program(true)
}

fn canonical_program(specialized: bool) -> Program {
    let mut labels: Vec<&[u8]> = STEP_LABELS.to_vec();
    if specialized {
        labels.extend(xeddsa::SPECIALIZATION_LABELS);
    }
    let mut instructions: Vec<Instruction> = labels
        .into_iter()
        .map(|id| Instruction::Absorb {
            data_id: id.to_vec(),
        })
        .collect();
    instructions.push(Instruction::Challenge {
        label: SIGN_MESSAGE_LABEL.to_vec(),
        out_len: SIGN_MESSAGE_LEN,
    });
    Program::new(ProgramRole::Verifier, instructions)
        .expect("the canonical program satisfies every cap and side rule")
}

/// the label the mpcith family's shared challenge squeeze records under
///
/// The mpcith family's suite rule squeezes this label over the statement
/// transcript: the squeeze is the engine's `fs_seed` binding input, the
/// 32-octet Fiat-Shamir seed the engine re-keys its Fiat-Shamir hashing
/// with. The known-answer tests pin the squeeze for the transcript's
/// committed statements.
pub const MPCITH_SEED_LABEL: &[u8] = b"mpcith-seed";

/// the octet count of the mpcith family's shared challenge squeeze
///
/// The engine's `fs_seed` binding input is 32 octets, and the suite rule
/// squeezes exactly that length under [`MPCITH_SEED_LABEL`].
pub const MPCITH_SEED_LEN: usize = 32;

/// the mpcith family's canonical default program
///
/// The suite rule of the mpcith family: the fourteen base absorb steps of
/// [`STEP_LABELS`] ride unchanged and in order, and the challenge step
/// squeezes the [`MPCITH_SEED_LEN`]-octet `mpcith-seed` challenge instead
/// of the `sign-message` challenge. The squeeze is the engine's `fs_seed`
/// binding input, and [`mpcith_binding`] pairs it with the statement
/// digest the suite layer derives over the exact statement octets.
#[must_use]
pub fn mpcith_program() -> Program {
    let mut instructions: Vec<Instruction> = STEP_LABELS
        .iter()
        .map(|id| Instruction::Absorb {
            data_id: id.to_vec(),
        })
        .collect();
    instructions.push(Instruction::Challenge {
        label: MPCITH_SEED_LABEL.to_vec(),
        out_len: MPCITH_SEED_LEN,
    });
    Program::new(ProgramRole::Verifier, instructions)
        .expect("the mpcith program satisfies every cap and side rule")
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

/// resolve one absorb id of the canonical program against a container
///
/// The resolution classes of the statement protocol: the attribute value
/// octets of the attribute steps, the container header octets of the
/// `proof-role` step, the derivation's own octets of the constant and
/// framing steps, and the XEdDSA specialization octets of the suite rule.
/// An id outside every class is caller supplied, and the canonical
/// resolution of the evidence pipeline rejects it.
///
/// # Errors
///
/// Reports the point-validation errors of the XEdDSA specialization steps
/// and [`MultiproofError::InvalidProofPayload`] for an id the canonical
/// resolution does not serve.
pub(crate) fn resolve(mp: &Multiproof, id: &[u8]) -> Result<Vec<u8>, Error> {
    if let Some(attr) = attribute_value(id) {
        return Ok(attr_value(mp, attr).to_vec());
    }
    if id == STEP_LABELS[0] {
        return Ok(DOMAIN.to_vec());
    }
    if id == STEP_LABELS[1] {
        return Ok(Vec::from(Varuint(PROTOCOL_VERSION)));
    }
    if id == STEP_LABELS[2] {
        return Ok(Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))));
    }
    if id == STEP_LABELS[3] {
        return Ok(Vec::from(mp.codec()));
    }
    if id == STEP_LABELS[4] {
        return Ok(Vec::from(Varuint(mp.role().id())));
    }
    if id == STEP_LABELS[10] {
        return Ok(statement::canonical_attributes(mp));
    }
    if id == STEP_LABELS[13] {
        return Ok(statement::canonical_statement(mp));
    }
    if let Some(index) = xeddsa::SPECIALIZATION_LABELS
        .iter()
        .position(|label| *label == id)
    {
        let values = xeddsa::specialization_steps(mp)?;
        let Some((_, value)) = values.into_iter().nth(index) else {
            return Err(MultiproofError::InvalidProofPayload(
                "the program absorbs a specialization step the suite rule does not define",
            )
            .into());
        };
        return Ok(value);
    }
    Err(MultiproofError::InvalidProofPayload(
        "the program absorbs an id the canonical resolution does not serve",
    )
    .into())
}

/// the labeled absorb trace of the canonical program's base steps
///
/// Returns the fourteen `(label, data)` pairs of the canonical statement
/// trace, in absorb order, exactly as [`crate::transcript::statement_steps`]
/// reports them. The proof-free absorb rule stays: no step carries the
/// proof payload or any function of it.
pub(crate) fn base_trace(mp: &Multiproof) -> Vec<(&'static [u8], Vec<u8>)> {
    STEP_LABELS
        .iter()
        .map(|id| {
            let value =
                resolve(mp, id).expect("every base absorb id resolves without caller material");
            (*id, value)
        })
        .collect()
}

/// execute the canonical default program of a statement into its absorb
/// history
///
/// The function validates the statement first — the container rules, the
/// registry pairing, the per-suite proof cap, and the statement sponge
/// mode — and then resolves and absorbs every absorb instruction of the
/// canonical default program, in program order, under each instruction's
/// id as its label. The proof payload never enters the history. Both sides
/// call the same execution, so prover and verifier replay one absorb
/// history over one transcript object.
///
/// The base history ends at the `statement` step: the XEdDSA family's two
/// specialization steps are not part of it. The suite rule of the
/// verification pipeline adds them through the suite program — see
/// [`statement_challenge`] for the full execution and [`xeddsa_program`]
/// for the suite variant the rule selects.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// including [`crate::MultiproofError::SpongeModeMismatch`] when the
/// statement claims a mode other than [`SpongeMode::ACTIVE`], the
/// registry-pairing errors of the statement rules, and the resolution
/// errors of the canonical program.
pub(crate) fn statement_history(mp: &Multiproof) -> Result<Multisponge, Error> {
    mp.validate_statement()?;
    let mut transcript = Multisponge::new(DOMAIN);
    for instruction in default_program().instructions() {
        match instruction {
            Instruction::Absorb { data_id } => {
                let value = resolve(mp, data_id)?;
                transcript.append_label(data_id, &value);
            }
            // the challenge step ends the absorb history: the canonical
            // program carries it last, and the caller squeezes over the
            // completed history
            _ => break,
        }
    }
    Ok(transcript)
}

/// the suite program a statement runs
///
/// The suite rule of the verification pipeline: a statement of the mpcith
/// family runs the family's canonical program, whose challenge step
/// squeezes the shared `mpcith-seed` challenge; a statement whose
/// proof-system codec is a XEdDSA codec runs the suite variant that
/// carries the two key-point specialization steps behind the base
/// fourteen; and every other statement runs the canonical default
/// program. The specialization steps ride the program like every other
/// step, so one execution rule covers all three suite variants.
#[must_use]
pub(crate) fn statement_program(mp: &Multiproof) -> Program {
    if mp.family() == Family::Mpcith {
        return mpcith_program();
    }
    if xeddsa::is_xeddsa_codec(mp.codec()) {
        xeddsa_program()
    } else {
        default_program()
    }
}

/// execute a statement's suite program through its challenge squeeze
///
/// The shared execution rule of the statement-level challenge flows: the
/// statement rules validate first — the container rules, the registry
/// pairing, the per-suite proof cap, and the statement sponge mode — then
/// the absorb steps resolve and absorb over one transcript in program
/// order, and the single challenge step squeezes against the expected
/// specification. Both sides call the same execution, so prover and
/// verifier replay one absorb history over one transcript object.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// the resolution errors of the program's absorb steps, the transparent
/// multisponge error of a failed squeeze, and
/// [`MultiproofError::InvalidProofPayload`] when the program carries a
/// challenge step outside `label` and `out_len`, a step that is neither an
/// absorb nor a challenge, or no challenge step at all.
fn statement_program_squeeze(
    mp: &Multiproof,
    program: &Program,
    label: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, Error> {
    mp.validate_statement()?;
    let mut transcript = Multisponge::new(DOMAIN);
    for instruction in program.instructions() {
        match instruction {
            Instruction::Absorb { data_id } => {
                let value = resolve(mp, data_id)?;
                transcript.append_label(data_id, &value);
            }
            Instruction::Challenge {
                label: squeeze_label,
                out_len: squeeze_len,
            } => {
                if squeeze_label != label || *squeeze_len != out_len {
                    return Err(MultiproofError::InvalidProofPayload(
                        "the statement program squeezes a challenge outside its suite rule",
                    )
                    .into());
                }
                let mut squeeze = vec![0u8; out_len];
                transcript.challenge_bytes(label, &mut squeeze)?;
                return Ok(squeeze);
            }
            // the canonical programs carry no stage or check steps: the
            // challenge squeeze ends the execution
            _ => {
                return Err(MultiproofError::InvalidProofPayload(
                    "the statement program carries only absorb and challenge steps",
                )
                .into());
            }
        }
    }
    Err(MultiproofError::InvalidProofPayload("the statement program squeezes no challenge").into())
}

/// execute a statement's suite program and squeeze its challenge
///
/// The function validates the statement — the container rules, the
/// registry pairing, the per-suite proof cap, and the statement sponge
/// mode — then resolves and absorbs every absorb instruction of the suite
/// program in program order, and squeezes the program's challenge step.
/// The signature suites the pipeline serves squeeze exactly the 32-byte
/// `sign-message` challenge: the mpcith family's program squeezes the
/// shared `mpcith-seed` challenge instead, so a statement of that family
/// rejects here and derives through [`mpcith_binding`] with the engine's
/// suite rule.
///
/// Both sides call this one execution, so prover and verifier replay one
/// absorb history and squeeze one challenge over one transcript object.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// the point-validation errors of the XEdDSA specialization steps, the
/// resolution errors of the canonical program, the transparent
/// multisponge error of a failed squeeze, and
/// [`MultiproofError::InvalidProofPayload`] when the suite program
/// carries a challenge step outside the canonical specification.
pub(crate) fn statement_challenge(mp: &Multiproof) -> Result<[u8; 32], Error> {
    let squeeze = statement_program_squeeze(
        mp,
        &statement_program(mp),
        SIGN_MESSAGE_LABEL,
        SIGN_MESSAGE_LEN,
    )?;
    Ok(squeeze
        .try_into()
        .expect("the canonical challenge is exactly 32 octets"))
}

/// the engine binding inputs of the mpcith family's suite rule
///
/// The engine binds every proof to two 32-octet inputs the suite layer
/// derives, both over the statement the program replayed: `fs_seed` is
/// the `mpcith-seed` challenge squeeze the program's challenge step
/// records, and `statement_digest` is the blake3 digest over the exact
/// canonical statement octets the `statement` step absorbs. A proof made
/// over one statement verifies only against the same pair, so a layer
/// that presents one statement and digests another breaks the coupling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpcithBinding {
    /// the 32-octet Fiat-Shamir seed the engine re-keys its Fiat-Shamir
    /// hashing with
    pub fs_seed: [u8; 32],
    /// the 32-octet blake3 digest over the statement's canonical octets
    pub statement_digest: [u8; 32],
}

/// derive the mpcith family's engine binding inputs over a statement
///
/// The suite rule of the mpcith family runs the family's canonical
/// program — the fourteen base absorb steps and the `mpcith-seed`
/// challenge squeeze — over the statement, records the squeeze as the
/// engine's `fs_seed`, and pairs it with the blake3 digest over the exact
/// canonical statement octets the `statement` step absorbs. The engine
/// cannot check the digest's coupling to the statement octets; this
/// derivation is the suite layer's duty, and it digests the same octets
/// it absorbed, byte for byte.
///
/// The binding derivation is family-neutral by design: a container that
/// passes statement validation derives the same pair for the mpcith-style
/// proof system that adopted the relation, and the site-local proof
/// systems that drive the engine through their own surfaces derive the
/// same inputs the built-in family would.
///
/// # Errors
///
/// Returns the statement-rule errors of `Multiproof::validate_statement`,
/// the resolution errors of the canonical program's absorb steps, the
/// transparent multisponge error of a failed squeeze, and
/// [`MultiproofError::InvalidProofPayload`] when the family program
/// carries a challenge step outside the shared `mpcith-seed`
/// specification.
pub fn mpcith_binding(mp: &Multiproof) -> Result<MpcithBinding, Error> {
    let squeeze =
        statement_program_squeeze(mp, &mpcith_program(), MPCITH_SEED_LABEL, MPCITH_SEED_LEN)?;
    let fs_seed = squeeze
        .try_into()
        .expect("the mpcith squeeze is exactly 32 octets");
    let statement_digest = statement::statement_digest(mp)?;
    Ok(MpcithBinding {
        fs_seed,
        statement_digest,
    })
}

/// the challenge specification a derived prover run copies unchanged
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeSpec {
    /// the label the challenge squeeze records under
    pub label: Vec<u8>,
    /// the number of challenge octets the squeeze returns
    pub out_len: usize,
}

/// the prover counterpart a derivation produces
///
/// The prover program copies the verifier program's absorb list unchanged
/// and appends the seal of the two-stage handoff; the challenge
/// specification copies unchanged, and the value checklist names the data
/// ids the prover run resolves from its own context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedRun {
    /// the derived prover program: the copied absorptions plus the seal
    pub program: Program,
    /// the challenge specification copied from the verifier program
    pub challenge: Option<ChallengeSpec>,
    /// the data ids the prover run must resolve from its own context
    pub checklist: Vec<Vec<u8>>,
}

/// derive the prover counterpart of a verifier program
///
/// Derivation is the only source of a prover program. The absorb list
/// copies unchanged and in order, the challenge specification copies
/// unchanged, the verifier-side check instructions do not transfer (the
/// prover run carries the absorb history and the seal only), and the value
/// checklist reports every data id the prover run must resolve from its
/// own context because no derivation constant or container-sourced rule
/// serves it. A program with more than one `challenge` instruction derives
/// the last one's specification: a run records the namespace's last
/// squeeze, and the pipeline's challenge slot carries exactly that
/// recorded squeeze.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the input is not
/// a verifier program, and the transparent multi-transcript error when the
/// copied instruction list violates a program cap.
pub fn derive_prover_program(verifier: &Program) -> Result<DerivedRun, Error> {
    if verifier.role() != ProgramRole::Verifier {
        return Err(MultiproofError::InvalidProofPayload(
            "the derivation starts from a verifier program",
        )
        .into());
    }
    let mut instructions = Vec::new();
    let mut challenge = None;
    let mut checklist = Vec::new();
    for instruction in verifier.instructions() {
        match instruction {
            Instruction::Absorb { data_id } => {
                if !is_derivation_resolved(data_id) {
                    checklist.push(data_id.clone());
                }
                instructions.push(Instruction::Absorb {
                    data_id: data_id.clone(),
                });
            }
            Instruction::Challenge { label, out_len } => {
                challenge = Some(ChallengeSpec {
                    label: label.clone(),
                    out_len: *out_len,
                });
            }
            // the verifier-side instructions bind on the verifier side: the
            // prover run absorbs, pushes, and seals
            _ => {}
        }
    }
    instructions.push(Instruction::Seal);
    let program = Program::new(ProgramRole::Prover, instructions)?;
    Ok(DerivedRun {
        program,
        challenge,
        checklist,
    })
}

/// derive the prover counterpart over a verifier container
///
/// The only source of a prover program: a verifier multiproof container
/// carries its challenge program in its family payload, and the
/// derivation decodes that program and derives the prover counterpart of
/// it. The container must carry the verifier role, and its payload must
/// decode as a whole program container — the canonical program decoder
/// rejects any payload beyond a program's own wire form.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the container
/// carries a role other than the verifier role or its payload decodes to
/// no program, and the errors of [`derive_prover_program`].
///
/// # Examples
///
/// ```
/// use multi_proof::{Builder, Family, Purpose, Role, default_program, derive};
///
/// let program = default_program();
/// let policy = Builder::new(Role::Verifier, Family::SignedChallenge, Purpose::LogEventAuthorization)
///     .with_payload(program.encode())
///     .with_freshness(&[0u8; 32])
///     .with_scheme_suite("ml-dsa-65-v1")
///     .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
///     .try_build()
///     .unwrap();
/// let run = derive(&policy).unwrap();
/// assert_eq!(run.checklist.len(), 0);
/// assert_eq!(run.challenge.as_ref().unwrap().label, multi_proof::SIGN_MESSAGE_LABEL);
/// ```
pub fn derive(mp: &Multiproof) -> Result<DerivedRun, Error> {
    if mp.role() != Role::Verifier {
        return Err(MultiproofError::InvalidProofPayload(
            "the derivation starts from a verifier container",
        )
        .into());
    }
    // the mpcith family's verifier payload frames the challenge program
    // with the family's circuit-steps material: the derivation copies the
    // program alone, and the circuit material stays with the container it
    // serves. Every other family pins the program alone as its payload.
    let program = if mp.family() == Family::Mpcith {
        #[cfg(feature = "mpcith")]
        {
            crate::mpcith::decode_verifier_payload(mp.payload())
                .map_err(|_| {
                    MultiproofError::InvalidProofPayload(
                        "the family payload decodes to no program and circuit steps",
                    )
                })?
                .0
        }
        #[cfg(not(feature = "mpcith"))]
        {
            return Err(MultiproofError::InvalidProofPayload(
                "the build carries no engine for the family",
            )
            .into());
        }
    } else {
        Program::decode(mp.payload()).map_err(|_| {
            MultiproofError::InvalidProofPayload(
                "the verifier container's payload decodes to no program",
            )
        })?
    };
    derive_prover_program(&program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript;
    use crate::{Builder, Family, Purpose, Role};

    fn sample() -> Multiproof {
        Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(vec![0x42u8; 32])
        .with_subject(b"subject-bytes")
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_default_program_carries_the_canonical_step_ids() {
        let program = default_program();
        assert_eq!(program.role(), ProgramRole::Verifier);
        let ids = absorb_ids(&program);
        assert_eq!(ids.len(), STEP_LABELS.len());
        for (id, label) in ids.iter().zip(STEP_LABELS.iter()) {
            assert_eq!(id.as_slice(), *label);
        }
        // the challenge step follows the absorb list
        let last = program.instructions().last().unwrap();
        assert!(matches!(
            last,
            Instruction::Challenge { label, out_len }
                if label.as_slice() == SIGN_MESSAGE_LABEL && *out_len == SIGN_MESSAGE_LEN
        ));
    }

    #[test]
    fn test_xeddsa_program_appends_the_specialization_steps() {
        let base = absorb_ids(&default_program());
        let ids = absorb_ids(&xeddsa_program());
        assert_eq!(
            ids.len(),
            STEP_LABELS.len() + xeddsa::SPECIALIZATION_LABELS.len()
        );
        assert_eq!(&ids[..STEP_LABELS.len()], base.as_slice());
        assert_eq!(
            ids[STEP_LABELS.len()].as_slice(),
            xeddsa::SPECIALIZATION_LABELS[0]
        );
        assert_eq!(
            ids[STEP_LABELS.len() + 1].as_slice(),
            xeddsa::SPECIALIZATION_LABELS[1]
        );
    }

    #[test]
    fn test_canonical_programs_round_trip_the_wire() {
        for program in [default_program(), xeddsa_program()] {
            let decoded = Program::decode(program.encode().as_slice()).unwrap();
            assert_eq!(decoded, program);
        }
    }

    #[test]
    fn test_program_execution_matches_the_statement_transcript() {
        let mp = sample();
        let mut executed = statement_history(&mp).unwrap();
        let mut direct = transcript::statement_transcript(&mp).unwrap();
        let mut ce = [0u8; 32];
        let mut cd = [0u8; 32];
        executed
            .challenge_bytes(SIGN_MESSAGE_LABEL, &mut ce)
            .unwrap();
        direct.challenge_bytes(SIGN_MESSAGE_LABEL, &mut cd).unwrap();
        assert_eq!(ce, cd);
    }

    #[test]
    fn test_resolver_serves_every_canonical_id() {
        let mp = sample();
        for label in STEP_LABELS {
            resolve(&mp, label).expect("the canonical resolution serves the base id");
        }
        // a foreign id never resolves for the evidence pipeline
        assert!(resolve(&mp, b"foreign-id").is_err());
    }

    #[test]
    fn test_base_trace_carries_no_proof_material() {
        // the trace bytes bind the proof-free statement: the family payload
        // never appears in any step value
        let small = sample();
        let big = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(vec![0xC7u8; 2048])
        .with_subject(b"subject-bytes")
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        for (small_step, big_step) in base_trace(&small).iter().zip(base_trace(&big)) {
            assert_eq!(small_step.0, big_step.0);
            assert_eq!(small_step.1, big_step.1);
        }
    }

    #[test]
    fn test_derivation_copies_the_absorb_list_and_the_challenge_unchanged() {
        let verifier = xeddsa_program();
        let derived = derive_prover_program(&verifier).unwrap();
        assert_eq!(derived.program.role(), ProgramRole::Prover);
        assert_eq!(absorb_ids(&derived.program), absorb_ids(&verifier));
        assert_eq!(
            derived.challenge,
            Some(ChallengeSpec {
                label: SIGN_MESSAGE_LABEL.to_vec(),
                out_len: SIGN_MESSAGE_LEN,
            })
        );
    }

    #[test]
    fn test_derived_prover_program_appends_the_seal() {
        let derived = derive_prover_program(&default_program()).unwrap();
        let tags: Vec<u64> = derived
            .program
            .instructions()
            .iter()
            .map(Instruction::tag)
            .collect();
        assert!(tags[..tags.len() - 1].iter().all(|tag| *tag == 0));
        assert_eq!(tags.last().copied(), Some(2u64));
    }

    #[test]
    fn test_derivation_reports_the_caller_supplied_checklist() {
        // the canonical default program serves every absorb id from
        // derivation constants and the container, so its derived run
        // carries an empty checklist
        let derived = derive_prover_program(&default_program()).unwrap();
        assert_eq!(derived.checklist, [] as [Vec<u8>; 0]);
        // an absorb id outside the canonical resolution classes is caller
        // supplied, and the derived run names it on the checklist
        let mut instructions: Vec<Instruction> = absorb_ids(&default_program())
            .into_iter()
            .map(|id| Instruction::Absorb { data_id: id })
            .collect();
        instructions.push(Instruction::Absorb {
            data_id: b"site-octets".to_vec(),
        });
        let verifier = Program::new(ProgramRole::Verifier, instructions).unwrap();
        let derived = derive_prover_program(&verifier).unwrap();
        assert_eq!(derived.checklist, vec![b"site-octets".to_vec()]);
    }

    #[test]
    fn test_derivation_skips_the_verifier_side_instructions() {
        let mut instructions: Vec<Instruction> = absorb_ids(&default_program())
            .into_iter()
            .map(|id| Instruction::Absorb { data_id: id })
            .collect();
        instructions.push(Instruction::Challenge {
            label: SIGN_MESSAGE_LABEL.to_vec(),
            out_len: SIGN_MESSAGE_LEN,
        });
        instructions.push(Instruction::CheckFreshness);
        instructions.push(Instruction::Open {
            seal_id: b"run-seal".to_vec(),
        });
        let verifier = Program::new(ProgramRole::Verifier, instructions).unwrap();
        let derived = derive_prover_program(&verifier).unwrap();
        let tags: Vec<u64> = derived
            .program
            .instructions()
            .iter()
            .map(Instruction::tag)
            .collect();
        // the prover program carries the absorptions and the seal only
        assert!(tags.iter().all(|tag| *tag == 0 || *tag == 2));
        assert_eq!(
            derived.challenge,
            Some(ChallengeSpec {
                label: SIGN_MESSAGE_LABEL.to_vec(),
                out_len: SIGN_MESSAGE_LEN,
            })
        );
    }

    #[test]
    fn test_derivation_rejects_a_prover_program() {
        let prover = derive_prover_program(&default_program()).unwrap().program;
        let err = derive_prover_program(&prover).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidProofPayload(
                    "the derivation starts from a verifier program"
                ))
            ),
            "expected the named derivation rejection, got {err:?}"
        );
    }

    #[test]
    fn test_derived_program_wire_round_trips() {
        let derived = derive_prover_program(&xeddsa_program()).unwrap();
        let decoded = Program::decode(derived.program.encode().as_slice()).unwrap();
        assert_eq!(decoded, derived.program);
    }

    /// a verifier multiproof container carrying a framed program payload
    fn verifier_container(program: &Program) -> Multiproof {
        Builder::new(
            Role::Verifier,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(program.encode())
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_the_cap_exemptions_are_canonical_steps() {
        // the value-cap exemptions are the canonical program's own
        // `attributes` and `statement` steps: the program container's cap
        // rules exempt exactly those two framings, so the exempt ids trip
        // with the canonical step list and stay distinct
        assert!(STEP_LABELS.contains(&RUN_VALUE_CAP_EXEMPT[0]));
        assert!(STEP_LABELS.contains(&RUN_VALUE_CAP_EXEMPT[1]));
        assert_ne!(RUN_VALUE_CAP_EXEMPT[0], RUN_VALUE_CAP_EXEMPT[1]);
    }

    #[test]
    fn test_container_derivation_matches_the_program_derivation() {
        // the container-level derivation decodes the framed challenge
        // program out of the family payload and derives over it: for the
        // canonical default program the derived run copies the absorb list
        // and the challenge specification unchanged, carries the seal, and
        // resolves every base step, so the checklist empties
        let mp = verifier_container(&default_program());
        let derived = derive(&mp).unwrap();
        assert_eq!(derived, derive_prover_program(&default_program()).unwrap());
        assert_eq!(derived.checklist, Vec::<Vec<u8>>::new());
        let challenge = derived
            .challenge
            .expect("the canonical program squeezes a challenge");
        assert_eq!(challenge.label, SIGN_MESSAGE_LABEL);
        assert_eq!(challenge.out_len, SIGN_MESSAGE_LEN);

        // the xeddsa suite container derives the suite variant: the two
        // specialization steps ride the derived absorb list, and the suite
        // ids are derivation resolvable, so the checklist stays empty
        let mp = verifier_container(&xeddsa_program());
        let derived = derive(&mp).unwrap();
        assert_eq!(derived, derive_prover_program(&xeddsa_program()).unwrap());
        assert_eq!(derived.checklist, Vec::<Vec<u8>>::new());
        assert_eq!(absorb_ids(&derived.program).len(), 16);
    }

    #[test]
    fn test_container_derivation_reports_the_caller_materials() {
        // a policy program whose absorb list carries caller-resolved ids
        // derives the prover program over the same list and reports the
        // ids the prover run must resolve from its own context
        let mut instructions: Vec<Instruction> = default_program().instructions().to_vec();
        instructions.push(Instruction::Absorb {
            data_id: b"pipeline/material".to_vec(),
        });
        let policy = Program::new(ProgramRole::Verifier, instructions).unwrap();
        let derived = derive(&verifier_container(&policy)).unwrap();
        assert_eq!(derived.checklist, vec![b"pipeline/material".to_vec()]);
        assert_eq!(absorb_ids(&derived.program), absorb_ids(&policy));

        // a prover container carries no program to derive over, and a
        // payload that decodes to no program rejects under the same error
        assert!(matches!(
            derive(&sample()),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the derivation starts from a verifier container",
            )))
        ));
        let garbage = Builder::new(
            Role::Verifier,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(vec![0x42u8; 40])
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        assert!(matches!(
            derive(&garbage),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the verifier container's payload decodes to no program",
            )))
        ));
    }

    #[test]
    fn test_container_tamper_diverges_the_derivation() {
        // the derived prover program is a pure function of the verifier
        // container's bytes: two containers whose framed programs differ
        // derive two absorb histories, so a run state a prover prepared
        // under one container's program pairs no verifier run of the other
        let a = derive(&verifier_container(&default_program())).unwrap();
        let b = derive(&verifier_container(&xeddsa_program())).unwrap();
        assert_ne!(absorb_ids(&a.program), absorb_ids(&b.program));
        assert_ne!(a.program.encode(), b.program.encode());

        // one flipped payload octet changes the derived run: the flipped
        // challenge length decodes to a different challenge specification,
        // so the derivation never copies tampered bytes unchanged
        let mut bytes = default_program().encode();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let mp = Builder::new(
            Role::Verifier,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(bytes)
        .with_freshness(&[7u8; 32])
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        let derived = derive(&mp).unwrap();
        assert_ne!(derived, a);
        assert_eq!(derived.challenge.is_some(), a.challenge.is_some());
        assert_ne!(derived.challenge, a.challenge);
    }

    /// the site-local statement shape of the transcript known-answer
    /// vectors: the container the pinned mpcith-seed squeezes bind
    fn site_sample() -> Multiproof {
        Builder::new(
            Role::Prover,
            Family::SiteLocal(crate::role::SITE_LOCAL_BASE + 7),
            Purpose::SiteLocal(crate::role::SITE_LOCAL_BASE + 7),
        )
        .with_comment("transcript known-answer vector")
        .with_payload(vec![0x77u8; 16])
        .with_role_name("kat-site")
        .with_algorithm_name("kat-alg")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_mpcith_program_carries_the_family_suite_rule() {
        let program = mpcith_program();
        assert_eq!(program.role(), ProgramRole::Verifier);
        // the fourteen base absorb steps ride unchanged and in order
        let base: Vec<Vec<u8>> = default_program()
            .instructions()
            .iter()
            .filter_map(|instruction| match instruction {
                Instruction::Absorb { data_id } => Some(data_id.clone()),
                _ => None,
            })
            .collect();
        let family: Vec<Vec<u8>> = program
            .instructions()
            .iter()
            .filter_map(|instruction| match instruction {
                Instruction::Absorb { data_id } => Some(data_id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(family, base);
        // the challenge step squeezes the shared mpcith-seed challenge
        assert_eq!(
            program.instructions().last(),
            Some(&Instruction::Challenge {
                label: MPCITH_SEED_LABEL.to_vec(),
                out_len: MPCITH_SEED_LEN,
            })
        );
    }

    #[test]
    fn test_statement_program_forks_on_the_suite_rules() {
        // the signed-challenge families keep their codec rules: a suite
        // whose proof-system codec is not a XEdDSA codec runs the canonical
        // default program, a XEdDSA codec runs the suite variant, and every
        // built-in mpcith statement can only derive through the family
        // program once a gate release activates its suite
        let signed = sample();
        assert_eq!(statement_program(&signed), default_program());
        let xeddsa_mp = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_key_algorithm(multi_codec::Codec::X25519Pub)
        .with_public_key(&{
            use multi_key::{Builder as MkBuilder, ViewBuilder as MkViewBuilder};
            let sk = MkBuilder::new(multi_codec::Codec::X25519Priv)
                .with_key_bytes(&[0x42u8; 32])
                .try_build()
                .unwrap();
            let conv = MkViewBuilder::new(&sk).conv().build().unwrap();
            Vec::from(conv.to_public_key().unwrap())
        })
        .with_payload(vec![0x42u8; 32])
        .with_subject(b"subject-bytes")
        .with_freshness(&[7u8; 32])
        .with_context(b"published/path")
        .with_scheme_suite("xeddsa-x25519-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        assert_eq!(statement_program(&xeddsa_mp), xeddsa_program());
        // the site-local families keep the canonical default program: the
        // site-local systems that adopt the mpcith relation derive through
        // mpcith_binding, whose family program carries the same base steps
        let site = site_sample();
        assert_eq!(statement_program(&site), default_program());
        assert_eq!(
            statement_program(&site).instructions().len(),
            mpcith_program().instructions().len()
        );
    }

    #[test]
    fn test_mpcith_binding_derives_the_engine_inputs() {
        let site = site_sample();
        let binding = mpcith_binding(&site).unwrap();
        // the squeeze equals the statement transcript's mpcith-seed
        // challenge: the program replays the same absorb history and
        // squeezes the same label
        let mut replayed = transcript::statement_transcript(&site).unwrap();
        let mut fs_seed = [0u8; MPCITH_SEED_LEN];
        replayed
            .challenge_bytes(MPCITH_SEED_LABEL, &mut fs_seed)
            .unwrap();
        assert_eq!(binding.fs_seed, fs_seed);
        // the digest covers the exact canonical statement octets the
        // statement step absorbs
        assert_eq!(
            binding.statement_digest,
            statement::statement_digest(&site).unwrap()
        );
        // the derivation is deterministic over the same container
        assert_eq!(mpcith_binding(&site).unwrap(), binding);
    }

    #[test]
    fn test_the_binding_coupling_breaks_with_the_statement() {
        // every bound byte change moves both engine inputs: the site pairs
        // differ only in one attribute, and the two bindings differ in
        // both fields
        let first = mpcith_binding(&site_sample()).unwrap();
        let second = mpcith_binding(
            &Builder::new(
                Role::Prover,
                Family::SiteLocal(crate::role::SITE_LOCAL_BASE + 7),
                Purpose::SiteLocal(crate::role::SITE_LOCAL_BASE + 7),
            )
            .with_comment("transcript known-answer vector")
            .with_payload(vec![0x77u8; 16])
            .with_role_name("kat-site")
            .with_algorithm_name("kat-alg-2")
            .with_sponge_mode(SpongeMode::ACTIVE)
            .try_build()
            .unwrap(),
        )
        .unwrap();
        assert_ne!(first.fs_seed, second.fs_seed);
        assert_ne!(first.statement_digest, second.statement_digest);
    }
}
