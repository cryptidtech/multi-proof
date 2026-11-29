// SPDX-License-Identifier: Apache-2.0

//! The statement protocol's proof-of-possession verifier.
//!
//! Two entry points verify the statement protocol's purposes.
//! [`verify_key_publication_pop`] verifies a key-publication entry: the
//! statement must carry the key-publication-authorization purpose, its
//! freshness attribute
//! must equal the caller's position context, and its proof must speak for
//! the published key. Both entry points consult the build's codec
//! allowlist before any verification work: the key-publication consult
//! admits the XEdDSA codec alongside the post-quantum list, while the
//! log-event-authorization consult admits only the post-quantum list, and
//! the six classic codecs pass either purpose only under the `compat`
//! feature.
//!
//! Both entry points run the full statement rules first — the suite
//! program execution validates every rule, the registry pairing, the
//! per-suite cap, and the active sponge mode — then squeeze the
//! `sign-message` challenge over the executed absorb history and hand the
//! statement to its proof family for the proof rules.
//!
//! The two entry points are the purpose-keyed convenience surface: they
//! take the position values alone. The uniform pipeline entry
//! [`verify_evidence`] is the one mechanism that verifies both purposes:
//! it takes the proposed-update-event `UpdateContext`, resolves the
//! evidence's purpose from the container header, and runs the canonical
//! sequence with the path and key binding checks against the event.
//!
//! ## The stateful-key guard
//!
//! [`SignStateGuard`] backs the leaf consumption of the stateful signature
//! codecs (the XMSS and Lamport-Merkle codecs). Its bookkeeping is per
//! public-key material, not per statement or per purpose:
//!
//! - a leaf index already recorded for the key rejects as
//!   [`MultiproofError::StatefulLeafReuse`], in any purpose;
//! - a leaf index not above the highest recorded index for the key rejects
//!   as [`MultiproofError::StatefulLeafRegression`];
//! - a stateful signature presented without a guard rejects closed as
//!   [`MultiproofError::StatefulKeyUnguarded`], before any key parsing or
//!   cryptographic work.
//!
//! Recording precedes the cryptographic verify, and a failed verify rolls
//! the recorded entry back: the guard's bookkeeping covers only entries the
//! signature backs, and a rejection that never recorded leaves no trace.
//! The guard is a plain value the caller owns and threads through every
//! verification of stateful keys for the lifetime of the key's trust. The
//! record, rollback, consumption query, export, and import are public
//! duties of the verifying site: the site keeps the consumed one-time state
//! positions, one record per declared key, and rejects a reuse before any
//! winner comparison runs.

use crate::error::MultiproofError;
use crate::role::Purpose;
use crate::{
    Declaration, Error, Family, Multiproof, UpdateContext, allowlist, freshness, host, policy,
    program, signature, xeddsa,
};
use multi_sponge::Multisponge;
use multi_trait::{EncodeInto as _, TryDecodeFrom as _};
use multi_transcript::{Instruction, Program, ProgramRole};
use multi_util::{CodecInfo, Varbytes, Varuint};
use std::collections::{BTreeMap, BTreeSet};

/// the label the verifier derives the verification challenge under, the
/// challenge label of the canonical default program
pub use crate::program::SIGN_MESSAGE_LABEL;
use crate::program::SIGN_MESSAGE_LEN;

/// verify a statement's key-publication proof-of-possession
///
/// The entry point for a published key's publication entry. The statement
/// must carry the key-publication-authorization purpose; a
/// log-event-authorization statement rejects with
/// [`MultiproofError::PurposeMismatch`]. The statement's proof-system
/// codec must be authorized for publication in this build: the XEdDSA
/// codec and the post-quantum codecs in every build, the six classic
/// codecs only under the `compat` feature. The freshness attribute must
/// equal the position context's derived digest, and the statement's proof
/// payload must verify for the challenge the statement transcript derives
/// against the key the statement publishes.
///
/// A stateful signing key (an XMSS or Lamport-Merkle codec) consumes a leaf
/// per signature and requires the caller's [`SignStateGuard`]; a stateful
/// statement verified without one fails closed. A stateless key verifies
/// with or without a guard.
///
/// # Errors
///
/// Reports [`MultiproofError::PurposeMismatch`] for a statement of another
/// purpose, [`MultiproofError::NonPqKeyPublication`] for a codec the build
/// does not authorize for publication, the freshness-check error for a
/// position the freshness attribute does not match, and every statement
/// and proof-family error of the statement rules and the signature family
/// rules.
pub fn verify_key_publication_pop(
    mp: &Multiproof,
    position: &freshness::PositionContext,
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    verify_statement(mp, Purpose::KeyPublicationAuthorization, position, guard)
}

/// verify a statement's authorization proof-of-possession
///
/// The entry point for a key's authorization entry. The statement must
/// carry the log-event-authorization purpose, and its proof-system codec
/// must be authorized for the purpose in this build: the post-quantum
/// codecs in every build, the six classic codecs under the `compat`
/// feature. A codec the build has not authorized rejects closed with
/// [`MultiproofError::NonPqAuthorization`] before any verification work.
///
/// The freshness and proof rules are the key-publication entry point's: see
/// [`verify_key_publication_pop`].
///
/// # Errors
///
/// Reports [`MultiproofError::NonPqAuthorization`] for a codec the build
/// does not authorize, [`MultiproofError::PurposeMismatch`] for a statement
/// of another purpose, and every statement and proof-family error of the
/// statement rules and the signature family rules.
pub fn verify_authorization_pop(
    mp: &Multiproof,
    position: &freshness::PositionContext,
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    verify_statement(mp, Purpose::LogEventAuthorization, position, guard)
}

/// verify a statement's proof through the uniform pipeline
///
/// The native convenience entry of the uniform pipeline: one mechanism
/// verifies both purposes, and the evidence self-identifies its purpose
/// through the container header, so the entry dispatches on the purpose
/// instead of taking one. The canonical sequence runs in the order the
/// checks bind:
///
/// 1. the purpose resolution and the container's statement rules (the
///    decode and attribute-validation steps of the pipeline; the container
///    arrives decoded, and its decode already re-ran the rules);
/// 2. the codec allowlist consult of the resolved purpose;
/// 3. the freshness check against the pending entry's position values;
/// 4. the path binding check ([`crate::update::check_path`]) against the
///    event's claims;
/// 5. the key binding check ([`crate::update::check_key`]) against the
///    published key;
/// 6. the signature check: the `sign-message` challenge derives through
///    the suite program's execution over the evidence sponge and the proof
///    payload verifies over it.
///
/// The seventh step of the pipeline, the policy check, sits outside this
/// native entry: a policy-driven run resolves the pinned verifier program
/// for the event's key path through the program policy
/// ([`crate::policy::ProgramPolicy`], with [`crate::policy::PrefixPolicy`]
/// carrying the delegated key-path entries), pins the program's digest,
/// and derives the `sign-message` challenge from the program run over the
/// executor ([`crate::host::ScriptContext`]); this entry derives the
/// challenge through the canonical default program.
///
/// # Errors
///
/// Reports the purpose consult's named error for a codec the build does
/// not authorize for the resolved purpose, the freshness-check error for a
/// position the freshness attribute does not match, the binding-check
/// errors of [`crate::update::check_path`] and
/// [`crate::update::check_key`], and every statement and proof-family
/// error of the statement rules and the signature family rules.
pub fn verify_evidence(
    mp: &Multiproof,
    update: &UpdateContext,
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    // the freshness gate the evidence operations of the script surface
    // share: the header purpose, the statement rules, the purpose's codec
    // allowlist consult, and the freshness attribute against the pending
    // entry
    freshness_gate(mp, &update.position())?;
    // the binding checks bind the evidence's claims to the event
    crate::update::check_path(mp, update)?;
    crate::update::check_key(mp, update)?;

    // the signature check binds the proof payload to the challenge the
    // suite program derives over the evidence's absorb history
    let challenge = program::statement_challenge(mp)?;
    verify_proof(mp, &challenge, guard)
}

/// verify an evidence container of either role through the uniform pipeline
///
/// The policy-driven entry of the uniform pipeline: `policy` resolves the
/// pinned verifier program the event's key path drives, `evidence` is the
/// evidence container, and `context` is the proposed update event's
/// record. The canonical sequence runs in the order the checks bind:
///
/// 1. the purpose resolution and the container's statement rules (the
///    decode and attribute-validation steps of the pipeline; the container
///    arrives decoded, and its decode already re-ran the rules);
/// 2. the codec allowlist consult of the resolved purpose;
/// 3. the freshness check against the pending entry's position values;
/// 4. the path binding check ([`crate::update::check_path`]) against the
///    event's claims;
/// 5. the key binding check ([`crate::update::check_key`]) against the
///    published key;
/// 6. the program run: the policy consult resolves the pinned verifier
///    program for the event's key path and the pin check compares its
///    digest before execution; the program run derives the `sign-message`
///    challenge over the evidence sponge. A pinned program that carries a
///    declared-slot check instruction rejects before its run — those
///    checks ride the declared-slot surface of the governing declaration
///    — and a consult that selects nothing derives the challenge through
///    the canonical default program instead;
/// 7. the family verification: the proof payload verifies under its
///    family's rules for the recorded challenge;
/// 8. the one-time guard recording through the stateful-key bookkeeping.
///
/// The policy consult selects by key-path prefix: the entry whose prefix
/// is the longest match of the event's key path selects, an earlier entry
/// wins an equal-length tie, and a key path no entry prefixes selects the
/// canonical default program. A program the run rejects — a wrong role, a
/// data id its resolvers serve to no value, a declared-slot check
/// instruction, or a squeeze outside the canonical `sign-message`
/// specification — rejects the verification fail closed.
///
/// # Errors
///
/// Reports the purpose consult's named error for a codec the build does
/// not authorize for the resolved purpose, the freshness-check error for
/// a position the freshness attribute does not match, the binding-check
/// errors of [`crate::update::check_path`] and
/// [`crate::update::check_key`], the pin-check error of a descriptor
/// whose digest does not match its program bytes, the run-rejection error
/// of a program run the executor rejects, and every statement and
/// proof-family error of the statement rules and the signature family
/// rules.
pub fn verify(
    policy: &policy::ProgramPolicy,
    evidence: &Multiproof,
    context: &UpdateContext,
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    // the header purpose and the statement rules, then the purpose's codec
    // allowlist consult
    evidence.validate_statement()?;
    allowlist::authorize_purpose(evidence.purpose(), evidence.codec())?;

    // the freshness check against the pending entry's position values
    freshness::check_freshness(evidence, &context.position())?;

    // the binding checks bind the evidence's claims to the event
    crate::update::check_path(evidence, context)?;
    crate::update::check_key(evidence, context)?;

    // the program run: the policy consult resolves the pinned program for
    // the event's key path, and a consult that selects nothing derives the
    // challenge through the canonical default program
    let challenge = match policy.select(&context.published_path) {
        None => program::statement_challenge(evidence)?,
        Some(descriptor) => {
            descriptor.check()?;
            policy_run_challenge(&descriptor.program, evidence, context)?
        }
    };

    // the family verification and the one-time guard recording
    verify_proof(evidence, &challenge, guard)
}

/// run the pinned verifier program of a policy consult and return its
/// recorded `sign-message` squeeze
///
/// The run executes against one dedicated run context the executor binds:
/// a bare prover run seeds the context's empty deposit table, the
/// executor-prepended open is the run's first instruction, and the
/// program's absorb steps resolve over the evidence container and the
/// update record, and its challenge steps record their squeezes. A pinned
/// program that opens a deposit table of its own or that carries a
/// proof-family check instruction — `check-signature`, `check-evidence`,
/// `verify-family`, `check-combined-signature`, or
/// `check-detached-signature` — rejects before the run completes: the
/// table open belongs to the pipeline, and those instructions verify
/// proof-family material this run carries no governing declaration, no
/// pushed values, and no canonical container for. The run's recorded
/// squeeze carries the challenge the family verification binds the proof
/// payload against: the label must be the `sign-message` label and the
/// squeeze must carry its canonical 32 octets, so a program that squeezes
/// anything else into the pipeline's challenge slot rejects.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the program
/// carries a declared-slot check instruction, when the run rejects, or
/// when the run records no canonical `sign-message` squeeze.
fn policy_run_challenge(
    program: &Program,
    evidence: &Multiproof,
    context: &UpdateContext,
) -> Result<[u8; 32], Error> {
    for instruction in program.instructions() {
        match instruction {
            Instruction::CheckSignature { .. }
            | Instruction::CheckEvidence { .. }
            | Instruction::VerifyFamily { .. }
            | Instruction::CheckCombinedSignature { .. }
            | Instruction::CheckDetachedSignature { .. } => {
                return Err(MultiproofError::InvalidProofPayload(
                    "the policy program carries proof-family checks",
                )
                .into());
            }
            _ => {}
        }
    }
    let mut run_context = host::ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "pipeline/".to_string(),
        context.log_vlad.clone(),
        context.update_content.clone(),
        Declaration::default(),
    );
    // the empty deposit table: the bare prover run records the table the
    // executor-prepended open loads
    let seeding = Program::new(ProgramRole::Prover, Vec::new())
        .map_err(|_| MultiproofError::InvalidProofPayload("the pipeline context cannot seed"))?;
    run_context
        .run_prover_program(
            "pipeline",
            &seeding,
            None,
            None,
            &host::SuppliedValues::new(),
        )
        .map_err(|_| MultiproofError::InvalidProofPayload("the pipeline context cannot seed"))?;
    // the open is the run's first instruction: the program's own steps
    // follow it, and a program that opens its own table puts a second open
    // behind the pipeline's and rejects
    let mut opened_instructions = vec![Instruction::Open];
    opened_instructions.extend(program.instructions().iter().cloned());
    let opened = Program::new(ProgramRole::Verifier, opened_instructions)
        .map_err(|_| MultiproofError::InvalidProofPayload("the policy program cannot open"))?;
    run_context
        .run_verifier_program(
            "pipeline",
            &opened,
            Some(evidence),
            context,
            &host::SuppliedValues::new(),
            None,
            None,
        )
        .map_err(|_| MultiproofError::InvalidProofPayload("the policy program's run rejects"))?;
    let (label, bytes) =
        run_context
            .recorded_squeeze()
            .ok_or(MultiproofError::InvalidProofPayload(
                "the policy program squeezes no sign-message challenge",
            ))?;
    if label != SIGN_MESSAGE_LABEL || bytes.len() != SIGN_MESSAGE_LEN {
        return Err(MultiproofError::InvalidProofPayload(
            "the policy program squeezes no sign-message challenge",
        )
        .into());
    }
    let mut challenge = [0u8; SIGN_MESSAGE_LEN];
    challenge.copy_from_slice(bytes);
    Ok(challenge)
}

/// the ordered declaration run's outcome
///
/// The outcome carries the run's check count, the checks the run consumed
/// under the `check-evidence` semantics. For a governing script's
/// conformant call order the count is the declared check position of the
/// check that succeeded, which is the count the winner rules of the
/// provenance-log protocol compare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeclarationRun {
    /// a declared check succeeded at the run's check count
    Succeeded(usize),
    /// no declared check succeeded: the run consumed the reported count
    Rejected(usize),
}

/// run the ordered declaration over the run's evidence slots
///
/// The declaration of a multi-check verification script is the ordered
/// coverage contract of the run: the slot at index `k` is the declared
/// check at check position `k`, and the run walks the declared positions
/// in declaration order, which is the governing script's call order. The
/// `evidence` slots carry the run's evidence blobs in that order, `None`
/// for a declared slot whose entry carries no blob.
///
/// The run applies the `check-evidence` semantics fail closed:
///
/// - a declared slot whose entry carries the evidence blob verifies
///   through the native pipeline, and a false verdict consumes one from
///   the run's check count;
/// - a declared slot whose entry carries no blob is a failed check, and
///   it consumes one from the run's check count;
/// - evidence that no declared slot admits, and a blob that does not
///   decode, is undeclared: the check fails closed and consumes no count.
///
/// A verdict the pipeline backs ends the run, so no further check runs.
/// The run is single-pass in declaration order: a feed longer than the
/// declaration rides no declared slot past it. The evidence blob of a
/// declared slot rides the first slot in declaration order that admits
/// its kind and codec classification
/// ([`Declaration::matched_evidence_slot`]), so for a governing script's
/// conformant call order the run's consumed check count is the declared
/// check position of the check that succeeded.
///
/// The script host carries the run's check bound against its own counter;
/// the declaration's slot bound of [`crate::MAX_SLOTS`] bounds the walk,
/// so the run terminates on every declaration.
#[must_use]
pub fn verify_declaration(
    declaration: &Declaration,
    update: &UpdateContext,
    evidence: &[Option<&[u8]>],
    mut guard: Option<&mut SignStateGuard>,
) -> DeclarationRun {
    let mut consumed = 0usize;
    for position in 0..declaration.slots().len() {
        match evidence.get(position).copied().flatten() {
            // a declared slot whose entry carries no blob is a failed
            // check, and it consumes one
            None => consumed += 1,
            Some(blob) => {
                // evidence that no declared slot admits, and a blob that
                // does not decode, is undeclared: the check fails closed
                // and consumes no count
                let Ok(multiproof) = Multiproof::try_from(blob) else {
                    continue;
                };
                if declaration.matched_evidence_slot(&multiproof).is_none() {
                    continue;
                }
                // a verdict the pipeline backs ends the run; a false
                // verdict consumes one and the walk carries on
                if verify_evidence(&multiproof, update, guard.as_deref_mut()).is_ok() {
                    return DeclarationRun::Succeeded(consumed);
                }
                consumed += 1;
            }
        }
    }
    DeclarationRun::Rejected(consumed)
}

/// the freshness gate of the uniform pipeline's verification entries
///
/// The evidence self-identifies its purpose, and the purpose consults its
/// own codec allowlist before any verification work: the container's
/// statement rules, the codec allowlist consult of the header purpose, and
/// the freshness check against the pending entry's position values. The
/// evidence operations of the script surface run the same gate alone
/// before their binding steps.
pub(crate) fn freshness_gate(
    mp: &Multiproof,
    position: &freshness::PositionContext,
) -> Result<(), Error> {
    mp.validate_statement()?;
    allowlist::authorize_purpose(mp.purpose(), mp.codec())?;
    freshness::check_freshness(mp, position)
}

/// the shared verification flow of the two purpose entry points
///
/// Rules run in the order they bind: the statement's purpose first, the
/// purpose's allowlist consult, the position freshness, the statement
/// transcript (which validates the full statement and absorbs the fourteen
/// protocol steps), and the proof rules of the statement's proof family.
fn verify_statement(
    mp: &Multiproof,
    expected: Purpose,
    position: &freshness::PositionContext,
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    // the purpose the statement carries must be the purpose this entry
    // point verifies: a key-publication verifier never accepts a
    // log-event-authorization statement, and the reverse
    let found = mp.purpose();
    if found != expected {
        return Err(MultiproofError::PurposeMismatch { expected, found }.into());
    }

    // each statement purpose consults the build's allowlist before any
    // verification work happens at all
    match expected {
        Purpose::LogEventAuthorization => allowlist::authorize_log_event(mp.codec())?,
        Purpose::KeyPublicationAuthorization => allowlist::authorize_key_publication(mp.codec())?,
        Purpose::SiteLocal(_) => {}
    }

    // the freshness attribute binds the statement to the caller's position
    freshness::check_freshness(mp, position)?;

    // the `sign-message` challenge derives over the suite program's absorb
    // history: the statement rules validate inside the execution, and the
    // specialization steps of the family ride the suite program like every
    // other absorb step
    let challenge = program::statement_challenge(mp)?;

    // the proof rules bind the statement's proof payload to that challenge
    verify_proof(mp, &challenge, guard)
}

/// the `sign-message` challenge of a statement over a prepared transcript
///
/// The caller's transcript carries the base absorb history of the
/// statement — the fourteen labeled steps of
/// [`crate::transcript::statement_steps`]. The suite program's remaining
/// absorb steps — the absorb instructions outside the base fourteen, the
/// XEdDSA suite's two key-point specialization steps — absorb on top of
/// it, and the `sign-message` squeeze replays over the completed history.
/// The specialization steps ride the suite program like every other step,
/// so one suite rule covers the base and the specialized suites alike,
/// and a re-derivation over that one function replays the identity
/// challenge between prover and verifier.
///
/// # Errors
///
/// Reports the point-validation errors of the family's suite steps and
/// the transparent multisponge error of a failed squeeze.
pub fn sign_message_challenge(
    mp: &Multiproof,
    transcript: &mut Multisponge,
) -> Result<[u8; 32], Error> {
    for instruction in program::statement_program(mp).instructions() {
        match instruction {
            Instruction::Absorb { data_id } => {
                // the caller's transcript already carries the base steps:
                // the suite's extra steps replay on top of them
                if program::STEP_LABELS.contains(&data_id.as_slice()) {
                    continue;
                }
                let value = program::resolve(mp, data_id)?;
                transcript.append_label(data_id, &value);
            }
            // the squeeze ends the replay: the canonical program carries
            // it last, and the caller squeezes over the completed history
            Instruction::Challenge { .. } => break,
            // the canonical statement sponge carries no stage or check
            // steps, and the suite programs never do
            _ => {
                return Err(MultiproofError::InvalidProofPayload(
                    "the statement program carries only absorb and challenge steps",
                )
                .into());
            }
        }
    }
    let mut challenge = [0u8; 32];
    transcript.challenge_bytes(SIGN_MESSAGE_LABEL, &mut challenge)?;
    Ok(challenge)
}

/// the signature check step of the uniform pipeline
///
/// The proof payload verifies for a caller-derived challenge under the
/// statement's proof family: the dispatch resolves the family from the
/// container header, so the family payload's rules stay with the family
/// whose payload carries them. The signed-challenge family verifies the
/// XEdDSA codecs under their own strict rule set and the signature codecs
/// as a multi-sig payload over the challenge bytes. The built-in dispatch
/// takes the signed-challenge family only: a container of the mpcith
/// family or of a site-local family rejects with
/// [`MultiproofError::UnsupportedProofCodec`].
/// A stateful signing key requires the caller's [`SignStateGuard`] as the
/// statement rules require it, and a stateless key verifies with or
/// without one.
///
/// # Errors
///
/// Reports [`MultiproofError::UnsupportedProofCodec`] for a codec outside
/// a built-in family's rules, [`MultiproofError::StatefulKeyUnguarded`]
/// for a stateful signature presented without its guard, and the
/// multi-key, multi-sig, and statement errors the family verification
/// rules report.
pub fn verify_proof(
    mp: &Multiproof,
    challenge: &[u8; 32],
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    match mp.family() {
        Family::SignedChallenge => {
            if xeddsa::is_xeddsa_codec(mp.codec()) {
                xeddsa::verify(mp, challenge)
            } else {
                signature::verify(mp, challenge, guard)
            }
        }
        Family::Mpcith | Family::SiteLocal(_) => {
            Err(MultiproofError::UnsupportedProofCodec(mp.codec()).into())
        }
    }
}

/// the stateful-key guard of signature-family verification
///
/// The verifier-side bookkeeper for the leaf consumption of the XMSS and
/// Lamport-Merkle codecs. Each stateful verification records the leaf index
/// the signature consumed against the public-key material the statement
/// publishes, and the guard rejects what the bookkeeping rules reject:
///
/// ```text
/// already recorded for the key, any role    -> StatefulLeafReuse
/// not above the highest recorded for a key  -> StatefulLeafRegression
/// stateful signature without a guard at all -> StatefulKeyUnguarded
/// ```
///
/// Both keyed rules apply per public-key material: two statements over two
/// Multikey encodings of one key hold one shared consumption record.
///
/// A failed verification rolls its recorded entry back, so the guard only
/// holds entries a signature backed. Rollback restores exactly the removed
/// index: entries the key earned before it stay, and an emptied key drops
/// out of the guard entirely. The stateless codecs never touch the guard.
///
/// The record and rollback operations are public because the verifying
/// site is the owner of the consumption record: the site records the
/// one-time state position an accepted statement consumed against the
/// declared key, one record per declared key, and the site uses that record
/// to reject a reuse before any winner comparison runs. The export and
/// import operations carry the record across process boundaries: the export
/// serializes the consumed positions in a canonical byte form, and the
/// import merges a serialized record into the guard, so a record an earlier
/// process consumed stays consumed. The consumption query reports whether a
/// key's material already carries a consumed position, which is the reuse
/// check the site applies before any comparison.
#[derive(Debug, Default)]
pub struct SignStateGuard {
    /// per public-key material bytes: the set of leaf indexes the verifier
    /// has backed for that key, kept sorted so the highest backed index is
    /// the last element
    used: BTreeMap<Vec<u8>, BTreeSet<u64>>,
}

impl SignStateGuard {
    /// create an empty guard
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// record a leaf consumption for a key's material
    ///
    /// The verifying site records the one-time state position an accepted
    /// statement consumed; the signature-family verification records the
    /// leaf index a backed signature consumed. One record per declared key
    /// is the reuse-rejection duty of the site.
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::StatefulLeafReuse`] when the guard
    /// already recorded the index for the key, and
    /// [`MultiproofError::StatefulLeafRegression`] when the index is not
    /// above the highest index recorded for the key. A rejected index is
    /// not recorded.
    pub fn record(&mut self, key: Vec<u8>, index: u64) -> Result<(), MultiproofError> {
        let consumed = self.used.entry(key).or_default();
        if consumed.contains(&index) {
            return Err(MultiproofError::StatefulLeafReuse(index));
        }
        if let Some(&highest) = consumed.iter().next_back()
            && index < highest
        {
            return Err(MultiproofError::StatefulLeafRegression(index));
        }
        consumed.insert(index);
        Ok(())
    }

    /// roll a recorded leaf consumption back
    ///
    /// A verification failure leaves the tentatively recorded index backed
    /// by nothing, so the record drops out again. Removing the index leaves
    /// the key's remaining entries untouched, and an emptied key drops out
    /// of the guard entirely.
    pub fn rollback(&mut self, key: &[u8], index: u64) {
        if let Some(consumed) = self.used.get_mut(key) {
            consumed.remove(&index);
            if consumed.is_empty() {
                self.used.remove(key);
            }
        }
    }

    /// the consumption query: whether the key's material carries a consumed
    /// position
    ///
    /// The site applies this query before any comparison runs: a declared
    /// key whose material already carries the consumed one-time state
    /// position is a reuse, and a reuse rejects before the winner rules
    /// compare anything.
    #[must_use]
    pub fn consumed_position(&self, key: &[u8], position: u64) -> bool {
        self.used
            .get(key)
            .is_some_and(|consumed| consumed.contains(&position))
    }

    /// serialize the consumed positions of the whole guard
    ///
    /// The export is the canonical byte form the site persists: the varuint
    /// count of the keys, then per key in ascending key-byte order the
    /// varbytes key, the varuint count of the consumed positions, and the
    /// positions as ascending varuints. The site imports the blob into a
    /// fresh guard when it restores its record.
    #[must_use]
    pub fn export(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.used.len().saturating_mul(72));
        out.extend_from_slice(&Vec::from(Varuint(self.used.len() as u64)));
        for (key, consumed) in &self.used {
            out.extend_from_slice(&Varbytes::new(key.clone()).encode_into());
            out.extend_from_slice(&Vec::from(Varuint(consumed.len() as u64)));
            for &position in consumed {
                out.extend_from_slice(&Vec::from(Varuint(position)));
            }
        }
        out
    }

    /// merge a serialized consumption record into the guard
    ///
    /// The import adds every key and position the blob carries to the
    /// guard's own record: consumed state can only grow, so an import never
    /// drops a position the guard already holds. Key bytes and positions
    /// decode in the export's canonical form, and a duplicate key or a
    /// duplicate position in the blob is malformed.
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::StatefulGuardInvalid`] for any framing
    /// failure: a missing count, truncated bytes, a duplicate key, a
    /// duplicate position, or trailing bytes. A rejected import leaves the
    /// guard unchanged.
    pub fn import(&mut self, blob: &[u8]) -> Result<(), MultiproofError> {
        let mut rest = blob;
        let key_count = read_guard_varuint(&mut rest)?;
        let mut imported: BTreeMap<Vec<u8>, BTreeSet<u64>> = BTreeMap::new();
        for _ in 0..key_count {
            let (key, tail) = read_guard_varbytes(rest)?;
            rest = tail;
            if imported.contains_key(&key) {
                return Err(MultiproofError::StatefulGuardInvalid);
            }
            let mut positions = BTreeSet::new();
            let position_count = read_guard_varuint(&mut rest)?;
            for _ in 0..position_count {
                let position = read_guard_varuint(&mut rest)?;
                if !positions.insert(position) {
                    return Err(MultiproofError::StatefulGuardInvalid);
                }
            }
            imported.insert(key, positions);
        }
        if !rest.is_empty() {
            return Err(MultiproofError::StatefulGuardInvalid);
        }
        for (key, mut positions) in imported {
            let entry = self.used.entry(key).or_default();
            entry.append(&mut positions);
        }
        Ok(())
    }
}

/// read one varuint from a guard-state decode cursor
///
/// The cursor advances past the varuint's bytes on success. The guard state
/// is a serialized consumption record, so every scalar rides varuint
/// framing, and any decode failure is a malformed record.
fn read_guard_varuint(cursor: &mut &[u8]) -> Result<u64, MultiproofError> {
    let (value, rest) = Varuint::<u64>::try_decode_from(cursor)
        .map_err(|_| MultiproofError::StatefulGuardInvalid)?;
    *cursor = rest;
    Ok(value.to_inner())
}

/// read one varbytes key blob from a guard-state decode cursor
fn read_guard_varbytes(bytes: &[u8]) -> Result<(Vec<u8>, &[u8]), MultiproofError> {
    let (length, rest) = Varuint::<u64>::try_decode_from(bytes)
        .map_err(|_| MultiproofError::StatefulGuardInvalid)?;
    let length = length.to_inner() as usize;
    if rest.len() < length {
        return Err(MultiproofError::StatefulGuardInvalid);
    }
    let (key, tail) = rest.split_at(length);
    Ok((key.to_vec(), tail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use crate::role::null_link;
    use crate::{Family, Purpose, Role, SchemeClass, Slot};
    use multi_codec::Codec;
    use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
    use multi_sponge::SpongeMode;

    #[test]
    fn test_guard_records_a_leaf_once() {
        let mut guard = SignStateGuard::new();
        let key = vec![7u8; 32];
        guard.record(key.clone(), 0).unwrap();
        // the same leaf rejects as a reuse
        assert!(matches!(
            guard.record(key.clone(), 0),
            Err(MultiproofError::StatefulLeafReuse(0))
        ));
        // a higher leaf records
        guard.record(key.clone(), 1).unwrap();
        // an old leaf rejects as a reuse even after newer leaves
        assert!(matches!(
            guard.record(key.clone(), 0),
            Err(MultiproofError::StatefulLeafReuse(0))
        ));
    }

    #[test]
    fn test_guard_rejects_regression() {
        let mut guard = SignStateGuard::new();
        let key = vec![7u8; 32];
        guard.record(key.clone(), 5).unwrap();
        // below the highest backed index, unused though it may be, rejects
        assert!(matches!(
            guard.record(key.clone(), 3),
            Err(MultiproofError::StatefulLeafRegression(3))
        ));
        // a rejected index is not recorded: the same index after the
        // highest moves up records cleanly
        guard.record(key.clone(), 6).unwrap();
        let _ = guard.record(key.clone(), 3).unwrap_err();
        assert!(matches!(
            guard.record(key.clone(), 3),
            Err(MultiproofError::StatefulLeafRegression(3))
        ));
        guard.record(key.clone(), 7).unwrap();
        let _ = guard.record(key, 3).unwrap_err();
    }

    #[test]
    fn test_guard_keys_are_independent() {
        let mut guard = SignStateGuard::new();
        let a = vec![1u8; 32];
        let b = vec![2u8; 32];
        guard.record(a.clone(), 5).unwrap();
        // another key's consumption record is its own
        guard.record(b.clone(), 0).unwrap();
        guard.record(b, 5).unwrap();
        let _ = guard.record(a, 5).unwrap_err();
    }

    #[test]
    fn test_guard_rollback_restores_exactly() {
        let mut guard = SignStateGuard::new();
        let key = vec![9u8; 32];
        guard.record(key.clone(), 3).unwrap();
        guard.record(key.clone(), 8).unwrap();
        guard.rollback(&key, 8);
        // the rolled-back index records again: every trace of it is gone
        guard.record(key.clone(), 8).unwrap();
        // entries the key earned before the rollback stay
        let _ = guard.record(key, 3).unwrap_err();
    }

    #[test]
    fn test_guard_rollback_empties_the_key() {
        let mut guard = SignStateGuard::new();
        let key = vec![9u8; 32];
        guard.record(key.clone(), 3).unwrap();
        guard.rollback(&key, 3);
        // with the only entry gone, the whole record for the key is gone:
        // even the regression rule no longer applies
        guard.record(key.clone(), 0).unwrap();
        guard.record(key, 3).unwrap();
    }

    /// the fixed Ed25519 secret key and its public key
    ///
    /// The seed is a fixed fixture: Ed25519 derives its keypair purely from
    /// the 32 seed bytes, so the keypair is the same in every build.
    fn ed25519_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new_from_seed(Codec::Ed25519Priv, &[0x42u8; 32])
            .unwrap()
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// the fixed ML-DSA-65 secret key and its public key
    ///
    /// The seed is a fixed fixture: ML-DSA expands the 32-byte seed
    /// deterministically, so the keypair is the same in every build, and
    /// the codec is post-quantum, so the key-publication gate admits it in
    /// every build.
    fn ml_dsa_65_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// the fixed position context of the verifier tests
    ///
    /// The host-owned freshness inputs carry fixed values: the fields
    /// fold into the derivation, so any fixed value keeps every fixture
    /// deterministic. The links carry the null link: all three link
    /// attributes of a genesis position compare equal this way.
    fn position() -> freshness::PositionContext {
        freshness::PositionContext {
            log_genesis_link: null_link(),
            prev_link: null_link(),
            seqno: 42,
            lipmaa_link: null_link(),
            entry_version: 1,
            protocol_version: 1,
            subject: b"verifier-test-subject".to_vec(),
            log_vlad: b"verifier-test log vlad".to_vec(),
            update_content: b"verifier-test proposal content".to_vec(),
        }
    }

    /// build a key-publication statement for the key pair
    ///
    /// The family payload is the wire bytes of `ms`; every other attribute
    /// is fixed, with the statement's proof-system codec and scheme suite
    /// naming the signing class of the key. The statement validates at
    /// build, which is the same validation the verifier re-runs through
    /// the suite program execution.
    fn key_publication_statement(
        public: &Multikey,
        ms: &multi_sig::Multisig,
        suite: &str,
    ) -> Multiproof {
        let key_wire = Vec::from(public.clone());
        Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_comment("verifier unit statement")
        .with_payload(Vec::from(ms.clone()))
        .with_key_algorithm(public.codec())
        .with_public_key(&key_wire)
        .with_context(b"verifier-unit")
        .with_subject(b"verifier-test-subject")
        .with_freshness(&position().derive_freshness().unwrap())
        .with_scheme_suite(suite)
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap()
    }

    /// sign the `sign-message` challenge of a proof-free statement
    ///
    /// The same flow the prover uses: the statement carries a placeholder
    /// proof payload while the challenge derives, the secret key signs the
    /// challenge, and the caller rebuilds the statement around the real
    /// signature. The placeholder only fills the mandatory attribute slot;
    /// the transcript binds the proof-free statement.
    fn sign_statement_challenge(secret: &Multikey, statement: &Multiproof) -> multi_sig::Multisig {
        let challenge = program::statement_challenge(statement).unwrap();
        MultikeyViewBuilder::new(secret)
            .sign()
            .build()
            .unwrap()
            .sign(&challenge, false, None)
            .unwrap()
    }

    #[test]
    fn test_key_publication_round_trip_ml_dsa_65() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();

        // a placeholder statement derives the challenge
        let placeholder = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_comment("verifier unit statement")
        .with_payload(vec![0u8; 1])
        .with_key_algorithm(Codec::MlDsa65Pub)
        .with_public_key(&Vec::from(public.clone()))
        .with_context(b"verifier-unit")
        .with_subject(b"verifier-test-subject")
        .with_freshness(&position.derive_freshness().unwrap())
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        let ms = sign_statement_challenge(&secret, &placeholder);

        // the real statement carries the signed challenge as its proof
        let statement = key_publication_statement(&public, &ms, "ml-dsa-65-v1");
        let mut guard = SignStateGuard::new();
        verify_key_publication_pop(&statement, &position, Some(&mut guard)).unwrap();
        // a stateless key needs no guard
        verify_key_publication_pop(&statement, &position, None).unwrap();
    }

    #[test]
    fn test_key_publication_rejects_a_tampered_proof() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let placeholder = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_comment("verifier unit statement")
        .with_payload(vec![0u8; 1])
        .with_key_algorithm(Codec::MlDsa65Pub)
        .with_public_key(&Vec::from(public.clone()))
        .with_context(b"verifier-unit")
        .with_subject(b"verifier-test-subject")
        .with_freshness(&position.derive_freshness().unwrap())
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        let mut ms = sign_statement_challenge(&secret, &placeholder);

        // a flipped signature byte fails the cryptographic verify while
        // every framing rule still holds: the tampered multisig decodes,
        // canonically re-encodes, and matches the statement's codecs, so
        // the failure surface is the signature check alone
        let sig_attr = ms
            .attributes
            .get_mut(&multi_sig::AttrId::SigData)
            .expect("the signature carried signature data");
        sig_attr[10] ^= 0x01;
        let statement = key_publication_statement(&public, &ms, "ml-dsa-65-v1");
        let err = verify_key_publication_pop(&statement, &position, None).unwrap_err();
        assert!(
            !matches!(
                err,
                Error::Multiproof(MultiproofError::PurposeMismatch { .. })
            ) && !matches!(
                err,
                Error::Multiproof(MultiproofError::CodecMismatch { .. })
            ),
            "the tampered statement reached the cryptographic verify: {err:?}"
        );
    }

    #[test]
    fn test_purpose_mismatch() {
        let (_, public) = ed25519_keypair();
        let position = position();
        // a log-event-authorization statement through the key-publication
        // entry point rejects with the named purpose error before any
        // further rule
        let statement = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment("verifier unit statement")
        .with_payload(vec![0u8; 1])
        .with_key_algorithm(Codec::Ed25519Pub)
        .with_public_key(&Vec::from(public.clone()))
        .with_freshness(&position.derive_freshness().unwrap())
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        let err = verify_key_publication_pop(&statement, &position, None).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::PurposeMismatch {
                    expected: Purpose::KeyPublicationAuthorization,
                    found: Purpose::LogEventAuthorization,
                })
            ),
            "expected PurposeMismatch, got {err:?}"
        );
        // and the reverse direction: a key-publication statement through the
        // authorization entry point
        let statement = key_publication_statement(
            &public,
            &multi_sig::Builder::new(Codec::EddsaMsig)
                .with_message_bytes(&[0u8; 32])
                .with_signature_bytes(&[0u8; 64])
                .try_build()
                .unwrap(),
            "eddsa-msig-v1",
        );
        let err = verify_authorization_pop(&statement, &position, None).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::PurposeMismatch {
                    expected: Purpose::LogEventAuthorization,
                    found: Purpose::KeyPublicationAuthorization,
                })
            ),
            "expected PurposeMismatch, got {err:?}"
        );
    }

    #[cfg(not(feature = "compat"))]
    #[test]
    fn test_authorization_rejects_a_classic_codec_without_the_feature() {
        let (_, public) = ed25519_keypair();
        let position = position();
        // the EddsaMsig codec is a compat codec: without the feature the
        // authorization entry point rejects the statement closed, before
        // freshness and proof rules run
        let statement = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment("verifier unit statement")
        .with_payload(vec![0u8; 1])
        .with_key_algorithm(Codec::Ed25519Pub)
        .with_public_key(&Vec::from(public.clone()))
        .with_freshness(&position.derive_freshness().unwrap())
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        let err = verify_authorization_pop(&statement, &position, None).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::NonPqAuthorization(Codec::EddsaMsig))
            ),
            "expected NonPqAuthorization, got {err:?}"
        );
    }

    #[test]
    fn test_stateful_key_unguarded_fails_closed() {
        let position = position();
        let ms = multi_sig::Builder::new(Codec::LamportMerkleBlake3256Sig)
            .with_message_bytes(&[0u8; 32])
            .with_signature_bytes(&[0x01, 0x03, 0xAA])
            .try_build()
            .unwrap();
        // a Lamport-Merkle public key wire of the matching codec: no key
        // parsing happens, the unguarded rejection fires before it
        let key = multi_key::Builder::new(Codec::LamportMerkleBlake3256Pub)
            .with_key_bytes(&[0x01u8; 64])
            .try_build()
            .unwrap();
        let key_wire = Vec::from(key);
        let statement = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_comment("verifier unit statement")
        .with_payload(Vec::from(ms))
        .with_key_algorithm(Codec::LamportMerkleBlake3256Pub)
        .with_public_key(&key_wire)
        .with_context(b"verifier-unit")
        .with_subject(b"verifier-test-subject")
        .with_freshness(&position.derive_freshness().unwrap())
        .with_scheme_suite("lamport-merkle-blake3-256-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();
        // no guard at all fails closed before key parsing and crypto
        let err = verify_key_publication_pop(&statement, &position, None).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::StatefulKeyUnguarded(
                    Codec::LamportMerkleBlake3256Sig
                ))
            ),
            "expected StatefulKeyUnguarded, got {err:?}"
        );
    }

    /// the update context a hand-built proposed update event carries
    ///
    /// The position fields come from the tests' fixed position, and the
    /// event publishes `public` on the fixed key path.
    fn update_context(position: &freshness::PositionContext, public: &Multikey) -> UpdateContext {
        UpdateContext {
            subject: position.subject.clone(),
            seqno: position.seqno,
            prev_link: position.prev_link.clone(),
            lipmaa_link: position.lipmaa_link.clone(),
            log_genesis_link: position.log_genesis_link.clone(),
            entry_version: position.entry_version,
            protocol_version: position.protocol_version,
            published_key: Vec::from(public.clone()),
            published_path: "verifier-unit/published-path".to_string(),
            log_vlad: position.log_vlad.clone(),
            update_content: position.update_content.clone(),
        }
    }

    #[test]
    fn test_verify_evidence_runs_the_uniform_pipeline() {
        // a hand-built proposed update event and its evidence run every
        // step of the canonical sequence: purpose and attribute validation,
        // the codec allowlist consult, freshness, the path and key binding
        // checks, and the signature check
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();
        verify_evidence(&pop.proof, &update, None).unwrap();
        let mut guard = SignStateGuard::new();
        verify_evidence(&pop.proof, &update, Some(&mut guard)).unwrap();

        // the log-event-authorization purpose runs the same mechanism with
        // its own codec consult and its vacuous key binding
        let pop = crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position).unwrap();
        verify_evidence(&pop.proof, &update, None).unwrap();
    }

    #[test]
    fn test_verify_evidence_rejects_a_foreign_binding() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();

        // a foreign subject rejects the binding: the freshness digest folds
        // the subject in, so the failure surfaces first at the freshness
        // check, and [`crate::update::check_path`] covers the subject
        // attribute variant on its own
        let mut foreign = update.clone();
        foreign.subject = b"another-subject".to_vec();
        let err = verify_evidence(&pop.proof, &foreign, None).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::FreshnessMismatch)
        ));

        // an event that publishes another key rejects the key binding
        let (_, other) = ed25519_keypair();
        let mut foreign = update.clone();
        foreign.published_key = Vec::from(other);
        let err = verify_evidence(&pop.proof, &foreign, None).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::KeyBindingMismatch)
        ));

        // an event whose key path the evidence's context does not carry
        // rejects the path binding
        let mut foreign = update.clone();
        foreign.published_path = "another/path".to_string();
        let err = verify_evidence(&pop.proof, &foreign, None).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::PathBindingMismatch)
        ));
    }

    /// the declaration slot the run tests admit evidence through: the
    /// log-event-authorization purpose over the single-signer class,
    /// reusable codecs included, as an extended-governing declaration
    /// admits
    fn single_signer_slot() -> Slot {
        Slot::admitting(
            [Purpose::LogEventAuthorization.id()],
            [SchemeClass::SingleSigner],
            false,
        )
        .unwrap()
    }

    #[test]
    fn test_verify_declaration_reports_the_declared_positions() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position).unwrap();
        let bytes = Vec::from(pop.proof.clone());

        // one declared slot holding a backed verdict: the run succeeds at
        // the count 0
        let one = Declaration::from_slots([single_signer_slot()]).unwrap();
        assert_eq!(
            verify_declaration(&one, &update, &[Some(&bytes)], None),
            DeclarationRun::Succeeded(0)
        );

        // two declared slots holding the evidence at the second: the slot
        // at position 0 fed no blob consumes one, and the run succeeds at
        // the count 1, the succeeded check's declared position
        let two = Declaration::from_slots([single_signer_slot(), single_signer_slot()]).unwrap();
        assert_eq!(
            verify_declaration(&two, &update, &[None, Some(&bytes)], None),
            DeclarationRun::Succeeded(1)
        );

        // a feed shorter than the declaration is a missing blob at every
        // declared slot past it
        let short: [Option<&[u8]>; 2] = [None, None];
        assert_eq!(
            verify_declaration(&two, &update, &short[..1], None),
            DeclarationRun::Rejected(2)
        );

        // a feed longer than the declaration rides nothing past it: the
        // walk is single-pass in declaration order
        let long: [Option<&[u8]>; 3] = [None, Some(&bytes), None];
        assert_eq!(
            verify_declaration(&two, &update, &long, None),
            DeclarationRun::Succeeded(1)
        );
    }

    #[test]
    fn test_verify_declaration_consumes_a_false_verdict() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        // the declared evidence whose freshness folds a foreign subject:
        // the slot admits it, and the pipeline verdict is false
        let mut foreign_position = position.clone();
        foreign_position.subject = b"another-subject".to_vec();
        let foreign_pop =
            crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &foreign_position).unwrap();
        let foreign = Vec::from(foreign_pop.proof.clone());
        let pop = crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position).unwrap();
        let bytes = Vec::from(pop.proof.clone());

        let one = Declaration::from_slots([single_signer_slot()]).unwrap();
        // the false verdict consumes one, and the run rejects
        assert_eq!(
            verify_declaration(&one, &update, &[Some(&foreign)], None),
            DeclarationRun::Rejected(1)
        );
        // a false verdict at position 0 and a backed verdict at position 1:
        // the consumption of the succeeded check is the count 1
        let two = Declaration::from_slots([single_signer_slot(), single_signer_slot()]).unwrap();
        assert_eq!(
            verify_declaration(&two, &update, &[Some(&foreign), Some(&bytes)], None),
            DeclarationRun::Succeeded(1)
        );
    }

    #[test]
    fn test_verify_declaration_fails_closed_on_undeclared_evidence() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position).unwrap();
        let bytes = Vec::from(pop.proof.clone());

        // a one-time-only slot does not admit the reusable-classified
        // codec: the evidence is undeclared and consumes no count
        let one_time_only = Slot::admitting(
            [Purpose::LogEventAuthorization.id()],
            [SchemeClass::SingleSigner],
            true,
        )
        .unwrap();
        let one = Declaration::from_slots([one_time_only]).unwrap();
        assert_eq!(
            verify_declaration(&one, &update, &[Some(&bytes)], None),
            DeclarationRun::Rejected(0)
        );

        // evidence whose kind no slot admits is undeclared the same way
        let publication_pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();
        let publication = Vec::from(publication_pop.proof.clone());
        assert_eq!(
            verify_declaration(&one, &update, &[Some(&publication)], None),
            DeclarationRun::Rejected(0)
        );

        // a blob that does not decode is undeclared too: the declared
        // check around it reports failure and consumes no count, and the
        // backed verdict at the next position succeeds at the count 0
        let two = Declaration::from_slots([single_signer_slot(), single_signer_slot()]).unwrap();
        assert_eq!(
            verify_declaration(
                &two,
                &update,
                &[Some(b"not a container"), Some(&bytes)],
                None
            ),
            DeclarationRun::Succeeded(0)
        );
    }

    #[test]
    fn test_verify_declaration_walks_the_root_pattern() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position).unwrap();
        let bytes = Vec::from(pop.proof.clone());

        // the root pattern declares one-time codec admission in every
        // slot: the reusable-classified evidence rides no declared slot,
        // and the run's count comes from position 0's missing blob alone
        let pattern = Declaration::root_pattern();
        assert_eq!(
            verify_declaration(&pattern, &update, &[None, Some(&bytes)], None),
            DeclarationRun::Rejected(1)
        );
        // the same feed without the undeclared blob consumes one more:
        // the undeclared evidence itself consumed nothing
        assert_eq!(
            verify_declaration(&pattern, &update, &[None, None], None),
            DeclarationRun::Rejected(2)
        );
        // the root pattern's own rules hold in the run's context: the
        // pattern validates and the reusable evidence rides no slot
        pattern.validate_root_pattern().unwrap();
        assert_eq!(pattern.matched_evidence_slot(&pop.proof), None);
    }

    #[test]
    fn test_verify_runs_the_policy_or_the_canonical_program() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();

        // an empty policy consult selects nothing, so the challenge
        // derives through the canonical default program and the entry's
        // verdict matches the native pipeline's on the same evidence
        verify(&policy::ProgramPolicy::new(), &pop.proof, &update, None).unwrap();

        // a policy that pins the canonical default program runs the same
        // absorb-and-squeeze through the executor: the recorded squeeze
        // binds the proof payload as the family verification verifies it
        let policy = policy::ProgramPolicy::new().with_prefix(update.published_path.clone(), {
            multi_transcript::ProgramDescriptor::new(crate::program::default_program())
        });
        verify(&policy, &pop.proof, &update, None).unwrap();
        let mut guard = SignStateGuard::new();
        verify(&policy, &pop.proof, &update, Some(&mut guard)).unwrap();
    }

    #[test]
    fn test_verify_fails_the_pin_and_the_divergent_program() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();

        // a descriptor whose digest does not match its program bytes fails
        // the pin check before any run executes
        let mut tampered =
            multi_transcript::ProgramDescriptor::new(crate::program::default_program());
        tampered.digest[0] ^= 0x01;
        let policy =
            policy::ProgramPolicy::new().with_prefix(update.published_path.clone(), tampered);
        let err = verify(&policy, &pop.proof, &update, None).unwrap_err();
        assert!(matches!(
            err,
            Error::MultiTranscript(multi_transcript::Error::DigestMismatch)
        ));

        // a pinned program whose absorb list drops one canonical step
        // derives a challenge the statement's signature does not carry, so
        // the run executes but the family verification rejects
        let mut instructions: Vec<multi_transcript::Instruction> =
            crate::program::default_program()
                .instructions()
                .iter()
                .take(13)
                .cloned()
                .collect();
        instructions.push(multi_transcript::Instruction::Challenge {
            label: SIGN_MESSAGE_LABEL.to_vec(),
            out_len: SIGN_MESSAGE_LEN,
        });
        let divergent =
            multi_transcript::Program::new(multi_transcript::ProgramRole::Verifier, instructions)
                .unwrap();
        let policy = policy::ProgramPolicy::new().with_prefix(update.published_path.clone(), {
            multi_transcript::ProgramDescriptor::new(divergent)
        });
        let err = verify(&policy, &pop.proof, &update, None).unwrap_err();
        assert!(
            !matches!(err, Error::MultiTranscript(_))
                && !matches!(
                    err,
                    Error::Multiproof(MultiproofError::InvalidProofPayload(_))
                ),
            "the divergent program's rejection surfaces at the family check: {err:?}"
        );

        // an absorb id the run's resolvers serve to no value rejects the
        // run fail closed
        let mut instructions: Vec<multi_transcript::Instruction> =
            crate::program::default_program().instructions().to_vec();
        instructions.push(multi_transcript::Instruction::Absorb {
            data_id: b"pipeline/missing".to_vec(),
        });
        instructions.push(multi_transcript::Instruction::Challenge {
            label: SIGN_MESSAGE_LABEL.to_vec(),
            out_len: SIGN_MESSAGE_LEN,
        });
        let unresolvable =
            multi_transcript::Program::new(multi_transcript::ProgramRole::Verifier, instructions)
                .unwrap();
        let policy = policy::ProgramPolicy::new().with_prefix(update.published_path.clone(), {
            multi_transcript::ProgramDescriptor::new(unresolvable)
        });
        let err = verify(&policy, &pop.proof, &update, None).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the policy program's run rejects",
            ))
        ));
    }

    #[test]
    fn test_verify_rejects_a_policy_program_with_proof_family_checks() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();

        // a pinned program that carries a declared-slot check instruction
        // rejects before its run: the check instructions verify
        // proof-family material, and this run carries no governing
        // declaration, so their verdict semantics ride the declared-slot
        // surface alone
        let checks = [
            multi_transcript::Instruction::CheckSignature {
                key_id: b"pipeline/key".to_vec(),
                label: SIGN_MESSAGE_LABEL.to_vec(),
            },
            multi_transcript::Instruction::CheckEvidence {
                slot_id: b"pipeline/slot".to_vec(),
            },
            multi_transcript::Instruction::VerifyFamily {
                family_id: 0,
                material_ids: b"pipeline/material".to_vec(),
            },
        ];
        for check in checks {
            let mut instructions = crate::program::default_program().instructions().to_vec();
            instructions.push(check.clone());
            let program = multi_transcript::Program::new(
                multi_transcript::ProgramRole::Verifier,
                instructions,
            )
            .unwrap();
            let policy = policy::ProgramPolicy::new().with_prefix(
                update.published_path.clone(),
                multi_transcript::ProgramDescriptor::new(program),
            );
            let err = verify(&policy, &pop.proof, &update, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::InvalidProofPayload(
                        "the policy program carries proof-family checks",
                    ))
                ),
                "the check rejects before the run: {err:?}"
            );
        }
    }

    #[test]
    fn test_verify_rejects_a_policy_program_with_an_open() {
        let (secret, public) = ml_dsa_65_keypair();
        let position = position();
        let update = update_context(&position, &public);
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();

        // a pinned program that opens a deposit table rejects closed here:
        // the pipeline's own open is the run's first instruction, and the
        // program's own open sits behind it, so the run rejects it as the
        // not-first open
        let mut instructions = vec![multi_transcript::Instruction::Open];
        instructions.extend(crate::program::default_program().instructions().to_vec());
        let program =
            multi_transcript::Program::new(multi_transcript::ProgramRole::Verifier, instructions)
                .unwrap();
        let policy = policy::ProgramPolicy::new().with_prefix(
            update.published_path.clone(),
            multi_transcript::ProgramDescriptor::new(program),
        );
        let err = verify(&policy, &pop.proof, &update, None).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidProofPayload(
                    "the policy program's run rejects",
                ))
            ),
            "the pinned open sits behind the pipeline's own open: {err:?}"
        );
    }
}
