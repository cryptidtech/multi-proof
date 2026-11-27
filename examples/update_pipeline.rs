// SPDX-License-Identifier: Apache-2.0

//! Walk the full update pipeline over one proposed update event.
//!
//! The event is a subject whose pending entry publishes a key on a key
//! path. The example builds the event's evidence of both purposes through
//! the native prover: a log-event-authorization evidence and a
//! key-publication-authorization evidence. It then builds the verifier
//! policy container — a [`Role::Verifier`] container whose payload pins
//! the canonical default program — derives the prover counterpart from it,
//! and runs the two program stages over one run context: the prover run
//! absorbs the canonical list and seals, and the paired verifier run opens
//! the seal, re-derives the challenge, and pairs the two checkpoints.
//!
//! The gate consultation resolves the pinned program for the event's key
//! path, and [`verify`] runs the full canonical sequence over each
//! evidence: the statement rules, the purpose allowlist, the freshness
//! gate, the path and key bindings, the policy program run, the family
//! verification, and the one-time guard recording. A policy that selects
//! nothing derives the challenge through the canonical default program
//! instead, and the same evidence verifies either way.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::update::UpdateContext;
use multi_proof::{
    Builder, Declaration, DerivedRun, Family, Multiproof, ProgramPolicy, Purpose, Role,
    ScriptContext, SignStateGuard, SuppliedValues, create_authorization_pop,
    create_key_publication_pop, default_program, derive, verify,
};
use multi_sponge::SpongeMode;
use multi_transcript::{Instruction, Program, ProgramDescriptor, ProgramRole};
use std::collections::BTreeMap;
use std::fmt::Display;

/// the label the paired stages squeeze the pipeline challenge under
fn sign_message_label() -> Vec<u8> {
    default_program()
        .instructions()
        .iter()
        .find_map(|instruction| match instruction {
            Instruction::Challenge { label, .. } => Some(label.clone()),
            _ => None,
        })
        .expect("the canonical default program squeezes one challenge")
}

/// a sha2-256 multihash over fixed bytes, as the example entry's links
/// carry
fn fixed_multihash(data: &[u8]) -> Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// the public key a secret key derives, as the event record publishes it
fn public_key(secret: &Multikey) -> Multikey {
    MultikeyViewBuilder::new(secret)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap()
}

/// the example's proposed update event record
///
/// The subject identity publishes an ML-DSA-65 key on the example key path;
/// the pending entry's position values use fixed example links.
fn update_context(published_key: &Multikey) -> UpdateContext {
    UpdateContext {
        subject: b"example-update-subject".to_vec(),
        seqno: 42,
        prev_link: fixed_multihash(b"example-update previous entry"),
        lipmaa_link: fixed_multihash(b"example-update lipmaa link"),
        log_genesis_link: fixed_multihash(b"example-update genesis entry"),
        entry_version: 1,
        protocol_version: 1,
        published_key: Vec::from(published_key.clone()),
        published_path: "example/published-key-path".to_string(),
        log_vlad: b"example-update log vlad".to_vec(),
        update_content: b"example-update proposal content".to_vec(),
    }
}

/// the verifier policy container over the pinned default program
///
/// A [`Role::Verifier`] container carries the challenge program in its
/// family payload. This one pins the canonical default program, so the
/// derivation copies the canonical absorb list and the `sign-message`
/// challenge specification unchanged, and its purpose names the
/// log-event-authorization semantics the container's key paths gate.
fn policy_container() -> Multiproof {
    Builder::new(
        Role::Verifier,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("update-pipeline verifier container")
    .with_payload(default_program().encode())
    .with_freshness(&[0u8; 32])
    .with_scheme_suite("ml-dsa-65-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .expect("the verifier container builds")
}

/// run the two program stages over one fresh run context
///
/// Stage one runs the derived prover program: the absorb list of the
/// policy container's program resolves over the evidence, the copied
/// challenge specification squeezes at the seal, and the seal checkpoints
/// the run state. Stage two runs the paired verifier program — the seal
/// open ahead of the policy program's own instructions: the open restores
/// the checkpointed state, the re-run absorb list replays the executed
/// history, and the challenge squeeze pairs the two stages. The verifier
/// run's recorded squeeze returns, so the stage pair can compare it
/// against the canonical pipeline challenge.
fn two_stage_run(evidence: &Multiproof, update: &UpdateContext, derived: &DerivedRun) -> Vec<u8> {
    let mut run_context = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "update-pipeline/".to_string(),
        update.log_vlad.clone(),
        update.update_content.clone(),
        Declaration::default(),
    );

    // stage one: the prover run absorbs, squeezes, and seals
    let outcome = run_context
        .run_prover_program(
            "update-pipeline",
            &derived.program,
            Some(evidence),
            None,
            &SuppliedValues::new(),
            derived.challenge.as_ref(),
        )
        .expect("the prover run pairs");
    let prover_challenge = outcome
        .challenge
        .expect("the seal squeezes the sign-message challenge");

    // stage two: the paired verifier run opens and re-derives the
    // challenge
    let mut instructions = vec![Instruction::Open {
        seal_id: b"update-pipeline".to_vec(),
    }];
    instructions.extend(default_program().instructions().iter().cloned());
    let verifier = Program::new(ProgramRole::Verifier, instructions)
        .expect("the paired verifier program builds");
    run_context
        .run_verifier_program(
            "update-pipeline",
            &verifier,
            Some(evidence),
            update,
            &SuppliedValues::new(),
            None,
        )
        .expect("the verifier run pairs");
    let (label, bytes) = run_context
        .recorded_squeeze()
        .expect("the verifier run records its challenge squeeze");
    assert_eq!(
        label,
        sign_message_label(),
        "the paired squeeze carries the canonical label"
    );
    assert_eq!(
        &prover_challenge, bytes,
        "the two stages squeeze one challenge"
    );
    bytes.to_vec()
}

/// print one step's name with its ok state or its failed error
fn show<T, E: Display>(what: &str, result: Result<T, E>) -> Result<T, E> {
    match &result {
        Ok(_) => println!("  {what}: ok"),
        Err(err) => println!("  {what}: failed ({err})"),
    }
    result
}

fn main() {
    // the example key: a stateless post-quantum ML-DSA-65 pair with fixed
    // seed bytes, so the example produces the same keys on every run, and
    // every verification keeps no stateful leaf bookkeeping beyond the one
    // fresh guard it takes
    let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x07u8; 32])
        .try_build()
        .expect("the example secret key builds");
    let public = public_key(&secret);
    let update = update_context(&public);
    let subject = std::str::from_utf8(&update.subject).expect("the example subject is utf-8");
    println!(
        "the example event publishes an ML-DSA-65 key for subject {subject:?} on path {:?} at seqno {}",
        update.published_path, update.seqno
    );

    // the log-event-authorization evidence and the key-publication evidence
    // of the event, built through the native prover: the
    // log-event-authorization purpose takes no context, and the
    // key-publication purpose carries the key path as its context
    let auth = create_authorization_pop(&secret, "ml-dsa-65-v1", &update.position())
        .expect("the log-event-authorization evidence builds");
    let pop = create_key_publication_pop(
        &secret,
        "ml-dsa-65-v1",
        update.published_path.as_bytes(),
        &update.position(),
    )
    .expect("the key-publication evidence builds");
    println!(
        "the prover built the event's log-event-authorization evidence: {} attributes",
        auth.proof.attributes.len()
    );
    println!(
        "the prover built the event's key-publication evidence: {} attributes",
        pop.proof.attributes.len()
    );

    // the verifier policy container and its derived prover counterpart: the
    // derivation is the only source of a prover program, the canonical
    // labels all resolve, so the value checklist is empty
    let derived =
        derive(&policy_container()).expect("the derivation over the verifier container derives");
    let absorb_steps = default_program()
        .instructions()
        .iter()
        .filter(|instruction| matches!(instruction, Instruction::Absorb { .. }))
        .count();
    println!(
        "\nthe verifier container pins the canonical default program: {absorb_steps} absorb steps and the {:?} challenge squeeze",
        String::from_utf8_lossy(&sign_message_label())
    );
    println!(
        "the derived prover program carries a value checklist of {} ids the prover run resolves itself",
        derived.checklist.len()
    );

    // the two-stage run pairs both purposes through one run context each
    for (name, evidence) in [
        ("log-event-authorization", &auth.proof),
        ("key-publication", &pop.proof),
    ] {
        println!("\nthe two-stage run over the {name} evidence:");
        challenge_matches_pipeline(&two_stage_run(evidence, &update, &derived), evidence);
    }

    // the gate consultation pins the canonical default program for the
    // event's key path, and the gate runs the full pipeline over each
    // evidence
    let policy = ProgramPolicy::new().with_prefix(
        update.published_path.clone(),
        ProgramDescriptor::new(default_program()),
    );
    let consult = policy
        .select(&update.published_path)
        .expect("the event's key path consults");
    consult
        .check()
        .expect("the consulted descriptor pins its own bytes");
    println!(
        "\nthe gate consult pins the canonical default program for {:?}",
        update.published_path
    );

    for (name, evidence) in [
        ("log-event-authorization", &auth.proof),
        ("key-publication", &pop.proof),
    ] {
        println!("\nverifying the {name} evidence through the gate:");
        let mut guard = SignStateGuard::new();
        show(
            "verify",
            verify(&policy, evidence, &update, Some(&mut guard)),
        )
        .expect("the evidence verifies through the gate");
    }

    // a policy that selects nothing drives the canonical default program
    // instead: the same evidence verifies without an executor run
    let empty_policy = ProgramPolicy::new();
    for (name, evidence) in [
        ("log-event-authorization", &auth.proof),
        ("key-publication", &pop.proof),
    ] {
        let mut guard = SignStateGuard::new();
        show(
            &format!("verify over the empty policy ({name})"),
            verify(&empty_policy, evidence, &update, Some(&mut guard)),
        )
        .expect("the evidence verifies without a policy consult");
    }

    println!("\nboth purposes verified through the gate");
}

/// the canonical pipeline challenge over one evidence, for the stage pair
/// to compare against
fn challenge_matches_pipeline(from_stages: &[u8], evidence: &Multiproof) {
    let mut ts = multi_proof::transcript::statement_transcript(evidence)
        .expect("the evidence transcript builds");
    let mut challenge = [0u8; 32];
    ts.challenge_bytes(&sign_message_label(), &mut challenge)
        .expect("the challenge derives");
    println!("  stage one absorbs, squeezes, and seals the run state");
    assert_eq!(
        from_stages, &challenge,
        "the paired stage two re-derives the same challenge"
    );
    println!("  stage two opens and re-derives the same challenge");
}
