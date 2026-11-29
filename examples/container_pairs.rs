// SPDX-License-Identifier: Apache-2.0

//! Walk one container pair for each authorization purpose.
//!
//! A container pair is a verifier container and the prover container of
//! the same family and purpose: the [`Role::Verifier`] side carries the
//! challenge program in its family payload, and the [`Role::Prover`] side
//! carries the proof material in its family payload. The example builds
//! the verifier side with [`Builder`] over the pinned canonical default
//! program, builds the matching prover container through the native prover
//! for the same purpose — [`Purpose::LogEventAuthorization`] and
//! [`Purpose::KeyPublicationAuthorization`], the two wire purposes — and
//! pairs the two sides over the run context in the deposit handoff: the
//! prover run resolves and deposits the values its push list names, and
//! the paired verifier run opens the recorded deposit table, re-runs the
//! absorb list, and re-derives the challenge the prover signed.
//!
//! The verifier side of each pair closes the walk as the gate's pinned
//! program: a [`ProgramPolicy`] entry over the pair's program accepts the
//! pair's prover container through [`verify`].

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::update::UpdateContext;
use multi_proof::{
    AttrId, Builder, Declaration, Family, Multiproof, ProgramPolicy, Purpose, Role, ScriptContext,
    SignStateGuard, SuppliedValues, create_authorization_pop, create_key_publication_pop,
    default_program, transcript, verify,
};
use multi_sponge::SpongeMode;
use multi_transcript::{Instruction, Program, ProgramDescriptor, ProgramRole};
use std::collections::BTreeMap;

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
        .expect("the conv view opens")
        .to_public_key()
        .expect("the public key derives")
}

/// the proposed update event record both purposes gate over
fn update_context(published_key: &Multikey) -> UpdateContext {
    UpdateContext {
        subject: b"example-pair-subject".to_vec(),
        seqno: 42,
        prev_link: fixed_multihash(b"example-pair previous entry"),
        lipmaa_link: fixed_multihash(b"example-pair lipmaa link"),
        log_genesis_link: fixed_multihash(b"example-pair genesis entry"),
        entry_version: 1,
        protocol_version: 1,
        published_key: Vec::from(published_key.clone()),
        published_path: "example/pair-key-path".to_string(),
        log_vlad: b"example-pair log vlad".to_vec(),
        update_content: b"example-pair proposal content".to_vec(),
    }
}

/// the verifier side of one pair: the container whose payload pins the
/// canonical default program for the purpose
///
/// The mandatory attribute set is per purpose: a
/// log-event-authorization verifier container binds its freshness, and a
/// key-publication verifier container binds the published key and its
/// path context. The purpose decides which values the example stamps.
fn verifier_side(purpose: Purpose, update: &UpdateContext) -> Multiproof {
    let mut builder = Builder::new(Role::Verifier, Family::SignedChallenge, purpose)
        .with_comment("container-pair verifier side")
        .with_payload(default_program().encode())
        .with_freshness(
            &update
                .position()
                .derive_freshness()
                .expect("the pair's freshness derives"),
        )
        .with_scheme_suite("ml-dsa-65-v1")
        .with_sponge_mode(SpongeMode::ACTIVE);
    if purpose == Purpose::KeyPublicationAuthorization {
        builder = builder
            .with_key_algorithm(Codec::MlDsa65Pub)
            .with_public_key(&update.published_key)
            .with_context(update.published_path.as_bytes());
    }
    builder.try_build().expect("the verifier side builds")
}

/// the prover side of one pair: the proof-carrying container the native
/// prover builds for the purpose
fn prover_side(purpose: Purpose, secret: &Multikey, update: &UpdateContext) -> Multiproof {
    match purpose {
        Purpose::LogEventAuthorization => {
            create_authorization_pop(secret, "ml-dsa-65-v1", &update.position())
        }
        Purpose::KeyPublicationAuthorization => create_key_publication_pop(
            secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &update.position(),
        ),
        Purpose::SiteLocal(_) => {
            unreachable!("the example pairs the two wire purposes alone")
        }
    }
    .expect("the prover side builds")
    .proof
}

/// pair the two sides over the run context: the deposit handoff
///
/// The prover run of the pair deposits the proof container's key material
/// under one caller-carried id: the push list is the prover side's only
/// instruction set, and the table it records is the only stage-two input.
/// The paired verifier run opens the recorded table, re-runs the
/// verifier-side absorb list, and re-derives the challenge the prover
/// signed. One squeeze equal to the canonical statement challenge is the
/// pairing check.
fn pair_two_stage(verifier: &Multiproof, prover: &Multiproof, update: &UpdateContext) {
    let mut run_context = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "container-pairs/".to_string(),
        update.log_vlad.clone(),
        update.update_content.clone(),
        Declaration::default(),
    );

    // stage one: the prover run deposits the pair's key material
    let mut supplied = SuppliedValues::new();
    supplied.insert(
        b"pair-key".to_vec(),
        prover
            .attributes
            .get(&AttrId::PublicKey)
            .expect("the prover side pins its subject key")
            .clone(),
    );
    let prover_program = Program::new(
        ProgramRole::Prover,
        vec![Instruction::Push {
            data_id: b"pair-key".to_vec(),
        }],
    )
    .expect("the prover program builds");
    let outcome = run_context
        .run_prover_program(
            "container-pairs",
            &prover_program,
            Some(prover),
            None,
            &supplied,
        )
        .expect("the prover run deposits");
    assert_eq!(
        outcome.deposits.len(),
        1,
        "the prover run records the pair's deposit"
    );

    // stage two: the paired verifier run opens the table and re-derives
    // the challenge
    let mut instructions = vec![Instruction::Open];
    instructions.extend(
        verifier_payload_program(verifier)
            .instructions()
            .iter()
            .cloned(),
    );
    let verifier =
        Program::new(ProgramRole::Verifier, instructions).expect("the paired program builds");
    run_context
        .run_verifier_program(
            "container-pairs",
            &verifier,
            Some(prover),
            update,
            &SuppliedValues::new(),
            None,
            None,
        )
        .expect("the verifier run pairs");
    let (label, bytes) = run_context
        .recorded_squeeze()
        .expect("the verifier run records its challenge squeeze");
    let prover_challenge = {
        let mut state =
            transcript::statement_transcript(prover).expect("the prover side's statement builds");
        multi_proof::verifier::sign_message_challenge(prover, &mut state)
            .expect("the sign-message challenge derives")
    };
    assert_eq!(
        label, b"sign-message",
        "the paired squeeze carries the canonical label"
    );
    assert_eq!(
        bytes, prover_challenge,
        "the paired squeeze re-derives the signed challenge"
    );
}

/// the challenge program a verifier container's payload carries
fn verifier_payload_program(verifier: &Multiproof) -> Program {
    Program::decode(verifier.payload()).expect("the verifier side's payload decodes to its program")
}

fn main() {
    // the example key: a stateless post-quantum ML-DSA-65 pair with fixed
    // seed bytes, so the example produces the same pairs on every run
    let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x07u8; 32])
        .try_build()
        .expect("the example secret key builds");
    let public = public_key(&secret);
    let update = update_context(&public);

    // one pair per purpose: the verifier side and the prover side of the
    // same family and purpose
    for purpose in [
        Purpose::LogEventAuthorization,
        Purpose::KeyPublicationAuthorization,
    ] {
        println!("\nthe {purpose:?} pair:");
        let verifier = verifier_side(purpose, &update);
        let prover = prover_side(purpose, &secret, &update);
        println!(
            "  the verifier side: role {:?}, payload {} bytes (the challenge program)",
            verifier.role(),
            verifier.payload().len()
        );
        println!(
            "  the prover side: role {:?}, payload {} bytes (the proof material)",
            prover.role(),
            prover.payload().len()
        );

        // the deposit handoff rides the run context: the prover run
        // records one deposit table, and the paired verifier run opens it
        // and re-derives the challenge the prover signed
        pair_two_stage(&verifier, &prover, &update);
        println!("  the deposit handoff pairs the two sides");

        // the verifier side closes the walk as the gate's pinned program
        let policy = ProgramPolicy::new().with_prefix(
            update.published_path.clone(),
            ProgramDescriptor::new(verifier_payload_program(&verifier)),
        );
        let mut guard = SignStateGuard::new();
        verify(&policy, &prover, &update, Some(&mut guard))
            .expect("the prover side verifies through its own verifier side");
        println!("  the gate consult pins the pair's verifier side and verifies the prover side");
    }

    println!("\nboth purposes paired their containers");
}
