// SPDX-License-Identifier: Apache-2.0

//! Verification-cost benchmarks of the container pipeline.
//!
//! The verify-gate groups measure the [`verify`] call over one built
//! evidence container, where the codec classes differ in what they cost: a
//! stateless ML-DSA-65 evidence (the lattice cost), a stateful
//! Lamport-Merkle evidence verified through a fresh guard per run (the
//! leaf-replay bookkeeping on top of the one-time-signature check), and a
//! stateless `XEdDSA` evidence over an X25519 key (the Montgomery lift
//! ahead of the strict signature check). The pinned policy consults the
//! canonical default program for the bench path, so each measured gate
//! run covers the statement rules, the purpose allowlist, the freshness
//! gate, the path and key binding checks, the policy program run through
//! the executor, the family verification, and the one-time guard
//! recording. The canonical-policy group runs the same two purposes over
//! the same ML-DSA-65 evidence with a policy that selects nothing, so the
//! executor run's marginal cost reads off the two groups. The
//! log-event-authorization groups mirror the key-publication groups with
//! the codecs the authorization purpose authorizes, and the stateless
//! ed25519 reference joins the signature groups under the `compat`
//! feature.
//!
//! The paired-run group measures the paired program rounds over one run
//! context: the prover program deposits the event's key material, and the
//! paired verifier program opens the deposit table, re-traces the
//! canonical list, and squeezes the `sign-message` challenge.
//!
//! The sponge-duplex group measures the steady-state absorb and challenge
//! cost with one fresh `Multisponge` per iteration.

use criterion::{Criterion, criterion_group, criterion_main};
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::{
    Declaration, ProgramPolicy, ScriptContext, SignStateGuard, SuppliedValues, UpdateContext,
    create_authorization_pop, create_key_publication_pop, default_program, null_link, verify,
};
use multi_sponge::Multisponge;
use multi_transcript::{Instruction, Program, ProgramDescriptor, ProgramRole};
use std::collections::BTreeMap;
use std::hint::black_box;

/// a sha2-256 multihash over fixed bytes, as the links of the event carry
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// the fixed proposed-update-event record of the benches
///
/// The record carries the bench subject and the position values of one
/// pending entry, and it publishes the given key on the bench path. The
/// key-publication evidence binds the published key and the path; the
/// log-event-authorization evidence binds the subject and the position
/// values.
fn update_context(published_key: &Multikey) -> UpdateContext {
    UpdateContext {
        subject: b"verify-cost-subject".to_vec(),
        seqno: 42,
        prev_link: fixed_multihash(b"verify-cost previous entry"),
        lipmaa_link: null_link(),
        log_genesis_link: fixed_multihash(b"verify-cost genesis entry"),
        entry_version: 1,
        protocol_version: 1,
        published_key: Vec::from(published_key.clone()),
        published_path: "verify-cost/published-key".to_string(),
        log_vlad: b"verify-cost log vlad".to_vec(),
        update_content: b"verify-cost proposal content".to_vec(),
    }
}

/// the public key a bench secret key derives, as the event record publishes
fn public_key(secret: &Multikey) -> Multikey {
    MultikeyViewBuilder::new(secret)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap()
}

/// the fixed ed25519 secret key of the classic reference bench; the classic
/// codec authorizes under the `compat` feature
#[cfg(feature = "compat")]
fn ed25519_secret() -> Multikey {
    MultikeyBuilder::new(Codec::Ed25519Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap()
}

/// the fixed ML-DSA-65 secret key of the lattice bench
fn ml_dsa65_secret() -> Multikey {
    MultikeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x07u8; 32])
        .try_build()
        .unwrap()
}

/// the fixed X25519 secret key of the `XEdDSA` bench
fn x25519_secret() -> Multikey {
    MultikeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap()
}

/// a random depth-1 Lamport-Merkle secret key from the host randomness
fn lamport_secret() -> Multikey {
    MultikeyBuilder::new_from_random_bytes(Codec::LamportMerkleBlake3256Priv, &mut rand::rng())
        .unwrap()
        .try_build()
        .unwrap()
}

/// benchmark the `verify` gate over one evidence of a purpose
///
/// The setup builds the proposed-update-event record and the purpose's
/// evidence through the native prover: a key-publication evidence carries
/// the event's context and binds the published key, and a
/// log-event-authorization evidence binds the event's subject alone. The
/// policy pins the canonical default program for the bench path, so every
/// measured run consults the pinned program and executes it over a fresh
/// run context before the family verification. Each run measures the full
/// gate call over a fresh [`SignStateGuard`]: a stateful key's leaf
/// records live in the caller's guard, so one guard never verifies two
/// runs, and a fresh guard per run keeps the replay rule out of the
/// measurement the same way a live verifier keeps consumed leaves out of
/// already verified evidence.
fn bench_verify_gate(
    c: &mut Criterion,
    group: &str,
    id: &str,
    secret: &Multikey,
    suite: &str,
    publication: bool,
) {
    let update = update_context(&public_key(secret));
    let pop = if publication {
        create_key_publication_pop(
            secret,
            suite,
            update.published_path.as_bytes(),
            &update.position(),
        )
        .expect("the key-publication evidence builds")
    } else {
        create_authorization_pop(secret, suite, &update.position())
            .expect("the authorization evidence builds")
    };
    let policy = ProgramPolicy::new().with_prefix(
        update.published_path.clone(),
        ProgramDescriptor::new(default_program()),
    );

    let mut group = c.benchmark_group(group);
    group.bench_function(id, |b| {
        b.iter(|| {
            let mut guard = SignStateGuard::new();
            verify(
                black_box(&policy),
                black_box(&pop.proof),
                black_box(&update),
                Some(&mut guard),
            )
            .expect("the evidence verifies through the gate");
            guard
        });
    });
    group.finish();
}

/// the proof-of-possession gate bench of the lattice codec
fn bench_pop_ml_dsa65(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/pop",
        "ml-dsa-65",
        &ml_dsa65_secret(),
        "ml-dsa-65-v1",
        true,
    );
}

/// the proof-of-possession gate bench of the stateful Lamport-Merkle codec
fn bench_pop_lamport_merkle(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/pop",
        "lamport-merkle-blake3-256",
        &lamport_secret(),
        "lamport-merkle-blake3-256-v1",
        true,
    );
}

/// the proof-of-possession gate bench of the `XEdDSA` codec over an
/// X25519 key
fn bench_pop_xeddsa_x25519(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/pop",
        "xeddsa-x25519",
        &x25519_secret(),
        "xeddsa-x25519-v1",
        true,
    );
}

/// the authorization gate bench of the lattice codec
fn bench_auth_ml_dsa65(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/auth",
        "ml-dsa-65",
        &ml_dsa65_secret(),
        "ml-dsa-65-v1",
        false,
    );
}

/// the authorization gate bench of the stateful Lamport-Merkle codec
fn bench_auth_lamport_merkle(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/auth",
        "lamport-merkle-blake3-256",
        &lamport_secret(),
        "lamport-merkle-blake3-256-v1",
        false,
    );
}

/// the proof-of-possession gate bench of the classic ed25519 reference,
/// under the `compat` feature
#[cfg(feature = "compat")]
fn bench_pop_ed25519(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/pop",
        "ed25519",
        &ed25519_secret(),
        "eddsa-msig-v1",
        true,
    );
}

/// the authorization gate bench of the classic ed25519 reference, under
/// the `compat` feature
#[cfg(feature = "compat")]
fn bench_auth_ed25519(c: &mut Criterion) {
    bench_verify_gate(
        c,
        "verify-gate/auth",
        "ed25519",
        &ed25519_secret(),
        "eddsa-msig-v1",
        false,
    );
}

/// benchmark the canonical-policy variant of the gate: the same
/// ML-DSA-65 evidence of one purpose with a policy that selects nothing,
/// so the challenge derives through the canonical default program without
/// an executor consult
fn bench_verify_gate_canonical(c: &mut Criterion, publication: bool) {
    let secret = ml_dsa65_secret();
    let update = update_context(&public_key(&secret));
    let pop = if publication {
        create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &update.position(),
        )
        .expect("the key-publication evidence builds")
    } else {
        create_authorization_pop(&secret, "ml-dsa-65-v1", &update.position())
            .expect("the authorization evidence builds")
    };
    let policy = ProgramPolicy::new();

    let mut group = c.benchmark_group("verify-gate/canonical");
    group.bench_function(
        if publication {
            "pop/ml-dsa-65"
        } else {
            "auth/ml-dsa-65"
        },
        |b| {
            b.iter(|| {
                let mut guard = SignStateGuard::new();
                verify(
                    black_box(&policy),
                    black_box(&pop.proof),
                    black_box(&update),
                    Some(&mut guard),
                )
                .expect("the evidence verifies through the gate");
                guard
            });
        },
    );
    group.finish();
}

/// benchmark the paired program rounds of the deposit handoff
///
/// The setup builds the prover's push program — the deposit of the
/// event's key material under one opaque id — and the paired verifier
/// program: the deposit-table open, then the canonical absorb list and
/// its challenge step. Each round hosts the pair over a fresh run
/// context: the prover run resolves and deposits the key material, and
/// the verifier run opens the recorded table, re-traces the canonical
/// list, and re-derives the challenge. The ML-DSA-65 evidence keeps the
/// stateful guard bookkeeping out, and the one measured unit is one full
/// paired program run.
fn bench_two_stage_run(c: &mut Criterion) {
    /// the run-context namespace the paired rounds bind
    const BENCH_NAMESPACE: &str = "verify-cost";
    let secret = ml_dsa65_secret();
    let update = update_context(&public_key(&secret));
    let pop = create_key_publication_pop(
        &secret,
        "ml-dsa-65-v1",
        update.published_path.as_bytes(),
        &update.position(),
    )
    .expect("the key-publication evidence builds");
    let mut supplied = SuppliedValues::new();
    supplied.insert(
        b"bench-key".to_vec(),
        pop.proof
            .attributes
            .get(&multi_proof::AttrId::PublicKey)
            .expect("the evidence pins its subject key")
            .clone(),
    );
    let prover = Program::new(
        ProgramRole::Prover,
        vec![Instruction::Push {
            data_id: b"bench-key".to_vec(),
        }],
    )
    .expect("the prover program builds");
    let mut instructions = vec![Instruction::Open];
    instructions.extend(default_program().instructions().iter().cloned());
    let verifier = Program::new(ProgramRole::Verifier, instructions)
        .expect("the paired verifier program builds");

    let mut group = c.benchmark_group("two-stage-run");
    group.bench_function("sign-message-pair", |b| {
        b.iter(|| {
            let mut run_context = ScriptContext::new(
                BTreeMap::new(),
                BTreeMap::new(),
                "verify-cost/".to_string(),
                update.log_vlad.clone(),
                update.update_content.clone(),
                Declaration::default(),
            );
            run_context
                .run_prover_program(
                    black_box(BENCH_NAMESPACE),
                    &prover,
                    Some(&pop.proof),
                    None,
                    &supplied,
                )
                .expect("the prover run deposits");
            run_context
                .run_verifier_program(
                    black_box(BENCH_NAMESPACE),
                    &verifier,
                    Some(&pop.proof),
                    &update,
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .expect("the verifier run pairs");
        });
    });
    group.finish();
}

/// benchmark the steady-state duplex: one fresh sponge per iteration
/// bounds the state, so each measurement is the domain init plus one
/// measured duplex call
fn bench_sponge_duplex(c: &mut Criterion) {
    let mut group = c.benchmark_group("sponge-duplex");
    // one labeled absorb of a 64-byte payload per iteration
    group.bench_function("sponge_absorb", |b| {
        b.iter(|| {
            let mut sponge = Multisponge::new(b"verify-cost-bench");
            sponge.append_label(b"verify-cost-absorb", black_box(&[0u8; 64]));
            sponge
        });
    });
    // one 32-byte challenge derivation per iteration
    group.bench_function("sponge_challenge", |b| {
        b.iter(|| {
            let mut sponge = Multisponge::new(b"verify-cost-bench");
            let mut challenge = [0u8; 32];
            sponge
                .challenge_bytes(b"verify-cost-challenge", black_box(&mut challenge))
                .expect("the challenge derives");
            black_box(challenge)
        });
    });
    group.finish();
}

// the verification-cost benches of the build: the key-publication group
// mirrors the log-event-authorization group with the codecs the
// authorization purpose authorizes, and the classic ed25519 reference
// joins the signature groups under the `compat` feature
#[cfg(feature = "compat")]
criterion_group!(
    verify_cost,
    bench_pop_ml_dsa65,
    bench_pop_lamport_merkle,
    bench_pop_xeddsa_x25519,
    bench_pop_ed25519,
    bench_auth_ml_dsa65,
    bench_auth_lamport_merkle,
    bench_auth_ed25519,
    bench_canonical_pop,
    bench_canonical_auth,
    bench_two_stage_run,
    bench_sponge_duplex,
);

// the verification-cost benches of the build without the `compat` feature:
// the classic ed25519 reference joins the groups only under it
#[cfg(not(feature = "compat"))]
criterion_group!(
    verify_cost,
    bench_pop_ml_dsa65,
    bench_pop_lamport_merkle,
    bench_pop_xeddsa_x25519,
    bench_auth_ml_dsa65,
    bench_auth_lamport_merkle,
    bench_canonical_pop,
    bench_canonical_auth,
    bench_two_stage_run,
    bench_sponge_duplex,
);
criterion_main!(verify_cost);

/// the canonical-policy gate bench of the key-publication purpose
fn bench_canonical_pop(c: &mut Criterion) {
    bench_verify_gate_canonical(c, true);
}

/// the canonical-policy gate bench of the log-event-authorization purpose
fn bench_canonical_auth(c: &mut Criterion) {
    bench_verify_gate_canonical(c, false);
}
