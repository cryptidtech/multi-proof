// SPDX-License-Identifier: Apache-2.0

//! Verification-cost benchmarks of the uniform pipeline over both evidence
//! kinds, and the transcript duplex.
//!
//! The pipeline benches measure the `verify_evidence` wall time, where the
//! codec classes differ in what they cost: a stateless ML-DSA-65 evidence
//! (the lattice cost), a stateful Lamport-Merkle evidence verified through
//! a fresh guard per run (the leaf-replay bookkeeping on top of the
//! one-time-signature check), and a stateless `XEdDSA` evidence over an
//! X25519 key (the Montgomery lift ahead of the strict signature check).
//! The authorization group mirrors the proof-of-possession group with the
//! codecs the authorization role authorizes, and the stateless ed25519
//! reference joins both groups under the `compat` feature. Every run
//! verifies one built evidence against the proposed-update-event record of
//! one pending entry, so each measurement covers the freshness gate, the
//! path and key binding checks, and the signature check.
//!
//! The transcript-duplex group measures the steady-state absorb and
//! challenge cost with one fresh `Multitranscript` per iteration.

use criterion::{Criterion, criterion_group, criterion_main};
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::{
    SignStateGuard, UpdateContext, create_authorization_pop, create_key_publication_pop,
    verify_evidence,
};
use multi_trait::Null as _;
use multi_transcript::Multitranscript;
use std::hint::black_box;

/// a sha2-256 multihash over fixed bytes, as the CIDs of the event need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a fixed target CID over a sha2-256 multihash of the given bytes
fn fixed_cid(data: &[u8]) -> multi_cid::Cid {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::MultiproofEvidence)
        .with_hash(&fixed_multihash(data))
        .try_build()
        .unwrap()
}

/// the fixed proposed-update-event record of the benches
///
/// The record carries the bench subject and the position values of one
/// pending entry, and it publishes the given key on the bench path. The
/// proof-of-possession evidence binds the published key and the path; the
/// authorization evidence binds the subject and the position values.
fn update_context(published_key: &Multikey) -> UpdateContext {
    UpdateContext {
        subject: b"verify-cost-subject".to_vec(),
        seqno: 42,
        prev_cid: fixed_cid(b"verify-cost previous entry"),
        lipmaa_cid: multi_cid::Cid::null(),
        log_genesis_cid: fixed_cid(b"verify-cost genesis entry"),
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

/// benchmark the uniform `verify_evidence` pipeline over one evidence of a
/// kind
///
/// The setup builds the proposed-update-event record and the kind's
/// evidence through the native prover: a key-publication evidence for the
/// proof-of-possession kind carries the event's context and binds the
/// published key, and an authorization evidence binds the event's subject
/// alone. Each run measures the full pipeline call over a fresh
/// [`SignStateGuard`]: a stateful key's leaf records live in the caller's
/// guard, so one guard never verifies two runs, and a fresh guard per run
/// keeps the replay rule out of the measurement the same way a live
/// verifier keeps consumed leaves out of already verified evidence.
fn bench_verify_evidence(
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

    let mut group = c.benchmark_group(group);
    group.bench_function(id, |b| {
        b.iter(|| {
            let mut guard = SignStateGuard::new();
            verify_evidence(black_box(&pop.proof), black_box(&update), Some(&mut guard))
                .expect("the evidence verifies through the uniform pipeline");
            guard
        });
    });
    group.finish();
}

/// the proof-of-possession bench of the lattice codec
fn bench_pop_ml_dsa65(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/pop",
        "ml-dsa-65",
        &ml_dsa65_secret(),
        "ml-dsa-65-v1",
        true,
    );
}

/// the proof-of-possession bench of the stateful Lamport-Merkle codec
fn bench_pop_lamport_merkle(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/pop",
        "lamport-merkle-blake3-256",
        &lamport_secret(),
        "lamport-merkle-blake3-256-v1",
        true,
    );
}

/// the proof-of-possession bench of the `XEdDSA` codec over an X25519 key
fn bench_pop_xeddsa_x25519(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/pop",
        "xeddsa-x25519",
        &x25519_secret(),
        "xeddsa-x25519-v1",
        true,
    );
}

/// the authorization bench of the lattice codec
fn bench_auth_ml_dsa65(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/auth",
        "ml-dsa-65",
        &ml_dsa65_secret(),
        "ml-dsa-65-v1",
        false,
    );
}

/// the authorization bench of the stateful Lamport-Merkle codec
fn bench_auth_lamport_merkle(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/auth",
        "lamport-merkle-blake3-256",
        &lamport_secret(),
        "lamport-merkle-blake3-256-v1",
        false,
    );
}

/// the proof-of-possession bench of the classic ed25519 reference, under
/// the `compat` feature
#[cfg(feature = "compat")]
fn bench_pop_ed25519(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/pop",
        "ed25519",
        &ed25519_secret(),
        "eddsa-msig-v1",
        true,
    );
}

/// the authorization bench of the classic ed25519 reference, under the
/// `compat` feature
#[cfg(feature = "compat")]
fn bench_auth_ed25519(c: &mut Criterion) {
    bench_verify_evidence(
        c,
        "verify_evidence/auth",
        "ed25519",
        &ed25519_secret(),
        "eddsa-msig-v1",
        false,
    );
}

/// benchmark the steady-state transcript duplex: one fresh transcript per
/// iteration bounds the state, so each measurement is the domain init plus
/// one measured duplex call
fn bench_transcript_duplex(c: &mut Criterion) {
    let mut group = c.benchmark_group("transcript-duplex");
    // one labeled absorb of a 64-byte payload per iteration
    group.bench_function("transcript_absorb", |b| {
        b.iter(|| {
            let mut transcript = Multitranscript::new(b"verify-cost-bench");
            transcript.append_label(b"verify-cost-absorb", black_box(&[0u8; 64]));
            transcript
        });
    });
    // one 32-byte challenge derivation per iteration
    group.bench_function("transcript_challenge", |b| {
        b.iter(|| {
            let mut transcript = Multitranscript::new(b"verify-cost-bench");
            let mut challenge = [0u8; 32];
            transcript
                .challenge_bytes(b"verify-cost-challenge", black_box(&mut challenge))
                .expect("the challenge derives");
            black_box(challenge)
        });
    });
    group.finish();
}

// the verification-cost benches of the build: the authorization group
// mirrors the proof-of-possession group with the codecs the authorization
// role authorizes, and the classic ed25519 reference joins both groups
// under the `compat` feature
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
    bench_transcript_duplex,
);

// the verification-cost benches of the build: the ed25519 reference
// authorizes under the `compat` feature, so the groups run without it here
#[cfg(not(feature = "compat"))]
criterion_group!(
    verify_cost,
    bench_pop_ml_dsa65,
    bench_pop_lamport_merkle,
    bench_pop_xeddsa_x25519,
    bench_auth_ml_dsa65,
    bench_auth_lamport_merkle,
    bench_transcript_duplex,
);
criterion_main!(verify_cost);
