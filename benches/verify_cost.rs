// SPDX-License-Identifier: Apache-2.0

//! Verification-cost benchmarks of the statement protocol's signature
//! family and the transcript duplex.
//!
//! The signature benches measure `verify_key_publication_pop` wall time
//! where the codec classes differ in what they cost: a stateless ML-DSA-65
//! statement (the lattice cost), a stateful Lamport-Merkle statement
//! verified through a fresh guard each run (the guard bookkeeping on top
//! of the one-time-signature check), and a stateless `XEdDSA` statement over
//! an X25519 key (the Montgomery lift ahead of the strict signature
//! check). The stateless ed25519 reference joins the group under the
//! `compat` feature that authorizes its publication. The transcript-duplex
//! group measures the steady-state absorb and challenge cost of one fresh
//! `Multitranscript` per iteration.
//!
//! The `XEdDSA` bench names its family: the verifier replays the statement
//! transcript, lifts the published X25519 key to its canonical Edwards
//! form, and verifies the signature against the lifted point.

use criterion::{Criterion, criterion_group, criterion_main};
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey};
use multi_proof::freshness::PositionContext;
use multi_proof::{SignStateGuard, create_key_publication_pop, verify_key_publication_pop};
use multi_trait::Null as _;
use multi_transcript::Multitranscript;
use std::hint::black_box;

/// a sha2-256 multihash over fixed bytes, as the CIDs of the position need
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

/// the fixed position context of the benches
fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"verify-cost genesis entry"),
        prev_cid: fixed_cid(b"verify-cost previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"verify-cost-subject".to_vec(),
    }
}

/// the fixed ed25519 secret key of the stateless reference bench; the
/// classic codec publishes under the `compat` feature
#[cfg(feature = "compat")]
fn ed25519_secret() -> Multikey {
    MultikeyBuilder::new(Codec::Ed25519Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap()
}

/// the fixed ML-DSA-65 secret key of the lattice bench
fn ml_dsa_secret() -> Multikey {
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

/// benchmark the stateless ed25519 verification flow; the classic codec
/// publishes under the `compat` feature
#[cfg(feature = "compat")]
fn bench_key_publication_ed25519(c: &mut Criterion) {
    let pop = create_key_publication_pop(
        &ed25519_secret(),
        "eddsa-msig-v1",
        b"bench-ctx",
        &position(),
    )
    .unwrap();
    c.bench_function("verify_key_publication_ed25519", |b| {
        let position = position();
        b.iter(|| {
            let mut guard = SignStateGuard::new();
            verify_key_publication_pop(
                black_box(&pop.proof),
                black_box(&position),
                Some(&mut guard),
            )
            .expect("the statement verifies");
            guard
        });
    });
}

/// benchmark the stateless ML-DSA-65 verification flow
fn bench_key_publication_ml_dsa65(c: &mut Criterion) {
    let pop =
        create_key_publication_pop(&ml_dsa_secret(), "ml-dsa-65-v1", b"bench-ctx", &position())
            .unwrap();
    c.bench_function("verify_key_publication_ml_dsa_65", |b| {
        let position = position();
        b.iter(|| {
            let mut guard = SignStateGuard::new();
            verify_key_publication_pop(
                black_box(&pop.proof),
                black_box(&position),
                Some(&mut guard),
            )
            .expect("the statement verifies");
            guard
        });
    });
}

/// benchmark the stateful Lamport-Merkle verification flow with the guard
/// bookkeeping, against a fresh guard per run so the replay rule never
/// fires
fn bench_key_publication_lamport_merkle(c: &mut Criterion) {
    let secret = lamport_secret();
    let pop = create_key_publication_pop(
        &secret,
        "lamport-merkle-blake3-256-v1",
        b"bench-ctx",
        &position(),
    )
    .unwrap();
    c.bench_function("verify_key_publication_lamport_merkle", |b| {
        let position = position();
        b.iter(|| {
            let mut guard = SignStateGuard::new();
            verify_key_publication_pop(
                black_box(&pop.proof),
                black_box(&position),
                Some(&mut guard),
            )
            .expect("the statement verifies");
            guard
        });
    });
}

/// benchmark the stateless `XEdDSA` verification flow over an X25519 key
fn bench_key_publication_xeddsa_x25519(c: &mut Criterion) {
    let pop = create_key_publication_pop(
        &x25519_secret(),
        "xeddsa-x25519-v1",
        b"bench-ctx",
        &position(),
    )
    .unwrap();
    c.bench_function("verify_key_publication_xeddsa_x25519", |b| {
        let position = position();
        b.iter(|| {
            let mut guard = SignStateGuard::new();
            verify_key_publication_pop(
                black_box(&pop.proof),
                black_box(&position),
                Some(&mut guard),
            )
            .expect("the statement verifies");
            guard
        });
    });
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

// the verification-cost benches of the build: the compat-gated ed25519
// reference joins the group under the `compat` feature
#[cfg(feature = "compat")]
criterion_group!(
    verify_cost,
    bench_key_publication_ed25519,
    bench_key_publication_ml_dsa65,
    bench_key_publication_lamport_merkle,
    bench_key_publication_xeddsa_x25519,
    bench_transcript_duplex,
);

// the verification-cost benches of the build: the ed25519 reference
// publishes under the `compat` feature, so the group runs without it here
#[cfg(not(feature = "compat"))]
criterion_group!(
    verify_cost,
    bench_key_publication_ml_dsa65,
    bench_key_publication_lamport_merkle,
    bench_key_publication_xeddsa_x25519,
    bench_transcript_duplex,
);
criterion_main!(verify_cost);
