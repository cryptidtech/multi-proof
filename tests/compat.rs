// SPDX-License-Identifier: Apache-2.0

//! The classic-codec round trips under the `compat` feature.
//!
//! The authorization role admits the six classic signature codecs only when
//! the crate builds with `compat`, so the classic authorization round trips
//! live here and run in the `compat` matrix. The publication round trips of
//! the same codes run here too, both kinds verified through
//! `verify_evidence`. One post-quantum control runs alongside them under
//! the feature in each matrix, which pins the property that opening the
//! compat list never displaces the default post-quantum authorization and
//! publication sets.

#![cfg(feature = "compat")]

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::freshness::PositionContext;
use multi_proof::{
    ProofKind, SignStateGuard, UpdateContext, create_authorization_pop, create_key_publication_pop,
    verify_authorization_pop, verify_evidence, verify_key_publication_pop,
};
use multi_trait::Null as _;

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

/// the fixed position context of the compat matrix
fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"compat-matrix genesis entry"),
        prev_cid: fixed_cid(b"compat-matrix previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"compat-matrix-subject".to_vec(),
        log_vlad: b"compat-matrix log vlad".to_vec(),
        update_content: b"compat-matrix proposal content".to_vec(),
    }
}

/// a secret key built from fixed key bytes
fn fixed_secret(codec: Codec, bytes: &[u8]) -> Multikey {
    MultikeyBuilder::new(codec)
        .with_key_bytes(bytes)
        .try_build()
        .expect("a fixed-secret key builds")
}

/// a random secret key of the given codec from the host randomness
fn random_secret(codec: Codec) -> Multikey {
    MultikeyBuilder::new_from_random_bytes(codec, &mut rand::rng())
        .expect("random keygen succeeds")
        .try_build()
        .expect("a random key builds")
}

/// the key path the publication statements of the compat matrix publish into
const PUBLISHED_PATH: &str = "compat-matrix/published-key-path";

/// the canonical `Multikey` wire form of a secret key's public key
fn key_wire(secret: &Multikey) -> Vec<u8> {
    Vec::from(
        MultikeyViewBuilder::new(secret)
            .conv()
            .build()
            .expect("the conv view opens")
            .to_public_key()
            .expect("the public key derives"),
    )
}

/// the proposed-update-event record the compat matrix verifies through: the
/// record's position values mirror the position fixture and the published
/// key and path carry the publication's own facts
fn publication_update(position: &PositionContext, published_key: &[u8]) -> UpdateContext {
    UpdateContext {
        subject: position.subject.clone(),
        seqno: position.seqno,
        prev_cid: position.prev_cid.clone(),
        lipmaa_cid: position.lipmaa_cid.clone(),
        log_genesis_cid: position.log_genesis_cid.clone(),
        entry_version: position.entry_version,
        protocol_version: position.protocol_version,
        published_key: published_key.to_vec(),
        published_path: PUBLISHED_PATH.to_string(),
        log_vlad: position.log_vlad.clone(),
        update_content: position.update_content.clone(),
    }
}

/// run the full publication round trip of one codec class through the
/// uniform pipeline
///
/// The statement is the proof-of-possession kind, so the pipeline verifies
/// the kind gate, the freshness, the path and key bindings, and the proof
/// over the derived challenge; the legacy key-publication entry point
/// verifies the same statement alongside.
fn publication_round_trip(secret: &Multikey, suite: &str) {
    let position = position();
    let pop = create_key_publication_pop(secret, suite, PUBLISHED_PATH.as_bytes(), &position)
        .expect("the publication prover succeeds under compat");
    assert_eq!(
        pop.proof.kind().unwrap(),
        ProofKind::ProofOfPossession,
        "the publication statement carries the proof-of-possession kind"
    );
    assert!(
        pop.advanced_key.is_none(),
        "the compat publication codecs are stateless"
    );

    let published_key = key_wire(secret);
    let update = publication_update(&position, &published_key);
    let mut guard = SignStateGuard::new();
    verify_evidence(&pop.proof, &update, Some(&mut guard))
        .expect("the guarded pipeline accepts the publication statement");
    verify_evidence(&pop.proof, &update, None)
        .expect("the stateless pipeline accepts the publication statement");
    verify_key_publication_pop(&pop.proof, &position, None)
        .expect("the legacy entry point accepts the publication statement too");
}

/// run the full authorization round trip of one classic codec class
fn authorization_round_trip(secret: &Multikey, suite: &str) {
    let position = position();
    let pop = create_authorization_pop(secret, suite, &position)
        .expect("the authorization prover succeeds under compat");
    assert_eq!(
        pop.proof.kind().unwrap(),
        ProofKind::Authorization,
        "the authorization statement carries the authorization kind"
    );
    assert!(
        pop.advanced_key.is_none(),
        "the six classic codecs are stateless"
    );
    let mut guard = SignStateGuard::new();
    verify_authorization_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the guarded authorization verification accepts the statement");
    verify_authorization_pop(&pop.proof, &position, None)
        .expect("the unguarded verification accepts a stateless statement");
}

/// Ed25519 authorization round trip from the fixed seed
#[test]
fn test_authorization_round_trip_ed25519() {
    authorization_round_trip(
        &fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32]),
        "eddsa-msig-v1",
    );
}

/// secp256k1 authorization round trip from the fixed scalar
#[test]
fn test_authorization_round_trip_es256k() {
    authorization_round_trip(
        &fixed_secret(Codec::Secp256K1Priv, &[1u8; 32]),
        "es256k-msig-v1",
    );
}

/// P-256 authorization round trip from the fixed scalar
#[test]
fn test_authorization_round_trip_es256() {
    authorization_round_trip(&fixed_secret(Codec::P256Priv, &[1u8; 32]), "es256-msig-v1");
}

/// P-384 authorization round trip from the fixed scalar
#[test]
fn test_authorization_round_trip_es384() {
    authorization_round_trip(&fixed_secret(Codec::P384Priv, &[1u8; 48]), "es384-msig-v1");
}

/// P-521 authorization round trip from the fixed scalar
#[test]
fn test_authorization_round_trip_es521() {
    authorization_round_trip(&fixed_secret(Codec::P521Priv, &[1u8; 66]), "es521-msig-v1");
}

/// RSA-2048 authorization round trip; the test needs host randomness for
/// keygen
#[test]
fn test_authorization_round_trip_rs256() {
    authorization_round_trip(&random_secret(Codec::Rsa2048Priv), "rs256-msig-v1");
}

/// the post-quantum control of the compat matrix: the default authorization
/// set still verifies with the feature active
#[test]
fn test_authorization_round_trip_ml_dsa_control() {
    authorization_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
}

// -- the publication round trips through the uniform pipeline

/// Ed25519 publication round trip from the fixed seed
#[test]
fn test_publication_round_trip_ed25519() {
    publication_round_trip(
        &fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32]),
        "eddsa-msig-v1",
    );
}

/// secp256k1 publication round trip from the fixed scalar
#[test]
fn test_publication_round_trip_es256k() {
    publication_round_trip(
        &fixed_secret(Codec::Secp256K1Priv, &[1u8; 32]),
        "es256k-msig-v1",
    );
}

/// P-256 publication round trip from the fixed scalar
#[test]
fn test_publication_round_trip_es256() {
    publication_round_trip(&fixed_secret(Codec::P256Priv, &[1u8; 32]), "es256-msig-v1");
}

/// P-384 publication round trip from the fixed scalar
#[test]
fn test_publication_round_trip_es384() {
    publication_round_trip(&fixed_secret(Codec::P384Priv, &[1u8; 48]), "es384-msig-v1");
}

/// P-521 publication round trip from the fixed scalar
#[test]
fn test_publication_round_trip_es521() {
    publication_round_trip(&fixed_secret(Codec::P521Priv, &[1u8; 66]), "es521-msig-v1");
}

/// RSA-2048 publication round trip; the test needs host randomness for
/// keygen
#[test]
fn test_publication_round_trip_rs256() {
    publication_round_trip(&random_secret(Codec::Rsa2048Priv), "rs256-msig-v1");
}

/// the post-quantum publication control of the compat matrix: the default
/// publication set still verifies with the feature active
#[test]
fn test_publication_round_trip_ml_dsa_control() {
    publication_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
}
