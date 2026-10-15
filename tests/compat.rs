// SPDX-License-Identifier: Apache-2.0

//! The classic-codec authorization round trips under the `compat` feature.
//!
//! The authorization role admits the six classic signature codecs only when
//! the crate builds with `compat`, so the classic round trips of the
//! signature family live here and run in the `compat` matrix. One
//! post-quantum control runs alongside them under the feature, which pins
//! the property that opening the compat list never displaces the default
//! post-quantum authorization set.

#![cfg(feature = "compat")]

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey};
use multi_proof::freshness::PositionContext;
use multi_proof::{SignStateGuard, create_authorization_pop, verify_authorization_pop};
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

/// run the full authorization round trip of one classic codec class
fn authorization_round_trip(secret: &Multikey, suite: &str) {
    let position = position();
    let pop = create_authorization_pop(secret, suite, &position)
        .expect("the authorization prover succeeds under compat");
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
