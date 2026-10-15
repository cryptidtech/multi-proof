// SPDX-License-Identifier: Apache-2.0

//! Round trips and rejection paths of the statement protocol's signature
//! family.
//!
//! The happy paths run the prover's `create_key_publication_pop` (and its
//! authorization form) against the verifier's matching entry point for one
//! signing codec per family class: Ed25519, the secp256k1 and NIST curve
//! classes, ML-DSA, MAYO, FN-DSA, SLH-DSA, RSA, Lamport-Merkle, and the
//! XMSS class behind the `slow-tests` feature. The post-quantum classes
//! round-trip both roles in every build; the classic classes hold their
//! authorization round trips in `compat.rs` under the `compat` feature,
//! because the authorization role is post-quantum-only by default. The
//! key-publication gate admits the post-quantum classes and `XEdDSA` in
//! every build and the classic classes only under the `compat` feature,
//! so the classic publication round trips below hold under `compat` and
//! every other codec reports `MultiproofError::NonPqKeyPublication`.
//!
//! The stateful Lamport-Merkle cases exercise the guard rules: a leaf the
//! guard already backed rejects as `StatefulLeafReuse`, a leaf below the
//! highest backed index rejects as `StatefulLeafRegression`, and a stateful
//! verification without a guard fails closed as `StatefulKeyUnguarded`.
//! The regression construction relies on the depth-1 default tree holding
//! exactly two leaves: the advanced key signs leaf 1, the genesis-state key
//! signs leaf 0, so verifying the leaf-1 statement first puts every
//! later leaf-0 statement below the highest backed index while leaf 0
//! itself stays unbacked.
//!
//! Tests that generate keys from the host randomness through the `rand`
//! dev-dependency say so in their doc comments; every other test builds its
//! keys from fixed seed or scalar fixtures and is deterministic across
//! runs and machines.

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::freshness::PositionContext;
use multi_proof::{
    AttrId, Builder as StatementBuilder, CreatedPop, Error, Multiproof, MultiproofError, ProofRole,
    SignStateGuard, create_authorization_pop, create_key_publication_pop, transcript,
    verify_authorization_pop, verify_key_publication_pop,
};
#[cfg(feature = "compat")]
use multi_sig::ViewBuilder as MultisigViewBuilder;
use multi_sig::{Builder as MultisigBuilder, Multisig};
use multi_trait::{EncodeInto, Null as _, TryDecodeFrom};
use multi_transcript::TranscriptMode;
use multi_util::{CodecInfo, Varbytes, Varuint};

/// the application context the key-publication statements of these tests
/// publish into
const CONTEXT: &[u8] = b"pop-signature-context";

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

/// the fixed position context of these tests: real genesis and predecessor
/// CIDs, a non-lipmaa position, and a fixed subject
fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"pop-signature genesis entry"),
        prev_cid: fixed_cid(b"pop-signature previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"pop-signature-subject".to_vec(),
    }
}

/// a secret key built from fixed key bytes
fn fixed_secret(codec: Codec, bytes: &[u8]) -> Multikey {
    MultikeyBuilder::new(codec)
        .with_key_bytes(bytes)
        .try_build()
        .expect("a fixed-secret key builds")
}

/// the fixed Ed25519 secret key of the rejection tests and its class
fn ed25519_secret() -> Multikey {
    fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32])
}

/// a fixed scalar secret key of the given scalar width; the scalar codecs
/// are classic, so the helper runs under the `compat` feature
#[cfg(feature = "compat")]
fn scalar_secret(codec: Codec, scalar_len: usize) -> Multikey {
    fixed_secret(codec, &vec![1u8; scalar_len])
}

/// a random secret key of the given codec from the host randomness
fn random_secret(codec: Codec) -> Multikey {
    MultikeyBuilder::new_from_random_bytes(codec, &mut rand::rng())
        .expect("random keygen succeeds")
        .try_build()
        .expect("a random key builds")
}

/// run the full key-publication round trip of one stateless codec class
fn key_publication_round_trip(secret: &Multikey, suite: &str) -> CreatedPop {
    let position = position();
    let pop = create_key_publication_pop(secret, suite, CONTEXT, &position)
        .expect("the key-publication prover succeeds");
    assert!(
        pop.advanced_key.is_none(),
        "stateless codecs do not advance"
    );
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the guarded verification accepts the statement");
    // a stateless key also verifies without a guard
    verify_key_publication_pop(&pop.proof, &position, None)
        .expect("the unguarded verification accepts a stateless statement");
    pop
}

/// run the full authorization round trip of one stateless codec class
fn authorization_round_trip(secret: &Multikey, suite: &str) {
    let position = position();
    let pop = create_authorization_pop(secret, suite, &position)
        .expect("the authorization prover succeeds");
    assert!(
        pop.advanced_key.is_none(),
        "stateless codecs do not advance"
    );
    let mut guard = SignStateGuard::new();
    verify_authorization_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the guarded verification accepts the authorization statement");
    verify_authorization_pop(&pop.proof, &position, None)
        .expect("the unguarded verification accepts a stateless authorization statement");
}

// -- key-publication round trips, one test per deterministic codec class

/// Ed25519 round trip from the fixed seed; the classic class publishes
/// under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_ed25519() {
    key_publication_round_trip(&ed25519_secret(), "eddsa-msig-v1");
}

/// secp256k1 round trip from the fixed scalar; the stack emits the low-s
/// form itself, and the classic class publishes under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_es256k() {
    key_publication_round_trip(&scalar_secret(Codec::Secp256K1Priv, 32), "es256k-msig-v1");
}

/// P-256 round trip from the fixed scalar; the prover normalizes a high-s
/// signature into the low-s form the verifier enforces, and the classic
/// class publishes under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_es256() {
    key_publication_round_trip(&scalar_secret(Codec::P256Priv, 32), "es256-msig-v1");
}

/// P-384 round trip from the fixed scalar; the classic class publishes
/// under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_es384() {
    key_publication_round_trip(&scalar_secret(Codec::P384Priv, 48), "es384-msig-v1");
}

/// P-521 round trip from the fixed scalar; the classic class publishes
/// under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_es521() {
    key_publication_round_trip(&scalar_secret(Codec::P521Priv, 66), "es521-msig-v1");
}

/// ML-DSA-65 round trip from the fixed 32-byte seed
#[test]
fn test_key_publication_round_trip_ml_dsa_65() {
    key_publication_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
}

/// ML-DSA-87 round trip from the fixed 32-byte seed
#[test]
fn test_key_publication_round_trip_ml_dsa_87() {
    key_publication_round_trip(
        &fixed_secret(Codec::MlDsa87Priv, &[0x07u8; 32]),
        "ml-dsa-87-v1",
    );
}

/// MAYO-1 round trip from the fixed 24-byte seed
#[test]
fn test_key_publication_round_trip_mayo_1() {
    key_publication_round_trip(&fixed_secret(Codec::Mayo1Priv, &[0x09u8; 24]), "mayo-1-v1");
}

/// MAYO-3 round trip from the fixed 32-byte seed
#[test]
fn test_key_publication_round_trip_mayo_3() {
    key_publication_round_trip(&fixed_secret(Codec::Mayo3Priv, &[0x09u8; 32]), "mayo-3-v1");
}

/// MAYO-5 round trip from the fixed 40-byte seed
#[test]
fn test_key_publication_round_trip_mayo_5() {
    key_publication_round_trip(&fixed_secret(Codec::Mayo5Priv, &[0x09u8; 40]), "mayo-5-v1");
}

/// FN-DSA-512 round trip; the test needs host randomness for keygen
#[test]
fn test_key_publication_round_trip_fn_dsa_512() {
    let secret = random_secret(Codec::FnDsa512Priv);
    key_publication_round_trip(&secret, "fn-dsa-512-v1");
}

/// FN-DSA-1024 round trip; the test needs host randomness for keygen
#[test]
fn test_key_publication_round_trip_fn_dsa_1024() {
    let secret = random_secret(Codec::FnDsa1024Priv);
    key_publication_round_trip(&secret, "fn-dsa-1024-v1");
}

/// SLH-DSA round trip; the test needs host randomness for keygen
#[test]
fn test_key_publication_round_trip_slh_dsa() {
    let secret = random_secret(Codec::SlhDsaSha2128FPriv);
    key_publication_round_trip(&secret, "slh-dsa-sha2-128f-v1");
}

/// RSA-2048 round trip; the test needs host randomness for keygen, and the
/// classic class publishes under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_rsa_2048() {
    let secret = random_secret(Codec::Rsa2048Priv);
    key_publication_round_trip(&secret, "rs256-msig-v1");
}

/// RSA-3072 round trip; the test needs host randomness for keygen, and the
/// classic class publishes under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_key_publication_round_trip_rsa_3072() {
    let secret = random_secret(Codec::Rsa3072Priv);
    key_publication_round_trip(&secret, "rs256-msig-v1");
}

/// the post-quantum authorization round trip that runs in every build
#[test]
fn test_authorization_round_trip_ml_dsa_65() {
    authorization_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
}

// -- stateful Lamport-Merkle: advanced-key flow and the guard rules

/// the fixed Lamport-Merkle class of the stateful cases: a random depth-1
/// tree whose two leaves the statements below consume; the test needs host
/// randomness for keygen
fn lamport_secret() -> Multikey {
    random_secret(Codec::LamportMerkleBlake3256Priv)
}

/// the leaf index a stateful key is positioned at
fn next_leaf_index(key: &Multikey) -> usize {
    MultikeyViewBuilder::new(key)
        .merkle_state()
        .build()
        .expect("a merkle key opens its state view")
        .next_index()
        .expect("a merkle private key reads its next leaf index")
}

/// a key-publication statement signed from the given stateful key state
fn lamport_pop(secret: &Multikey) -> CreatedPop {
    create_key_publication_pop(secret, "lamport-merkle-blake3-256-v1", CONTEXT, &position())
        .expect("the stateful prover succeeds")
}

/// the prover returns the advanced key and the advanced key signs the next
/// leaf of the same tree
#[test]
fn test_stateful_advanced_key_round_trip() {
    let secret = lamport_secret();
    assert_eq!(next_leaf_index(&secret), 0);
    let first = lamport_pop(&secret);
    let advanced = first
        .advanced_key
        .as_ref()
        .expect("a stateful prover returns the advanced key");
    assert_eq!(next_leaf_index(advanced), 1);

    // the advanced key signs the second leaf of the same tree, whose
    // statement verifies against the same public key material
    let second = lamport_pop(advanced);
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&second.proof, &position(), Some(&mut guard))
        .expect("the leaf-1 statement verifies");
}

/// verifying one stateful statement twice with one guard rejects the replay
///
/// The first verification backs leaf 0 for the key's material; the replay
/// claims the same leaf, so the guard rejects it as a reuse.
#[test]
fn test_stateful_replay_rejected() {
    let secret = lamport_secret();
    let pop = lamport_pop(&secret);
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position(), Some(&mut guard))
        .expect("the first verification backs the leaf");
    let err = verify_key_publication_pop(&pop.proof, &position(), Some(&mut guard))
        .expect_err("the replay of a backed leaf rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::StatefulLeafReuse(0))
        ),
        "expected StatefulLeafReuse, got {err:?}"
    );
}

/// a statement whose signature claims a leaf below the highest backed index
/// rejects as a regression
///
/// The flow: the leaf-1 statement verifies first and records leaf 1 as the
/// highest backed index, then the leaf-0 statement — signed from the
/// genesis state the advanced key left behind — claims leaf 0, which is
/// below that index and not backed, so the guard rejects the regression
/// rather than the reuse.
#[test]
fn test_stateful_regression_rejected() {
    let secret = lamport_secret();
    let genesis = lamport_pop(&secret);
    let advanced = genesis
        .advanced_key
        .as_ref()
        .expect("a stateful prover returns the advanced key");
    let next = lamport_pop(advanced);

    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&next.proof, &position(), Some(&mut guard))
        .expect("the leaf-1 statement verifies and records the highest index");
    let err = verify_key_publication_pop(&genesis.proof, &position(), Some(&mut guard))
        .expect_err("the leaf-0 statement rejects below the highest backed index");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::StatefulLeafRegression(0))
        ),
        "expected StatefulLeafRegression, got {err:?}"
    );
}

/// a stateful verification without a guard fails closed
#[test]
fn test_stateful_unguarded_rejected() {
    let secret = lamport_secret();
    let pop = lamport_pop(&secret);
    let err = verify_key_publication_pop(&pop.proof, &position(), None)
        .expect_err("a stateful statement without a guard fails closed");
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

/// the XMSS class round trip behind the `slow-tests` feature; the test
/// needs host randomness for keygen and runs in extended suites only
#[cfg(feature = "slow-tests")]
#[test]
fn test_key_publication_round_trip_xmss() {
    let secret = random_secret(Codec::XmssSha210256Priv);
    let position = position();
    let pop = create_key_publication_pop(&secret, "xmss-2-10-256-v1", CONTEXT, &position)
        .expect("the XMSS prover succeeds");
    assert!(
        pop.advanced_key.is_some(),
        "a stateful prover returns the advanced key"
    );
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the XMSS statement verifies");
    let err = verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect_err("the replay of a backed leaf rejects");
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::StatefulLeafReuse(index)) if index <= 1024),
        "expected StatefulLeafReuse, got {err:?}"
    );
}

/// the stateful authorization round trip with the guard
#[test]
fn test_authorization_round_trip_lamport_merkle() {
    let secret = lamport_secret();
    let position = position();
    let pop = create_authorization_pop(&secret, "lamport-merkle-blake3-256-v1", &position)
        .expect("the stateful authorization prover succeeds");
    let mut guard = SignStateGuard::new();
    verify_authorization_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the guarded authorization verification accepts the statement");
}

// -- prover fail-closed paths

/// an unknown scheme suite fails closed at the prover
#[test]
fn test_prover_rejects_unknown_suite() {
    let err =
        create_key_publication_pop(&ed25519_secret(), "no-such-suite-v9", CONTEXT, &position())
            .expect_err("an unknown suite fails closed");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnsupportedSuite(ref suite))
                if suite == "no-such-suite-v9"
        ),
        "expected UnsupportedSuite, got {err:?}"
    );
}

/// a registered but gate-pending suite fails closed at the prover
#[test]
fn test_prover_rejects_gate_pending_suite() {
    let err =
        create_key_publication_pop(&ed25519_secret(), "ml-kem-768-vg-v1", CONTEXT, &position())
            .expect_err("a gate-pending suite fails closed");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::UnsupportedSuite(ref suite))
                if suite == "ml-kem-768-vg-v1"
        ),
        "expected UnsupportedSuite, got {err:?}"
    );
}

/// an active suite outside the signature family belongs to its own proof
/// family: the shared prover routes the call there, and the family's rules
/// reject a key their pairing does not admit — the `XEdDSA` suite's prover
/// rejects an Ed25519 secret as a codec mismatch, not an unsupported codec
#[test]
fn test_prover_routes_a_non_signature_suite_to_its_family() {
    let err =
        create_key_publication_pop(&ed25519_secret(), "xeddsa-x25519-v1", CONTEXT, &position())
            .expect_err("an Ed25519 secret fails the XEdDSA pairing");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::CodecMismatch {
                statement: Codec::XeddsaMsig,
                signature: Codec::Ed25519Pub,
            })
        ),
        "expected CodecMismatch, got {err:?}"
    );
}

/// a key outside the proof codec's algorithm pairing fails closed at the
/// prover before any statement exists
#[test]
fn test_prover_rejects_key_pairing() {
    let secret = fixed_secret(Codec::MlDsa87Priv, &[0x07u8; 32]);
    let err = create_key_publication_pop(&secret, "ml-dsa-65-v1", CONTEXT, &position())
        .expect_err("a mismatched key pairing fails closed");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::CodecMismatch {
                statement: Codec::MlDsa65Msig,
                signature: Codec::MlDsa87Pub,
            })
        ),
        "expected CodecMismatch, got {err:?}"
    );
}

/// a classic codec fails closed at the prover's authorization entry point
/// without the `compat` feature
#[cfg(not(feature = "compat"))]
#[test]
fn test_prover_rejects_classic_authorization() {
    let err = create_authorization_pop(&ed25519_secret(), "eddsa-msig-v1", &position())
        .expect_err("an unauthorized classic codec fails closed");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqAuthorization(Codec::EddsaMsig))
        ),
        "expected NonPqAuthorization, got {err:?}"
    );
}

// -- verifier rejection paths over crafted statements

/// rebuild a statement around a new proof payload, keeping every other
/// container fact
fn replace_proof_data(mp: &Multiproof, proof: &[u8]) -> Multiproof {
    let mut builder = StatementBuilder::new(mp.codec()).with_comment(&mp.comment);
    for (id, value) in &mp.attributes {
        if *id == AttrId::ProofData {
            continue;
        }
        builder = builder.with_attribute(*id, value.as_slice());
    }
    builder
        .with_proof_data(proof)
        .try_build()
        .expect("a statement re-assembled from a validated statement builds")
}

/// the proof payload of a statement, decoded as a Multisig
fn proof_multisig(mp: &Multiproof) -> Multisig {
    let bytes = mp
        .attributes
        .get(&AttrId::ProofData)
        .expect("a statement carries its proof payload");
    let (ms, rest) = Multisig::try_decode_from(bytes.as_slice())
        .expect("a produced proof payload decodes as a Multisig");
    assert!(rest.is_empty(), "the proof payload decodes completely");
    ms
}

/// re-encode a two-attribute Multisig wire with its attribute pairs swapped
///
/// The varuint forms of this stack decode strictly canonically, so a padded
/// count cannot decode; what does decode but re-encode differently is the
/// pair order: the decoder folds the pairs into its canonical map in read
/// order, so the swapped wire decodes to the same Multisig, while the
/// re-encode emits the pairs in ascending attribute-code order.
fn swapped_pairs_wire(canonical: &[u8]) -> Vec<u8> {
    let (sigil, rest) = Codec::try_decode_from(canonical).expect("the sigil decodes");
    assert_eq!(sigil, multi_sig::ms::SIGIL);
    let (codec, rest) = Codec::try_decode_from(rest).expect("the codec decodes");
    let (message, rest) = Varbytes::try_decode_from(rest).expect("the message decodes");
    let (count, mut rest) = Varuint::<usize>::try_decode_from(rest).expect("the count decodes");
    let count = count.to_inner();
    assert_eq!(count, 2, "the craft targets a two-attribute multisig");
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
    for _ in 0..count {
        let (id, next) = Varuint::<u8>::try_decode_from(rest).expect("the attribute id decodes");
        let (value, next) = Varbytes::try_decode_from(next).expect("the attribute value decodes");
        pairs.push((Vec::from(id), Varbytes::new(value.to_inner()).encode_into()));
        rest = next;
    }
    assert!(rest.is_empty(), "the canonical payload decodes completely");
    let mut out = Vec::with_capacity(canonical.len());
    out.extend_from_slice(&Vec::from(sigil));
    out.extend_from_slice(&Vec::from(codec));
    out.extend_from_slice(&Varbytes::new(message.to_inner()).encode_into());
    out.extend_from_slice(&Vec::from(Varuint(count)));
    // emit the pairs in the reverse of the read order, which no canonical
    // encode ever emits
    for (id, value) in pairs.iter().rev() {
        out.extend_from_slice(id);
        out.extend_from_slice(value);
    }
    out
}

/// big-endian subtraction `n - s` of equal-width operands, the test-local
/// mirror of the crate's low-s normalization arithmetic; the low-s rule is
/// compat-gated, so the helper is too
#[cfg(feature = "compat")]
fn big_sub(minuend: &[u8; 32], subtrahend: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for (index, byte) in out.iter_mut().enumerate().rev() {
        let a = u16::from(minuend[index]);
        let b = u16::from(subtrahend[index]) + borrow;
        if a < b {
            *byte = u8::try_from(a + 256 - b).expect("a one-byte borrow difference fits");
            borrow = 1;
        } else {
            *byte = u8::try_from(a - b).expect("a one-byte difference fits");
            borrow = 0;
        }
    }
    assert_eq!(borrow, 0, "the minuend dominates every tested subtrahend");
    out
}

/// a proof role presented to the wrong entry point rejects both ways, and
/// the role check precedes every other rule
#[test]
fn test_role_mismatch_both_directions() {
    let secret = fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]);
    let authorization = create_authorization_pop(&secret, "ml-dsa-65-v1", &position()).unwrap();
    let err = verify_key_publication_pop(&authorization.proof, &position(), None)
        .expect_err("an authorization statement rejects at the key-publication entry point");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::RoleMismatch {
                expected: ProofRole::KeyPublication,
                found: ProofRole::Authorization,
            })
        ),
        "expected RoleMismatch, got {err:?}"
    );

    let publication =
        create_key_publication_pop(&secret, "ml-dsa-65-v1", CONTEXT, &position()).unwrap();
    let err = verify_authorization_pop(&publication.proof, &position(), None)
        .expect_err("a key-publication statement rejects at the authorization entry point");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::RoleMismatch {
                expected: ProofRole::Authorization,
                found: ProofRole::KeyPublication,
            })
        ),
        "expected RoleMismatch, got {err:?}"
    );
}

/// a proof payload of another signing codec than the statement rejects on
/// the payload codec equality rule
#[test]
fn test_codec_mismatch_proof_payload() {
    let pop = key_publication_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
    let foreign = MultisigBuilder::new(Codec::Es256Msig)
        .with_message_bytes(&[0u8; 32])
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .expect("a synthetic multisig builds");
    let statement = replace_proof_data(&pop.proof, &Vec::from(foreign));
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a foreign-codec payload rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::CodecMismatch {
                statement: Codec::MlDsa65Msig,
                signature: Codec::Es256Msig,
            })
        ),
        "expected CodecMismatch, got {err:?}"
    );
}

/// a signature that does not sign for the published key's algorithm rejects
/// on the algorithmic codec pairing
#[test]
fn test_codec_mismatch_key_pairing() {
    let position = position();
    let signer = fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]);
    let published = fixed_secret(Codec::MlDsa87Priv, &[0x07u8; 32]);

    // a real ML-DSA-65 signature, paired with a statement that publishes an
    // ML-DSA-87 key: the statement rules hold, the algorithmic pairing does
    // not
    let mut transcript = transcript::statement_transcript(
        &StatementBuilder::new(Codec::MlDsa65Msig)
            .with_proof_data(&[0u8; 1])
            .with_proof_role(1)
            .with_key_algorithm(Codec::MlDsa87Pub)
            .with_public_key(&Vec::from(public_of(&published)))
            .with_context(CONTEXT)
            .with_subject(&position.subject)
            .with_freshness(&position.derive_freshness().unwrap())
            .with_scheme_suite("ml-dsa-65-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap(),
    )
    .unwrap();
    let mut challenge = [0u8; 32];
    transcript
        .challenge_bytes(b"sign-message", &mut challenge)
        .unwrap();
    let cross_signature = MultikeyViewBuilder::new(&signer)
        .sign()
        .build()
        .unwrap()
        .sign(&challenge, false, None)
        .unwrap();

    let statement = StatementBuilder::new(Codec::MlDsa65Msig)
        .with_proof_data(&Vec::from(cross_signature))
        .with_proof_role(1)
        .with_key_algorithm(Codec::MlDsa87Pub)
        .with_public_key(&Vec::from(public_of(&published)))
        .with_context(CONTEXT)
        .with_subject(&position.subject)
        .with_freshness(&position.derive_freshness().unwrap())
        .with_scheme_suite("ml-dsa-65-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect("the cross-family statement passes the statement rules");
    let err = verify_key_publication_pop(&statement, &position, None)
        .expect_err("a payload that signs for another algorithm rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::CodecMismatch {
                statement: Codec::MlDsa65Msig,
                signature: Codec::MlDsa87Pub,
            })
        ),
        "expected CodecMismatch, got {err:?}"
    );
}

/// the public key a secret key derives
fn public_of(secret: &Multikey) -> Multikey {
    MultikeyViewBuilder::new(secret)
        .conv()
        .build()
        .expect("the conv view opens")
        .to_public_key()
        .expect("the public key derives")
}

/// junk bytes after a complete Multisig reject on the trailing-bytes rule
///
/// Statement validation never inspects the proof payload's shape, so the
/// trailing material builds into a statement and the verify rejects it.
#[test]
fn test_trailing_proof_bytes_rejected() {
    let pop = key_publication_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
    let canonical = pop
        .proof
        .attributes
        .get(&AttrId::ProofData)
        .expect("a statement carries its proof payload")
        .clone();
    let mut trailing = canonical;
    trailing.extend_from_slice(b"junk");
    let statement = replace_proof_data(&pop.proof, &trailing);
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("trailing payload bytes reject");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "trailing bytes after the proof signature object"
            ))
        ),
        "expected the trailing-bytes attribute error, got {err:?}"
    );
}

/// a decoded Multisig that re-encodes differently than the carried bytes
/// rejects on the canonical re-encode rule
///
/// The craft swaps the two attribute pairs of a real Lamport-Merkle
/// signature wire; the same Multisig decodes from it, and the canonical
/// re-encode puts the pairs back in attribute-code order.
#[test]
fn test_non_canonical_reencode_rejected() {
    let secret = lamport_secret();
    let pop = lamport_pop(&secret);
    let canonical = pop
        .proof
        .attributes
        .get(&AttrId::ProofData)
        .expect("a statement carries its proof payload")
        .clone();
    let swapped = swapped_pairs_wire(&canonical);
    assert_ne!(swapped, canonical, "the swapped pairs differ on the wire");
    let statement = replace_proof_data(&pop.proof, &swapped);
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a non-canonical payload rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "the proof signature object does not canonically re-encode"
            ))
        ),
        "expected the re-encode attribute error, got {err:?}"
    );
}

/// a flipped signature byte fails the cryptographic verify while every
/// framing rule still holds
#[test]
fn test_tampered_signature_byte_rejected() {
    let pop = key_publication_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
    let mut ms = proof_multisig(&pop.proof);
    let sig_data = ms
        .attributes
        .get_mut(&multi_sig::AttrId::SigData)
        .expect("a produced signature carries its signature data");
    sig_data[10] ^= 0x01;
    let statement = replace_proof_data(&pop.proof, &Vec::from(ms));
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a tampered signature rejects");
    assert!(
        !matches!(
            err,
            Error::Multiproof(
                MultiproofError::RoleMismatch { .. }
                    | MultiproofError::CodecMismatch { .. }
                    | MultiproofError::InvalidAttribute(_, _)
            )
        ),
        "the tampered payload reached the cryptographic verify: {err:?}"
    );
}

/// a signature whose s component sits high in the curve order rejects, and
/// the complement the prover's normalization emits is the form that verifies
///
/// The prover normalizes before storing, so the flip starts from a produced
/// statement and only replaces the s component with its `n - s` complement.
/// The low-s rule runs after the key-publication gate, and only a classic
/// codec gates to it, so the rule holds under the `compat` feature.
#[cfg(feature = "compat")]
#[test]
fn test_high_s_rejected() {
    let pop = key_publication_round_trip(&scalar_secret(Codec::P256Priv, 32), "es256-msig-v1");
    let ms = proof_multisig(&pop.proof);
    let data = MultisigViewBuilder::new(&ms)
        .data()
        .build()
        .expect("the multisig data view opens")
        .sig_bytes()
        .expect("a produced signature carries its signature data");
    assert_eq!(data.len(), 64, "an ECDSA r||s signature is 64 bytes");

    // the complement arithmetic is its own inverse across the order, which
    // pins the n - s relation of the stored low-s component
    let low = &data[32..];
    let high = big_sub(&multi_proof::signature::P256_ORDER, low);
    assert_eq!(big_sub(&multi_proof::signature::P256_ORDER, &high), low);

    let mut high_ms = ms;
    high_ms.attributes.insert(multi_sig::AttrId::SigData, {
        let mut flipped = data.clone();
        flipped[32..].copy_from_slice(&high);
        flipped
    });
    let statement = replace_proof_data(&pop.proof, &Vec::from(high_ms));
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a high-s signature rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "signature s is not in the lower half of the curve order"
            ))
        ),
        "expected the low-s attribute error, got {err:?}"
    );
}

/// a statement verified against a moved position rejects on the freshness
/// rule
#[test]
fn test_freshness_mismatch_rejected() {
    let pop = key_publication_round_trip(
        &fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32]),
        "ml-dsa-65-v1",
    );
    let mut moved = position();
    moved.seqno += 1;
    let err = verify_key_publication_pop(&pop.proof, &moved, None)
        .expect_err("a moved position rejects the statement");
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::FreshnessMismatch)),
        "expected FreshnessMismatch, got {err:?}"
    );
}
