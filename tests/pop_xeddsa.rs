// SPDX-License-Identifier: Apache-2.0

//! `XEdDSA` proof-family round trip and rejection paths
//!
//! The `XEdDSA` family signs the `sign-message` challenge of a specialized
//! statement transcript: the fourteen base statement steps, the
//! `montgomery-public-key` and `edwards-public-key` lift steps, and the
//! squeeze over the canonical sign-zero Edwards form of the published
//! X25519 key. These tests run the prover and verifier end to end from
//! fixed fixtures, replay the absorb history independently, and walk every
//! rejection the family owns: the point-validation matrix, the role and
//! codec gates, statement tampering, and the per-suite proof cap.
//!
//! Every fixture is a fixed seed, and the challenge derivation is
//! deterministic, so the challenge facts reproduce byte for byte on every
//! machine. The `XEdDSA` signature payload is not: the signer draws a fresh
//! nonce per run, so these tests pin behavior, not payload bytes. The
//! known-answer vectors with their committed representative wires live in
//! the `xeddsa_kat` target.

use curve25519_dalek::{
    constants, edwards::EdwardsPoint, montgomery::MontgomeryPoint, scalar::Scalar,
};
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::freshness::PositionContext;
use multi_proof::{
    AttrId, Builder as StatementBuilder, Error, Multiproof, MultiproofError, ProofRole,
    SignStateGuard, UpdateContext, check_key, check_path, create_authorization_pop,
    create_key_publication_pop, transcript, verify_evidence, verify_key_publication_pop, xeddsa,
};
use multi_sig::{Builder as MultisigBuilder, Multisig, ViewBuilder as MultisigViewBuilder};
use multi_trait::{Null as _, TryDecodeFrom};
use multi_transcript::TranscriptMode;
use multi_util::CodecInfo as _;

/// the application context the key-publication statements of these tests
/// publish into
const CONTEXT: &[u8] = b"pop-xeddsa-context";

/// the registered `XEdDSA` suite of these tests
const SUITE: &str = "xeddsa-x25519-v1";

/// the Montgomery prime `p = 2^255 - 19`, little-endian: a `u` coordinate
/// at or above this value is a non-canonical encoding
const PRIME: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// the RFC 7748 Alice private key, the fixed signing fixture
const ALICE_SEED: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];

/// the RFC 7748 Alice public coordinate, the ladder output of the fixture
const ALICE_U: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];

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
        log_genesis_cid: fixed_cid(b"pop-xeddsa genesis entry"),
        prev_cid: fixed_cid(b"pop-xeddsa previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"pop-xeddsa-subject".to_vec(),
        log_vlad: b"pop-xeddsa log vlad".to_vec(),
        update_content: b"pop-xeddsa proposal content".to_vec(),
    }
}

/// the fixed Alice X25519 secret key
fn alice_secret() -> Multikey {
    MultikeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&ALICE_SEED)
        .try_build()
        .expect("the fixed secret key builds")
}

/// a secret key built from fixed key bytes
fn fixed_secret(codec: Codec, bytes: &[u8]) -> Multikey {
    MultikeyBuilder::new(codec)
        .with_key_bytes(bytes)
        .try_build()
        .expect("a fixed-secret key builds")
}

/// an X25519 public key over the given `u` coordinate
fn x25519_pub(u: &[u8; 32]) -> Multikey {
    MultikeyBuilder::new(Codec::X25519Pub)
        .with_key_bytes(u)
        .try_build()
        .expect("an X25519 public key builds")
}

/// the canonical sign-zero Edwards lift of a `u` coordinate, through the
/// dalek primitives these tests trust
fn lift(u: &[u8; 32]) -> EdwardsPoint {
    MontgomeryPoint(*u)
        .to_edwards(0)
        .expect("the coordinate lifts")
}

/// the Montgomery `u` coordinate of a statement's public-key attribute
fn statement_u(mp: &Multiproof) -> [u8; 32] {
    let key = mp
        .attributes
        .get(&AttrId::PublicKey)
        .expect("a statement carries its public key");
    let (wk, rest) = Multikey::try_decode_from(key.as_slice())
        .expect("the public key attribute decodes as a Multikey");
    assert!(
        rest.is_empty(),
        "the public key attribute decodes completely"
    );
    let bytes = MultikeyViewBuilder::new(&wk)
        .data()
        .build()
        .expect("the key data view opens")
        .key_bytes()
        .expect("the key bytes read");
    bytes.as_slice().try_into().expect("the key is 32 bytes")
}

/// a placeholder xeddsa key-publication statement over the given key
///
/// The proof payload stands in for the signature; the transcript binds the
/// proof-free statement, so the payload never affects a challenge.
fn xeddsa_statement(key: &Multikey) -> Multiproof {
    xeddsa_statement_with_payload(key, &[0u8; 1])
}

/// a placeholder xeddsa key-publication statement over the given key and
/// proof payload
fn xeddsa_statement_with_payload(key: &Multikey, proof: &[u8]) -> Multiproof {
    StatementBuilder::new(Codec::XeddsaMsig)
        .with_comment("pop-xeddsa unit statement")
        .with_proof_data(proof)
        .with_proof_role(ProofRole::KeyPublication.id())
        .with_key_algorithm(key.codec())
        .with_public_key(&Vec::from(key.clone()))
        .with_context(CONTEXT)
        .with_subject(&position().subject)
        .with_freshness(&position().derive_freshness().unwrap())
        .with_scheme_suite(SUITE)
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect("a placeholder xeddsa statement builds")
}

/// the family challenge of a statement, replayed through the documented
/// absorb history: the fourteen base steps, the two key-point steps, and
/// the squeeze
fn replayed_challenge(mp: &Multiproof) -> [u8; 32] {
    let mut ts = transcript::statement_transcript(mp).expect("a statement transcript opens");
    let u = statement_u(mp);
    let a_ed = lift(&u);
    ts.append_label(b"montgomery-public-key", &u);
    ts.append_label(b"edwards-public-key", &a_ed.compress().to_bytes());
    let mut challenge = [0u8; 32];
    ts.challenge_bytes(b"sign-message", &mut challenge)
        .expect("the sign-message challenge derives");
    challenge
}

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

/// the 64-byte `R || s` signature body of a Multisig
fn signature_body(ms: &Multisig) -> Vec<u8> {
    MultisigViewBuilder::new(ms)
        .data()
        .build()
        .expect("the signature data view opens")
        .sig_bytes()
        .expect("the signature body reads")
}

// -- round trip

/// the Alice X25519 key publishes and verifies: the prover's statement
/// verifies for and without a guard, the stateless prover returns no
/// advanced key, the body is a 64-byte `R || s`, and the challenge is
/// deterministic across runs
#[test]
fn test_key_publication_round_trip() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");
    assert!(
        pop.advanced_key.is_none(),
        "a stateless codec returns no advanced key"
    );
    assert_eq!(
        statement_u(&pop.proof),
        ALICE_U,
        "the statement publishes the RFC 7748 ladder output"
    );
    let ms = proof_multisig(&pop.proof);
    assert_eq!(ms.codec(), Codec::XeddsaMsig);
    assert_eq!(
        signature_body(&ms).len(),
        64,
        "the signature body is R || s"
    );

    verify_key_publication_pop(&pop.proof, &position, None).expect("the statement verifies");
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the statement verifies for a stateless key with a guard too");

    // a fresh run signs a fresh nonce but derives the same challenge
    let again = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("a second prover run succeeds");
    assert_eq!(
        xeddsa::sign_message(&pop.proof).unwrap(),
        xeddsa::sign_message(&again.proof).unwrap(),
        "the challenge is deterministic across runs"
    );
}

/// the family challenge derives over the two key-point steps: the replayed
/// absorb history equals the library derivation, and the base transcript
/// alone derives a different value
#[test]
fn test_challenge_derives_from_the_family_steps() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");

    let replayed = replayed_challenge(&pop.proof);
    let challenge = xeddsa::sign_message(&pop.proof).expect("the family challenge derives");
    assert_eq!(challenge, replayed, "the replay matches the derivation");

    let mut base =
        transcript::statement_transcript(&pop.proof).expect("a statement transcript opens");
    let mut base_challenge = [0u8; 32];
    base.challenge_bytes(b"sign-message", &mut base_challenge)
        .expect("the base challenge derives");
    assert_ne!(
        base_challenge, challenge,
        "the base transcript alone is not the family challenge"
    );
}

// -- the point-validation matrix

/// the canonical-encoding step rejects `u` encodings at or above the
/// Montgomery prime, before any point arithmetic runs
#[test]
fn test_non_canonical_u_rejects() {
    let mut above = PRIME;
    above[0] += 6;
    for u in [PRIME, above] {
        let statement = xeddsa_statement(&x25519_pub(&u));
        let err = verify_key_publication_pop(&statement, &position(), None)
            .expect_err("a non-canonical u encoding rejects");
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidAttribute(
                    AttrId::PublicKey,
                    "non-canonical X25519 public key encoding"
                ))
            ),
            "u = {u:?}: expected the non-canonical rejection, got {err:?}"
        );
    }
}

/// the on-curve small-order coordinates reject after the lift: u = 0 lifts
/// to the order-2 point and u = 1 to an order-4 point
#[test]
fn test_small_order_u_rejects() {
    let mut one = [0u8; 32];
    one[0] = 1;
    for u in [[0u8; 32], one] {
        let statement = xeddsa_statement(&x25519_pub(&u));
        let err = verify_key_publication_pop(&statement, &position(), None)
            .expect_err("a small-order key rejects");
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidAttribute(
                    AttrId::PublicKey,
                    "small-order X25519 public key"
                ))
            ),
            "u = {u:?}: expected the small-order rejection, got {err:?}"
        );
    }
}

/// a canonical coordinate of a twist point rejects at the lift step
#[test]
fn test_off_curve_u_rejects() {
    // the small-order twist representative of the multi-key small-order
    // table: canonical, but not a curve point
    let twist: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x28, 0xb3, 0x51, 0xfd, 0x59, 0x9c, 0xae, 0xc3, 0x3f, 0x6d, 0x8a,
        0x58, 0x24, 0x14, 0x0d, 0x0c, 0x7c, 0x2a, 0x36, 0xb5, 0x0f, 0x3e, 0x0d, 0x6f, 0x5d, 0x03,
        0x2b, 0x02,
    ];
    let statement = xeddsa_statement(&x25519_pub(&twist));
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a twist coordinate rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::PublicKey,
                "X25519 key is not on the curve"
            ))
        ),
        "expected the off-curve rejection, got {err:?}"
    );
}

/// a curve point with a torsion component passes the encoding and lift
/// steps but fails the L * `A_ed` == identity rule
#[test]
fn test_mixed_order_u_rejects() {
    let mixed = EdwardsPoint::mul_base(&Scalar::ONE) + constants::EIGHT_TORSION[2];
    let u = mixed.to_montgomery().to_bytes();
    assert!(u < PRIME, "the mixed-order coordinate is canonical");
    let statement = xeddsa_statement(&x25519_pub(&u));
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a mixed-order key rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::PublicKey,
                "mixed-order X25519 public key"
            ))
        ),
        "expected the mixed-order rejection, got {err:?}"
    );
}

// -- proof-payload and statement tampering

/// an s component above the group order is not a canonical scalar: the
/// statement reaches the strict cryptographic verify and rejects there
#[test]
fn test_high_s_rejects() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");

    let mut body = signature_body(&proof_multisig(&pop.proof));
    for byte in &mut body[32..] {
        *byte = 0xff;
    }
    body[63] &= 0x7f;
    let tampered = MultisigBuilder::new(Codec::XeddsaMsig)
        .with_signature_bytes(&body)
        .try_build()
        .expect("the tampered signature body builds");
    let statement = replace_proof_data(&pop.proof, &Vec::from(tampered));

    let err = verify_key_publication_pop(&statement, &position, None)
        .expect_err("a high-s signature rejects");
    assert!(
        matches!(err, Error::Multikey(_)),
        "expected the strict cryptographic rejection, got {err:?}"
    );
}

/// one flipped signature bit rejects at the cryptographic verify, while
/// every framing rule still holds along the way
#[test]
fn test_flipped_proof_byte_rejects() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");

    let mut body = signature_body(&proof_multisig(&pop.proof));
    body[5] ^= 0x01;
    let tampered = MultisigBuilder::new(Codec::XeddsaMsig)
        .with_signature_bytes(&body)
        .try_build()
        .expect("the tampered signature body builds");
    let statement = replace_proof_data(&pop.proof, &Vec::from(tampered));

    let err = verify_key_publication_pop(&statement, &position, None)
        .expect_err("a flipped signature byte rejects");
    assert!(
        matches!(err, Error::Multikey(_)),
        "expected the cryptographic rejection, got {err:?}"
    );
}

/// one flipped statement byte inside the bound context changes the absorb
/// history, so the signature no longer backs the statement: the wire still
/// decodes and the cryptographic verify is the rejection surface
#[test]
fn test_flipped_statement_byte_rejects() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");

    let mut wire = Vec::from(pop.proof);
    let needle = CONTEXT;
    let at = wire
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the context appears in the wire");
    wire[at] ^= 0x01;

    let (statement, rest) = Multiproof::try_decode_from(wire.as_slice())
        .expect("the flipped wire still decodes as a Multiproof");
    assert!(rest.is_empty(), "the flipped wire decodes completely");
    let err = verify_key_publication_pop(&statement, &position, None)
        .expect_err("a flipped statement byte rejects");
    assert!(
        matches!(err, Error::Multikey(_)),
        "expected the cryptographic rejection, got {err:?}"
    );
}

// -- role and codec gates

/// the `XEdDSA` suite is key-publication only: an authorization statement
/// over the suite cannot build — its registered role table allows the
/// key-publication role only — and the prover's authorization entry consult
/// rejects the codec closed
#[test]
fn test_role_misuse_rejects() {
    let err = StatementBuilder::new(Codec::XeddsaMsig)
        .with_comment("pop-xeddsa unit statement")
        .with_proof_data(&[0u8; 1])
        .with_proof_role(ProofRole::Authorization.id())
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&Vec::from(x25519_pub(&ALICE_U)))
        .with_key_purpose(0)
        .with_freshness(&position().derive_freshness().unwrap())
        .with_subject(&position().subject)
        .with_scheme_suite(SUITE)
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect_err("the xeddsa role table rejects an authorization statement");
    let Error::Multiproof(MultiproofError::RoleNotAllowed { suite, role }) = err else {
        panic!("expected RoleNotAllowed, got {err:?}")
    };
    assert_eq!(suite, SUITE);
    assert_eq!(role, ProofRole::Authorization);

    let err = create_authorization_pop(&alice_secret(), SUITE, &position())
        .expect_err("an XEdDSA authorization prover call rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqAuthorization(Codec::XeddsaMsig))
        ),
        "expected NonPqAuthorization, got {err:?}"
    );
}

/// an `XEdDSA` proof speaks for the X25519 key alone: the prover rejects a
/// non-X25519 secret key and the verifier rejects a statement whose
/// published key is another codec
#[test]
fn test_key_codec_pairing_rejects() {
    let position = position();
    let ed = fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32]);
    let err = create_key_publication_pop(&ed, SUITE, CONTEXT, &position)
        .expect_err("an Ed25519 secret rejects at the XEdDSA prover");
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

    // a statement whose key algorithm and key are Ed25519 but whose
    // coordinate material lifts cleanly reaches the family pairing rule;
    // the payload is a canonical xeddsa-msig body so the pairing rule and
    // not a decode failure is the rejection surface
    let key = MultikeyBuilder::new(Codec::Ed25519Pub)
        .with_key_bytes(&ALICE_U)
        .try_build()
        .expect("the Ed25519 key builds");
    let payload = MultisigBuilder::new(Codec::XeddsaMsig)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .expect("the placeholder signature builds");
    let statement = xeddsa_statement_with_payload(&key, &Vec::from(payload));
    let err = verify_key_publication_pop(&statement, &position, None)
        .expect_err("an XEdDSA statement over an Ed25519 key rejects");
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

// -- the per-suite proof cap

/// the registered `XEdDSA` suite caps its proof payload at 4 KiB, and a
/// statement over the cap rejects closed at the build
#[test]
fn test_oversize_proof_rejects() {
    let key = x25519_pub(&ALICE_U);
    let payload = [0xEDu8; 4_097];
    let err = StatementBuilder::new(Codec::XeddsaMsig)
        .with_comment("pop-xeddsa unit statement")
        .with_proof_data(&payload)
        .with_proof_role(ProofRole::KeyPublication.id())
        .with_key_algorithm(key.codec())
        .with_public_key(&Vec::from(key))
        .with_context(CONTEXT)
        .with_subject(&position().subject)
        .with_freshness(&position().derive_freshness().unwrap())
        .with_scheme_suite(SUITE)
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect_err("a statement over the suite cap rejects");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::ProofTooLarge {
                size: 4_097,
                max: 4_096
            })
        ),
        "expected ProofTooLarge, got {err:?}"
    );
}

// -- the uniform pipeline over the proposed update event

/// the fixed update record of the pipeline tests: the position values of
/// `position` and the key `published_key` the event publishes, over the
/// context path
fn update_record(position: &PositionContext, published_key: &[u8]) -> UpdateContext {
    UpdateContext {
        subject: position.subject.clone(),
        seqno: position.seqno,
        prev_cid: position.prev_cid.clone(),
        lipmaa_cid: position.lipmaa_cid.clone(),
        log_genesis_cid: position.log_genesis_cid.clone(),
        entry_version: position.entry_version,
        protocol_version: position.protocol_version,
        published_key: published_key.to_vec(),
        published_path: std::str::from_utf8(CONTEXT)
            .expect("the publication context is a key path")
            .to_owned(),
        log_vlad: position.log_vlad.clone(),
        update_content: position.update_content.clone(),
    }
}

/// the canonical wire of the statement's public-key attribute, the key the
/// event must publish for the binding to close
fn published_key_of(mp: &Multiproof) -> Vec<u8> {
    mp.attributes
        .get(&AttrId::PublicKey)
        .cloned()
        .expect("a key-publication statement carries its public key")
}

/// The pipeline accepts the publication: the statement's context attr binds
/// the record's key path, the direct binding checks pass, and the uniform
/// entry verifies the statement with and without the stateful-key guard.
#[test]
fn test_evidence_pipeline_accepts_the_publication() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");
    let update = update_record(&position, &published_key_of(&pop.proof));

    // the record's key path is the publication context the statement names
    let context = pop.proof.attributes.get(&AttrId::Context).unwrap();
    assert_eq!(context.as_slice(), CONTEXT);

    // the binding checks close on their own
    check_path(&pop.proof, &update).unwrap();
    check_key(&pop.proof, &update).unwrap();

    // the uniform entry verifies the statement
    let mut guard = SignStateGuard::new();
    verify_evidence(&pop.proof, &update, Some(&mut guard)).unwrap();
    verify_evidence(&pop.proof, &update, None).unwrap();
}

/// The pipeline binding checks reject the foreign values: a record that
/// publishes a foreign X25519 key misses the key binding, and a record
/// that modifies another key path misses the path binding.
#[test]
fn test_evidence_pipeline_binding_rejections() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position)
        .expect("the key-publication prover succeeds");

    // a foreign publishable key of another value misses the binding
    let foreign_key = MultikeyBuilder::new(Codec::X25519Pub)
        .with_key_bytes(&[0x0Bu8; 32])
        .try_build()
        .unwrap();
    let update = update_record(&position, &Vec::from(foreign_key));
    let binding_err = check_key(&pop.proof, &update).unwrap_err();
    assert!(
        matches!(
            binding_err,
            Error::Multiproof(MultiproofError::KeyBindingMismatch)
        ),
        "expected KeyBindingMismatch, got {binding_err:?}"
    );
    let pipeline_err = verify_evidence(&pop.proof, &update, None).unwrap_err();
    assert!(
        matches!(
            pipeline_err,
            Error::Multiproof(MultiproofError::KeyBindingMismatch)
        ),
        "expected KeyBindingMismatch, got {pipeline_err:?}"
    );

    // a record that modifies another key path misses the path binding
    let mut moved = update_record(&position, &published_key_of(&pop.proof));
    moved.published_path = "another/path".to_owned();
    let binding_err = check_path(&pop.proof, &moved).unwrap_err();
    assert!(
        matches!(
            binding_err,
            Error::Multiproof(MultiproofError::PathBindingMismatch)
        ),
        "expected PathBindingMismatch, got {binding_err:?}"
    );
    let pipeline_err = verify_evidence(&pop.proof, &moved, None).unwrap_err();
    assert!(
        matches!(
            pipeline_err,
            Error::Multiproof(MultiproofError::PathBindingMismatch)
        ),
        "expected PathBindingMismatch, got {pipeline_err:?}"
    );
}

/// an `Ed25519` key still rejects the `XEdDSA` pairing through both entries:
/// the prover fails closed at the family pairing, and a statement that
/// carries an `Ed25519` key with a canonical `XEdDSA` payload rejects at the
/// family pairing through the legacy entry and the uniform pipeline
///
/// The statement fixture is a compat-gated case because the legacy verifier
/// consults the publication gate before the family pairing, and the gate
/// admits the `Ed25519` codec only under the `compat` feature; the `XEdDSA`
/// statement codec itself is authorized in every build.
#[cfg(feature = "compat")]
#[test]
fn test_compat_ed25519_key_still_rejects_the_family_pairing() {
    let position = position();
    let ed = fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32]);
    let err = create_key_publication_pop(&ed, SUITE, CONTEXT, &position)
        .expect_err("an Ed25519 secret rejects at the XEdDSA prover");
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

    // a statement whose key algorithm and key are Ed25519 but whose
    // coordinate material lifts cleanly binds the proposed event through
    // the key rules, and the family pairing rule is the rejection surface
    // behind both entry points
    let key = MultikeyBuilder::new(Codec::Ed25519Pub)
        .with_key_bytes(&ALICE_U)
        .try_build()
        .expect("the Ed25519 key builds");
    let payload = MultisigBuilder::new(Codec::XeddsaMsig)
        .with_signature_bytes(&[0u8; 64])
        .try_build()
        .expect("the placeholder signature builds");
    let statement = xeddsa_statement_with_payload(&key, &Vec::from(payload));

    let err = verify_key_publication_pop(&statement, &position, None)
        .expect_err("an XEdDSA statement over an Ed25519 key rejects");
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

    // the uniform pipeline runs the same pairing rule behind its bindings
    let update = update_record(&position, &Vec::from(key));
    let err = verify_evidence(&statement, &update, None)
        .expect_err("an XEdDSA statement over an Ed25519 key rejects");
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
