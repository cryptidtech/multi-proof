// SPDX-License-Identifier: Apache-2.0

//! The uniform evidence pipeline: [`verify_evidence`] verifies both evidence
//! purposes against one proposed update event.
//!
//! The positive cases create evidence through the native prover API for
//! both purposes and verify it through the pipeline entry with a fresh
//! stateful-key guard, cross-checking the legacy purpose-paired entry
//! points for the same evidence and position. A hand-built statement
//! stamps the six position attributes, whose values equal the
//! `UpdateContext` fields the pipeline binds, so the freshness and path
//! checks pass by equality.
//!
//! The negative cases pin the exact error text of a stale position at the
//! freshness gate, a challenge that does not match the signature at the
//! signature check, and a statement re-encoded to claim the sponge mode the
//! build does not run: the sponge-mode attribute rides the wire as
//! attribute 0x0B, and a claim of the other mode's byte rejects at decode。
//!
//! The guard lifecycle follows `SignStateGuard`'s contract: a stateful
//! codec consumes one leaf per verification, a replay through the same
//! guard rejects as a leaf reuse, a fresh guard verifies again, and an
//! unguarded stateful verification fails closed. The stateless codecs
//! verify with or without a guard, so the stateless cases run both ways.

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::freshness::PositionContext;
use multi_proof::{
    AttrId, Builder as StatementBuilder, Family, Multiproof, Purpose, Role, SIGIL, SignStateGuard,
    UpdateContext, create_authorization_pop, create_key_publication_pop, null_link,
    sign_message_challenge, transcript, verify_authorization_pop, verify_evidence,
    verify_key_publication_pop, verify_proof,
};
use multi_sponge::SpongeMode;
use multi_trait::{EncodeInto as _, TryDecodeFrom};
use multi_util::{CodecInfo as _, Varbytes, Varuint};

/// the key path the key-publication evidence of these tests binds
const PATH: &str = "publish/demo";

/// a sha2-256 multihash over fixed bytes
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).expect("a sha2-256 builder opens");
    builder.update(data);
    builder.try_build().expect("a sha2-256 multihash builds")
}

/// the fixed position context of these tests: real genesis and predecessor
/// links, a non-lipmaa position, and a fixed subject
fn position() -> PositionContext {
    PositionContext {
        log_genesis_link: fixed_multihash(b"pipeline genesis entry"),
        prev_link: fixed_multihash(b"pipeline previous entry"),
        seqno: 42,
        lipmaa_link: null_link(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"pipeline-subject".to_vec(),
        log_vlad: b"pipeline log vlad".to_vec(),
        update_content: b"pipeline proposal content".to_vec(),
    }
}

/// the fixed ML-DSA-65 keypair of these tests, deterministic from the
/// 32-byte seed in every build
fn ml_dsa_keypair() -> (Multikey, Multikey) {
    let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x07u8; 32])
        .try_build()
        .expect("a fixed-secret ML-DSA-65 key builds");
    let public = public_of(&secret);
    (secret, public)
}

/// a secret key generated from the host randomness; the tests that call it
/// say so in their doc comments
fn lamport_secret() -> Multikey {
    MultikeyBuilder::new_from_random_bytes(Codec::LamportMerkleBlake3256Priv, &mut rand::rng())
        .expect("random keygen succeeds")
        .try_build()
        .expect("a random key builds")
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

/// the proposed update event that publishes `published_key` over the fixed
/// key path at the position's pending entry
fn update_context(position: &PositionContext, published_key: &[u8]) -> UpdateContext {
    UpdateContext {
        subject: position.subject.clone(),
        seqno: position.seqno,
        prev_link: position.prev_link.clone(),
        lipmaa_link: position.lipmaa_link.clone(),
        log_genesis_link: position.log_genesis_link.clone(),
        entry_version: position.entry_version,
        protocol_version: position.protocol_version,
        published_key: published_key.to_vec(),
        published_path: PATH.to_string(),
        log_vlad: position.log_vlad.clone(),
        update_content: position.update_content.clone(),
    }
}

/// the wire bytes of a statement's proof payload signed over the statement's
/// `sign-message` challenge
///
/// The placeholder fills the mandatory proof attribute while the challenge
/// derives; the transcript binds the proof-free statement, so the signature
/// backs the final statement built around it.
fn signed_proof(secret: &Multikey, placeholder: &Multiproof) -> Vec<u8> {
    let mut ts =
        transcript::statement_transcript(placeholder).expect("the statement transcript builds");
    let challenge = sign_message_challenge(placeholder, &mut ts).expect("the challenge derives");
    let signed = MultikeyViewBuilder::new(secret)
        .sign()
        .build()
        .expect("the sign view opens")
        .sign(&challenge, false, None)
        .expect("the key signs the challenge");
    Vec::from(signed)
}

// -- positive cases: both kinds, end to end through verify_evidence

/// the authorization purpose verifies end to end
///
/// The evidence carries no position attributes of its own, so the path
/// binding compares its subject alone; the signature check runs last.
#[test]
fn test_authorization_purpose_round_trip() {
    let (secret, public) = ml_dsa_keypair();
    let position = position();
    let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position)
        .expect("the authorization prover succeeds");
    let update = update_context(&position, &Vec::from(public));

    // a fresh guard satisfies the guard contract for every proof family,
    // and the stateless ML-DSA-65 key also verifies without one
    let mut guard = SignStateGuard::new();
    verify_evidence(&pop.proof, &update, Some(&mut guard))
        .expect("the authorization evidence verifies through the pipeline");
    verify_evidence(&pop.proof, &update, None)
        .expect("the stateless authorization evidence verifies without a guard");

    // the legacy authorization entry point accepts the same evidence at
    // the same position
    verify_authorization_pop(&pop.proof, &update.position(), None)
        .expect("the legacy authorization entry point accepts the evidence");
}

/// the key-publication purpose verifies end to end
///
/// The statement's context attribute is the event's key path and the event
/// publishes the proven key, so both binding checks pass; the statement
/// carries no position attributes, so the freshness digest binds the
/// position through its derivation alone.
#[test]
fn test_key_publication_purpose_round_trip() {
    let (secret, public) = ml_dsa_keypair();
    let position = position();
    let pop = create_key_publication_pop(&secret, "ml-dsa-65-v1", PATH.as_bytes(), &position)
        .expect("the key-publication prover succeeds");
    let update = update_context(&position, &Vec::from(public));

    // the statement binds the path and the key the event claims
    let context = pop
        .proof
        .attributes
        .get(&AttrId::Context)
        .expect("the key-publication statement carries its context attribute");
    assert_eq!(
        context.as_slice(),
        update.published_path.as_bytes(),
        "the statement context is the event key path"
    );
    let proven = pop
        .proof
        .attributes
        .get(&AttrId::PublicKey)
        .expect("the key-publication statement carries its public key");
    assert_eq!(
        proven.as_slice(),
        update.published_key.as_slice(),
        "the event publishes the proven key"
    );

    let mut guard = SignStateGuard::new();
    verify_evidence(&pop.proof, &update, Some(&mut guard))
        .expect("the key-publication evidence verifies through the pipeline");
    verify_evidence(&pop.proof, &update, None)
        .expect("the stateless key-publication evidence verifies without a guard");

    // the legacy key-publication entry point accepts the same evidence at
    // the same position
    verify_key_publication_pop(&pop.proof, &update.position(), None)
        .expect("the legacy key-publication entry point accepts the evidence");
}

// -- hand-built statement: the six position attributes

/// the builder of a key-publication statement that binds every position
/// attribute of the update's pending entry
///
/// The six position attributes carry the canonical encodings of the
/// `UpdateContext` values the pipeline compares them against, so the path
/// binding passes by equality instead of by absence.
fn position_bound_builder(public: &Multikey, update: &UpdateContext) -> StatementBuilder {
    let freshness = update
        .derived_freshness()
        .expect("the position derives a freshness digest");
    StatementBuilder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_comment("pipeline statement")
    .with_key_algorithm(public.codec())
    .with_public_key(&Vec::from(public.clone()))
    .with_subject(&update.subject)
    .with_context(update.published_path.as_bytes())
    .with_freshness(&freshness)
    .with_scheme_suite("ml-dsa-65-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .with_seq_no(update.seqno)
    .with_prev_link(&update.prev_link)
    .with_lipmaa_link(&update.lipmaa_link)
    .with_genesis_link(&update.log_genesis_link)
    .with_entry_version(update.entry_version)
    .with_protocol_version(update.protocol_version)
}

/// a fully position-bound statement verifies, and the legacy entry point
/// agrees with the pipeline over the same evidence
#[test]
fn test_position_attributes_bind_the_update_context() {
    let (secret, public) = ml_dsa_keypair();
    let position = position();
    let update = update_context(&position, &Vec::from(public.clone()));

    // the placeholder form derives the challenge from the proof-free
    // statement; the final statement rebuilds around the signature
    let placeholder = position_bound_builder(&public, &update)
        .with_payload(vec![0u8; 1])
        .try_build()
        .expect("the placeholder statement builds");
    let proof = signed_proof(&secret, &placeholder);
    let statement = position_bound_builder(&public, &update)
        .with_payload(proof)
        .try_build()
        .expect("the signed statement builds");

    let mut guard = SignStateGuard::new();
    verify_evidence(&statement, &update, Some(&mut guard))
        .expect("a fully position-bound statement verifies through the pipeline");
    verify_evidence(&statement, &update, None)
        .expect("the stateless statement verifies without a guard");
    verify_key_publication_pop(&statement, &update.position(), None)
        .expect("the legacy entry point agrees with the pipeline");
}

// -- stateful-key guard lifecycle through the pipeline

/// the stateful-key guard lifecycle through the pipeline; the test needs
/// host randomness for the Lamport-Merkle keygen
///
/// The first verification backs leaf 0 for the key's material, the replay
/// through the same guard rejects as a leaf reuse, a fresh guard verifies
/// again, and an unguarded verification fails closed.
#[test]
fn test_stateful_guard_lifecycle() {
    let secret = lamport_secret();
    let position = position();
    let pop = create_key_publication_pop(
        &secret,
        "lamport-merkle-blake3-256-v1",
        PATH.as_bytes(),
        &position,
    )
    .expect("the stateful prover succeeds");
    let update = update_context(&position, &Vec::from(public_of(&secret)));
    let mut guard = SignStateGuard::new();

    verify_evidence(&pop.proof, &update, Some(&mut guard))
        .expect("the first verification backs leaf 0");
    let err = verify_evidence(&pop.proof, &update, Some(&mut guard))
        .expect_err("the replay of a backed leaf rejects");
    assert_eq!(
        err.to_string(),
        "stateful signature leaf index 0 was already consumed"
    );

    verify_evidence(&pop.proof, &update, Some(&mut SignStateGuard::new()))
        .expect("a fresh guard backs the leaf again");

    let err = verify_evidence(&pop.proof, &update, None)
        .expect_err("a stateful verification without a guard fails closed");
    assert_eq!(
        err.to_string(),
        format!(
            "stateful signature codec {} requires a SignStateGuard to verify",
            Codec::LamportMerkleBlake3256Sig
        )
    );
}

// -- non-binding negatives: exact error text

/// a stale position rejects at the freshness gate
///
/// The event's sequence number moved past the position the evidence binds:
/// the derived freshness diverges, and the gate rejects before every
/// binding and signature step.
#[test]
fn test_stale_position_rejects_on_freshness() {
    let (secret, public) = ml_dsa_keypair();
    let position = position();
    let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position)
        .expect("the authorization prover succeeds");
    let mut update = update_context(&position, &Vec::from(public));
    update.seqno += 1;

    let err = verify_evidence(&pop.proof, &update, None).expect_err("a stale position rejects");
    assert_eq!(
        err.to_string(),
        "freshness attribute does not match the position-derived freshness"
    );
}

/// a challenge that does not match the signature rejects at check-sig
///
/// The transcript is bypassed deliberately: the caller derives the true
/// challenge, confirms the proof verifies over it, and verifies over one
/// flipped byte, which the signature check alone must reject.
#[test]
fn test_challenge_mismatch_rejects_at_check_sig() {
    let (secret, _) = ml_dsa_keypair();
    let position = position();
    let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position)
        .expect("the authorization prover succeeds");
    let mut ts = transcript::statement_transcript(&pop.proof).expect("the transcript builds");
    let challenge = sign_message_challenge(&pop.proof, &mut ts).expect("the challenge derives");
    verify_proof(&pop.proof, &challenge, None).expect("the true challenge verifies");

    let mut wrong = challenge;
    wrong[0] ^= 0x01;
    let mut guard = SignStateGuard::new();
    let err = verify_proof(&pop.proof, &wrong, Some(&mut guard))
        .expect_err("a mismatched challenge rejects");
    assert_eq!(err.to_string(), "Bad signature: signature error");
}

// -- transcript-mode binding

/// re-encode a statement's wire with its sponge-mode attribute value
/// replaced by `mode`
///
/// The container decodes in the canonical order it serializes in: sigil
/// varint, container version varint, the role, family, and purpose header
/// varints, the comment varbytes, the attribute count varuint, one
/// id-varuint and value-varbytes pair per attribute, and the framed
/// family payload. The 0x0B pair's value becomes the claimed mode; every
/// other byte re-emits the bytes it read.
fn claimed_mode_wire(mp: &Multiproof, mode: u8) -> Vec<u8> {
    let wire: Vec<u8> = mp.clone().into();
    let (sigil, rest) = Codec::try_decode_from(wire.as_slice()).expect("the sigil decodes");
    assert_eq!(sigil, SIGIL, "the container opens with the evidence sigil");
    let (version, rest) = Varuint::<u64>::try_decode_from(rest).expect("the version decodes");
    let (role, rest) = Varuint::<u64>::try_decode_from(rest).expect("the role decodes");
    let (family, rest) = Varuint::<u64>::try_decode_from(rest).expect("the family decodes");
    let (purpose, rest) = Varuint::<u64>::try_decode_from(rest).expect("the purpose decodes");
    let (comment, rest) = Varbytes::try_decode_from(rest).expect("the comment decodes");
    let (count, mut rest) = Varuint::<usize>::try_decode_from(rest).expect("the count decodes");

    let mut out = Vec::from(sigil);
    out.extend_from_slice(&Vec::from(version));
    out.extend_from_slice(&Vec::from(role));
    out.extend_from_slice(&Vec::from(family));
    out.extend_from_slice(&Vec::from(purpose));
    out.extend_from_slice(&Varbytes::new(comment.to_inner()).encode_into());
    out.extend_from_slice(&Vec::from(Varuint(*count)));
    for _ in 0..*count {
        let (id, next) = AttrId::try_decode_from(rest).expect("the attribute id decodes");
        let (value, next) = Varbytes::try_decode_from(next).expect("the attribute value decodes");
        let value = if id == AttrId::SpongeMode {
            Vec::from(Varuint(mode))
        } else {
            value.to_inner()
        };
        out.extend_from_slice(&Vec::from(id));
        out.extend_from_slice(&Varbytes::new(value).encode_into());
        rest = next;
    }
    // the framed family payload re-emits its own bytes
    out.extend_from_slice(rest);
    out
}

/// a statement claiming the sponge mode the build does not run rejects at
/// decode, in either direction: the claimed byte and the active byte are
/// the two mode ids, and the fixture carries the active mode
#[test]
fn test_other_transcript_mode_rejects() {
    let (secret, _) = ml_dsa_keypair();
    let position = position();
    let pop = create_key_publication_pop(&secret, "ml-dsa-65-v1", PATH.as_bytes(), &position)
        .expect("the key-publication prover succeeds");
    let wire: Vec<u8> = pop.proof.clone().into();

    // the re-encode with the active mode reproduces the canonical wire exactly
    let same = claimed_mode_wire(&pop.proof, SpongeMode::ACTIVE.as_u8());
    assert_eq!(same, wire, "the no-flip re-encode reproduces the wire");

    let active = SpongeMode::ACTIVE.as_u8();
    let other = 1 - active;
    let flipped = claimed_mode_wire(&pop.proof, other);
    let err =
        Multiproof::try_from(flipped.as_slice()).expect_err("the other mode rejects at decode");
    assert_eq!(
        err.to_string(),
        format!("statement sponge mode {other} does not match the active mode {active}")
    );
}

// -- classic codec round trip under the compat feature

/// the classic Ed25519 class verifies both kinds through the pipeline under
/// the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_compat_ed25519_round_trip() {
    let secret = MultikeyBuilder::new_from_seed(Codec::Ed25519Priv, &[0x42u8; 32])
        .expect("the seeded key builder opens")
        .try_build()
        .expect("a seeded Ed25519 key builds");
    let public = public_of(&secret);
    let position = position();
    let update = update_context(&position, &Vec::from(public));

    let authorization = create_authorization_pop(&secret, "eddsa-msig-v1", &position)
        .expect("the compat authorization prover succeeds");
    let mut guard = SignStateGuard::new();
    verify_evidence(&authorization.proof, &update, Some(&mut guard))
        .expect("the compat authorization evidence verifies");

    let publication =
        create_key_publication_pop(&secret, "eddsa-msig-v1", PATH.as_bytes(), &position)
            .expect("the compat key-publication prover succeeds");
    verify_evidence(&publication.proof, &update, Some(&mut guard))
        .expect("the compat key-publication evidence verifies");
    verify_authorization_pop(&authorization.proof, &update.position(), None)
        .expect("the legacy authorization entry point accepts the compat evidence");
    verify_key_publication_pop(&publication.proof, &update.position(), None)
        .expect("the legacy key-publication entry point accepts the compat evidence");
}
