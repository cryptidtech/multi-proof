// SPDX-License-Identifier: Apache-2.0

//! Walk the uniform verification pipeline over one proposed update event.
//!
//! The example builds the event — a subject whose pending entry publishes a
//! key on a key path — and the event's evidence of both kinds through the
//! native prover API: an authorization evidence and a proof-of-possession
//! evidence. Each evidence then runs the pipeline's steps in order with the
//! result of every step printed: the decode, the attribute validation, the
//! freshness check, the path and key binding checks, and the signature
//! check. The uniform one-call entry `verify_evidence`, which runs the same
//! sequence over both kinds, closes the walk.

use multi_cid::Cid;
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::freshness;
use multi_proof::transcript;
use multi_proof::{
    Error, Multiproof, SignStateGuard, UpdateContext, check_key, check_path,
    create_authorization_pop, create_key_publication_pop, sign_message_challenge, verify_evidence,
    verify_proof,
};
use std::fmt::Display;

/// a sha2-256 multihash over fixed bytes, as the example entry's CIDs carry
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a fixed target CID over a sha2-256 multihash of the given bytes
fn fixed_cid(data: &[u8]) -> Cid {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::MultiproofEvidence)
        .with_hash(&fixed_multihash(data))
        .try_build()
        .unwrap()
}

/// the example's proposed update event record
///
/// The subject identity publishes an ML-DSA-65 key on the example key path;
/// the pending entry's position values use fixed example CIDs.
fn update_context(published_key: &Multikey) -> UpdateContext {
    UpdateContext {
        subject: b"example-update-subject".to_vec(),
        seqno: 42,
        prev_cid: fixed_cid(b"example-update previous entry"),
        lipmaa_cid: fixed_cid(b"example-update lipmaa link"),
        log_genesis_cid: fixed_cid(b"example-update genesis entry"),
        entry_version: 1,
        protocol_version: 1,
        published_key: Vec::from(published_key.clone()),
        published_path: "example/published-key-path".to_string(),
        log_vlad: b"example-update log vlad".to_vec(),
        update_content: b"example-update proposal content".to_vec(),
    }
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

/// print one step's name with its ok state or its failed error
fn show<T, E: Display>(what: &str, result: Result<T, E>) -> Result<T, E> {
    match &result {
        Ok(_) => println!("  {what}: ok"),
        Err(err) => println!("  {what}: failed ({err})"),
    }
    result
}

/// the pipeline's signature check: the `sign-message` challenge derives
/// over the evidence transcript and the proof payload verifies for it over
/// a fresh guard
fn signature_check(mp: &Multiproof) -> Result<(), Error> {
    let mut ts = transcript::statement_transcript(mp)?;
    let challenge = sign_message_challenge(mp, &mut ts)?;
    let mut guard = SignStateGuard::new();
    verify_proof(mp, &challenge, Some(&mut guard))
}

/// verify one evidence against the proposed update event step by step
///
/// The steps run in the canonical order of the pipeline. The uniform entry
/// `verify_evidence` runs the same sequence in one call, and the walk
/// closes with it so both forms of each step and the one-call form are on
/// display.
fn run_pipeline(proof: &Multiproof, update: &UpdateContext) -> Result<(), Error> {
    // 1. decode: the container's canonical wire bytes decode back into it
    let encoded = Vec::from(proof.clone());
    let mp = show("1. decode", Multiproof::try_from(encoded.as_slice()))?;
    // 2. validate: the container satisfies the statement rules
    show("2. validate", mp.validate_statement())?;
    // 3. freshness: the freshness attribute equals the pending entry's
    //    position-derived digest
    show(
        "3. freshness",
        freshness::check_freshness(&mp, &update.position()),
    )?;
    // 4. path: the evidence's claims bind to the event's subject, its
    //    position values, and its key path
    show("4. path", check_path(&mp, update))?;
    // 5. key: the evidence's proof-of-possession binds to the key the event
    //    publishes; the authorization kind passes without a key binding
    show("5. key", check_key(&mp, update))?;
    // 6. signature: the proof payload verifies for the sign-message
    //    challenge the evidence transcript derives
    show("6. signature", signature_check(&mp))?;

    // the uniform one-call entry runs the canonical sequence over both
    // kinds, with a fresh guard per verification
    let mut guard = SignStateGuard::new();
    show(
        "uniform verify_evidence",
        verify_evidence(&mp, update, Some(&mut guard)),
    )?;
    Ok(())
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

    // the authorization evidence and the proof-of-possession evidence of
    // the event, built through the native prover API: the authorization
    // role takes no context, and the publication role carries the key path
    // as its context
    let auth = create_authorization_pop(&secret, "ml-dsa-65-v1", &update.position())
        .expect("the authorization evidence builds");
    let pop = create_key_publication_pop(
        &secret,
        "ml-dsa-65-v1",
        update.published_path.as_bytes(),
        &update.position(),
    )
    .expect("the proof-of-possession evidence builds");
    println!(
        "the prover built the event's authorization evidence: kind {:?}, {} attributes",
        auth.proof
            .kind()
            .expect("the evidence self-identifies its kind"),
        auth.proof.attributes.len()
    );
    println!(
        "the prover built the event's proof-of-possession evidence: kind {:?}, {} attributes",
        pop.proof
            .kind()
            .expect("the evidence self-identifies its kind"),
        pop.proof.attributes.len()
    );

    // both kinds verify through the same pipeline
    println!("\nverifying the authorization evidence:");
    run_pipeline(&auth.proof, &update)
        .expect("the authorization evidence verifies through the pipeline");
    println!("\nverifying the proof-of-possession evidence:");
    run_pipeline(&pop.proof, &update)
        .expect("the proof-of-possession evidence verifies through the pipeline");

    println!("\nboth kinds verified through the uniform pipeline");
}
