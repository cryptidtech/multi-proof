// SPDX-License-Identifier: Apache-2.0

//! Statement protocol transcript integration tests.

use multi_proof::statement::{canonical_attributes, canonical_statement};
use multi_proof::transcript::{
    DOMAIN, PROTOCOL_VERSION, STEP_LABELS, statement_steps, statement_transcript,
};
use multi_proof::{
    AttrId, Builder, CONTAINER_VERSION, Error, Family, Multiproof, MultiproofError, Purpose, Role,
    SIGIL, SITE_LOCAL_BASE,
};
use multi_sponge::{Multisponge, SpongeMode};
use multi_trait::EncodeInto;
use multi_util::{CodecInfo as _, Varbytes, Varuint};

/// a valid, complete authorization statement over the eddsa-msig codec
fn eddsa_statement() -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("transcript integration tests")
    .with_payload(vec![0x42u8; 64])
    .with_subject(b"subject-bytes")
    .with_key_purpose(0)
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
}

/// craft raw well-formed wire bytes for a prover container from attribute
/// pairs and a family payload: the evidence sigil, the container version,
/// the role, family, and purpose header fields, the comment, the framed
/// attribute count and pairs, and the framed payload
fn wire(comment: &str, attrs: &[(u64, Vec<u8>)], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&Vec::from(SIGIL));
    v.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
    v.extend_from_slice(&Vec::from(Varuint(Role::Prover.id())));
    v.extend_from_slice(&Vec::from(Varuint(Family::SignedChallenge.id())));
    v.extend_from_slice(&Vec::from(Varuint(Purpose::LogEventAuthorization.id())));
    v.extend_from_slice(&Varbytes::new(comment.as_bytes().to_vec()).encode_into());
    v.extend_from_slice(&Vec::from(Varuint(attrs.len() as u64)));
    for (id, value) in attrs {
        v.extend_from_slice(&Vec::from(Varuint(*id)));
        v.extend_from_slice(&Varbytes::new(value.clone()).encode_into());
    }
    v.extend_from_slice(&Varbytes::new(payload.to_vec()).encode_into());
    v
}

/// independently replay the fourteen protocol steps over a fresh transcript
///
/// This is the verifier-side rebuild path: the documented absorb order,
/// written out from the protocol definition rather than through the
/// production absorb helper. The role step binds the container header's
/// role field, and an attribute the statement does not carry absorbs as a
/// zero-length value under its label.
fn replay_transcript(mp: &Multiproof) -> Multisponge {
    let empty: &[_] = &[];
    let mut ts = Multisponge::new(DOMAIN);
    ts.append_label(b"protocol", DOMAIN);
    ts.append_label(b"version", &Vec::from(Varuint(PROTOCOL_VERSION)));
    ts.append_label(
        b"sponge-mode",
        &Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
    );
    ts.append_label(b"proof-codec", &Vec::from(mp.codec()));
    ts.append_label(b"proof-role", &Vec::from(Varuint(mp.role().id())));
    ts.append_label(b"key-algorithm", attr_or(mp, AttrId::KeyAlgorithm, empty));
    ts.append_label(b"public-key", attr_or(mp, AttrId::PublicKey, empty));
    ts.append_label(b"subject", attr_or(mp, AttrId::Subject, empty));
    ts.append_label(b"key-purpose", attr_or(mp, AttrId::KeyPurpose, empty));
    ts.append_label(b"context", attr_or(mp, AttrId::Context, empty));
    ts.append_label(b"attributes", &canonical_attributes(mp));
    ts.append_label(b"freshness", attr_or(mp, AttrId::Freshness, empty));
    ts.append_label(b"scheme-suite", attr_or(mp, AttrId::SchemeSuite, empty));
    ts.append_label(b"statement", &canonical_statement(mp));
    ts
}

/// an attribute value, or the empty slice
fn attr_or<'a>(mp: &'a Multiproof, id: AttrId, empty: &'a [u8]) -> &'a [u8] {
    mp.attributes.get(&id).map_or(empty, Vec::as_slice)
}

/// derive a 32-byte challenge from a transcript
fn challenge(ts: &mut Multisponge, label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    ts.challenge_bytes(label, &mut out).unwrap();
    out
}

/// the canonical default program carries the transcript's step order, the
/// derivation copies it unchanged into the prover run, and the `XEdDSA`
/// suite variant appends exactly the family's two specialization steps
#[test]
fn test_default_program_carries_the_step_order() {
    // the program's absorb data ids are the canonical labels, in order
    let program = multi_proof::default_program();
    let ids = multi_proof::absorb_ids(&program);
    assert_eq!(ids.len(), STEP_LABELS.len());
    for (id, label) in ids.iter().zip(STEP_LABELS.iter()) {
        assert_eq!(id.as_slice(), *label);
    }
    // every canonical id resolves without caller material
    for id in STEP_LABELS {
        assert!(multi_proof::is_derivation_resolved(id));
    }
    // the XEdDSA suite variant appends the specialization steps behind the
    // base list and before the challenge squeeze
    let suite = multi_proof::xeddsa_program();
    let suite_ids = multi_proof::absorb_ids(&suite);
    assert_eq!(suite_ids.len(), STEP_LABELS.len() + 2);
    assert_eq!(
        suite_ids[STEP_LABELS.len()].as_slice(),
        b"montgomery-public-key"
    );
    assert_eq!(
        suite_ids[STEP_LABELS.len() + 1].as_slice(),
        b"edwards-public-key"
    );
    // the two-stage derivation: the absorb list copies unchanged, the
    // challenge specification copies unchanged, and the seal follows
    let derived = multi_proof::derive_prover_program(&program).unwrap();
    assert_eq!(multi_proof::absorb_ids(&derived.program), ids);
    assert_eq!(
        derived.challenge,
        Some(multi_proof::ChallengeSpec {
            label: multi_proof::SIGN_MESSAGE_LABEL.to_vec(),
            out_len: multi_proof::SIGN_MESSAGE_LEN,
        })
    );
    assert_eq!(derived.checklist, [] as [Vec<u8>; 0]);
}

#[test]
fn test_deterministic_identical_challenges() {
    // two independent verifications of the same bytes derive identical
    // challenges
    let mp = eddsa_statement();
    let mut a = statement_transcript(&mp).unwrap();
    let mut b = statement_transcript(&mp).unwrap();
    assert_eq!(
        challenge(&mut a, b"sign-message"),
        challenge(&mut b, b"sign-message")
    );
    assert_eq!(
        challenge(&mut a, b"mpcith-seed"),
        challenge(&mut b, b"mpcith-seed")
    );
}

#[test]
fn test_rebuild_matches_the_documented_order() {
    // the production transcript and the verifier-side replay of the
    // documented steps derive identical bytes
    let mp = eddsa_statement();
    let mut built = statement_transcript(&mp).unwrap();
    let mut replayed = replay_transcript(&mp);
    assert_eq!(
        challenge(&mut built, b"sign-message"),
        challenge(&mut replayed, b"sign-message")
    );
}

#[test]
fn test_freshness_change_diverges() {
    // a statement verified against a stale freshness digest derives
    // different challenge bytes than the live position
    let mp = eddsa_statement();
    let stale = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("transcript integration tests")
    .with_payload(vec![0x42u8; 64])
    .with_subject(b"subject-bytes")
    .with_key_purpose(0)
    .with_freshness(&[8u8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let mut live = statement_transcript(&mp).unwrap();
    let mut old = statement_transcript(&stale).unwrap();
    assert_ne!(
        challenge(&mut live, b"sign-message"),
        challenge(&mut old, b"sign-message")
    );
}

#[test]
fn test_mode_mismatch_rejects_at_validation() {
    // a statement bound to the other sponge mode never validates: the
    // claimed mode id is the only difference from the active statement
    let other = if SpongeMode::ACTIVE == SpongeMode::Keccak {
        SpongeMode::Shake256.as_u8()
    } else {
        SpongeMode::Keccak.as_u8()
    };
    let attrs: Vec<(u64, Vec<u8>)> = vec![
        (0x08, vec![7u8; 32]),
        (0x09, b"eddsa-msig-v1".to_vec()),
        (0x0B, vec![other]),
    ];
    let bytes = wire("mode mismatch", &attrs, &[0x42u8; 64]);
    let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
    assert!(matches!(
        err,
        Error::Multiproof(MultiproofError::SpongeModeMismatch { .. })
    ));
    assert_eq!(err.kind(), "Multiproof");
}

#[test]
fn test_other_mode_is_unbuildable() {
    // the builder refuses a sponge mode the runtime does not run
    let other = if SpongeMode::ACTIVE == SpongeMode::Keccak {
        SpongeMode::Shake256
    } else {
        SpongeMode::Keccak
    };
    let result = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 64])
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(other)
    .try_build();
    assert!(matches!(
        result.unwrap_err(),
        Error::Multiproof(MultiproofError::SpongeModeMismatch { .. })
    ));
}

#[test]
fn test_unknown_suite_rejects() {
    // a suite string outside the registry rejects even though it satisfies
    // the attribute's shape rules
    let result = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 64])
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("not-in-the-registry-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build();
    assert!(matches!(
        result.unwrap_err(),
        Error::Multiproof(MultiproofError::UnsupportedSuite(_))
    ));
}

#[test]
fn test_gated_suite_fails_closed() {
    // the ml-kem suites stay registered but gated: no statement carries
    // them until the gate passes
    let result = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 64])
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("ml-kem-768-vg-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build();
    assert!(matches!(
        result.unwrap_err(),
        Error::Multiproof(MultiproofError::UnsupportedSuite(_))
    ));
}

#[test]
fn test_decode_rejects_unregistered_suite() {
    // the decode path enforces the registry consult over raw wire bytes: a
    // suite string outside the registry, shape-valid but unregistered,
    // rejects closed at the decode the same way it rejects at the build
    let attrs: Vec<(u64, Vec<u8>)> = vec![
        (0x08, vec![7u8; 32]),
        (0x09, b"not-in-the-registry-v1".to_vec()),
        (0x0B, vec![SpongeMode::ACTIVE.as_u8()]),
    ];
    let bytes = wire("unregistered suite", &attrs, &[0x42u8; 64]);
    let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
    assert!(matches!(
        err,
        Error::Multiproof(MultiproofError::UnsupportedSuite(_))
    ));
}

#[test]
fn test_proof_cap_rejects_oversize_payload() {
    // the xmss suites cap the family payload at 256 KiB: one byte over
    // rejects with the named error
    let oversized = vec![0u8; multi_proof::registry::CAP_PQ_SIG + 1];
    let result = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(oversized)
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("xmss-2-10-256-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build();
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        Error::Multiproof(MultiproofError::ProofTooLarge { .. })
    ));
    let Error::Multiproof(MultiproofError::ProofTooLarge { size, max }) = err else {
        unreachable!()
    };
    assert_eq!(size, multi_proof::registry::CAP_PQ_SIG + 1);
    assert_eq!(max, multi_proof::registry::CAP_PQ_SIG);
}

#[test]
fn test_proof_cap_admits_exact_cap() {
    // a payload of exactly the suite cap builds
    let mp = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0u8; multi_proof::registry::CAP_COMPAT_SIG])
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let mut ts = statement_transcript(&mp).unwrap();
    let a = challenge(&mut ts, b"sign-message");
    let mut ts2 = statement_transcript(&mp).unwrap();
    let b = challenge(&mut ts2, b"sign-message");
    assert_eq!(a, b);
}

#[test]
fn test_site_local_stays_outside_the_registry() {
    // a site-local container names its proof system with the algorithm
    // name, not a registry suite: it builds and transcribes without any
    // registry row
    let mp = Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE),
        Purpose::SiteLocal(SITE_LOCAL_BASE),
    )
    .with_comment("site-local transcript")
    .with_payload(vec![0x42u8; 64])
    .with_role_name("site-local-system")
    .with_algorithm_name("my-site-system")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let mut ts = statement_transcript(&mp).unwrap();
    let mut replay = replay_transcript(&mp);
    assert_eq!(
        challenge(&mut ts, b"sign-message"),
        challenge(&mut replay, b"sign-message")
    );
}

#[test]
fn test_fips_safe_codec_membership() {
    #[cfg(feature = "fips")]
    {
        // the fips build runs the SHAKE256 duplex, a FIPS approved XOF on
        // the safe list
        assert!(multi_hash::SAFE_FIPS_CODECS.contains(&multi_codec::Codec::Shake256));
    }
    #[cfg(not(feature = "fips"))]
    {
        // the default build runs the legacy Keccak duplex; the assertion
        // keeps this test compilable in both configurations
        assert_eq!(SpongeMode::ACTIVE, SpongeMode::Keccak);
    }
}

// -- host-visible step order facts

/// The step trace carries the canonical labels in absorb order: fourteen
/// steps, the domain separator first and the canonical statement last, the
/// mode step carrying the active mode's wire id, the role step carrying the
/// container header's role field, and the replay of the trace reproducing
/// the built transcript's challenge. The two sponge modes hold their
/// protocol ids in every build.
#[test]
fn test_statement_steps_carry_the_canonical_label_order() {
    let mp = eddsa_statement();
    let steps = statement_steps(&mp);

    // fourteen steps over the canonical labels, in absorb order
    assert_eq!(steps.len(), STEP_LABELS.len());
    for (step, label) in steps.iter().zip(STEP_LABELS.iter()) {
        assert_eq!(step.0, *label);
    }
    assert_eq!(steps[0].0, STEP_LABELS[0]);
    assert_eq!(steps.last().unwrap().0, b"statement");

    // the protocol step absorbs the domain separator bytes
    assert_eq!(steps[0].1.as_slice(), DOMAIN);
    assert_eq!(DOMAIN, b"wacc-pop");

    // the mode step absorbs the active mode's own wire id
    assert_eq!(
        steps[2].1,
        Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8())))
    );
    assert_eq!(SpongeMode::Keccak.as_u8(), 0);
    assert_eq!(SpongeMode::Shake256.as_u8(), 1);

    // the role step binds the container header's role field, not an
    // attribute value
    assert_eq!(steps[4].1, Vec::from(Varuint(mp.role().id())));

    // the replay of the trace derives the built transcript's challenge
    let mut replay = Multisponge::new(DOMAIN);
    for (label, data) in &steps {
        replay.append_label(label, data);
    }
    let built_challenge = challenge(&mut statement_transcript(&mp).unwrap(), b"sign-message");
    assert_eq!(challenge(&mut replay, b"sign-message"), built_challenge);
}

/// The step trace is proof-free: statements that differ only in their
/// family payload carry identical traces, so the absorb history binds the
/// proof-free statement.
#[test]
fn test_step_trace_is_proof_free() {
    let base = eddsa_statement();
    let other = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment(base.comment.as_str())
    .with_payload(vec![0xC7u8; 2048])
    .with_subject(b"subject-bytes")
    .with_key_purpose(0)
    .with_freshness(&[7u8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    assert_ne!(base.payload(), other.payload());
    assert_eq!(statement_steps(&base), statement_steps(&other));
}

/// A tampered step order diverges: a replaced label and a swapped pair of
/// steps each derive a challenge different from the canonical one, so the
/// order facts stay bindable.
#[test]
fn test_tampered_trace_diverges() {
    let mp = eddsa_statement();
    let mut built = statement_transcript(&mp).unwrap();
    let canonical = challenge(&mut built, b"sign-message");

    // a replaced label moves the absorb history even over equal data
    let mut renamed = statement_steps(&mp);
    renamed[7].0 = b"tampered";
    let mut replay = Multisponge::new(DOMAIN);
    for (label, data) in &renamed {
        replay.append_label(label, data);
    }
    assert_ne!(challenge(&mut replay, b"sign-message"), canonical);

    // the labels and data move together: two consecutive steps swapped in
    // order also diverge
    let mut swapped = statement_steps(&mp);
    swapped.swap(6, 7);
    let mut replay = Multisponge::new(DOMAIN);
    for (label, data) in &swapped {
        replay.append_label(label, data);
    }
    assert_ne!(challenge(&mut replay, b"sign-message"), canonical);
}
