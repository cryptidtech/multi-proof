// SPDX-License-Identifier: Apache-2.0

//! The key-publication gate of the statement protocol's codec allowlists.
//!
//! The gate consults `multi_proof::allowlist::authorize_key_publication_role`
//! before any prover or verifier work for the key-publication role: the
//! `XEdDSA` codec and the post-quantum signature codecs publish in every
//! build, the six classic codecs only when the crate builds with the
//! `compat` feature, and every other codec reports
//! `MultiproofError::NonPqKeyPublication`. The tests below pin the
//! predicate itself, the end-to-end round trips of one codec class the
//! gate admits in every configuration, and the fail-closed paths without
//! the `compat` feature: the prover's and verifier's classic rejection,
//! the gate's precedence over the freshness rule, and the role check's
//! precedence over the gate.
//!
//! A registry-mirror test walks every active row of the scheme-suite
//! registry, so the predicate and the registry's key-publication role
//! logic cannot drift apart, and a containment test walks the reverse
//! direction: every codec of the checked lists — the post-quantum list,
//! the compat list, and the `XEdDSA` codec — resolves to an active
//! registered suite whose key-publication role flag allows the statement.
//! The authorization gate stays outside the publication exemption: the
//! `XEdDSA` codec rejects the authorization consult with
//! `MultiproofError::NonPqAuthorization`, and the registered
//! `xeddsa-x25519-v1` role table rejects an authorization-role statement
//! at the build with `MultiproofError::RoleNotAllowed`.
//!
//! The binding negatives pin how a publication evidence binds the proposed
//! update event through `verify_evidence`: a context attribute that does
//! not bind the event's key path reports `PathBindingMismatch`, a public
//! key that does not equal the published key reports `KeyBindingMismatch`,
//! and a stale event position reports the freshness gate's
//! `FreshnessMismatch`. The key path also drives script selection: a
//! delegated prefix entry selects its path, and the canonical
//! proof-of-possession verifier serves the paths the policy selects
//! nothing for.
//!
//! Every fixture is a fixed seed and deterministic across runs and
//! machines; the `XEdDSA` signature payload draws fresh nonce randomness per
//! run, so the round-trip tests pin behavior, not payload bytes.

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::Multiproof;
use multi_proof::allowlist::{
    COMPAT_SIG_CODECS, KEM_POP_CODECS, PQ_ONLY_SIGIL_CODECS, authorize_authorization_role,
    authorize_key_publication_role, is_compat_signature_codec, is_pq_signature_codec,
};
use multi_proof::freshness::PositionContext;
use multi_proof::registry::{SCHEME_SUITES, SuiteStatus, suite_for_proof_codec};
use multi_proof::{
    ARE_BELONG_TO_US_HASH, ARE_BELONG_TO_US_WASM, Builder as StatementBuilder, Error,
    MultiproofError, PrefixPolicy, ProofKind, ProofRole, ScriptDescriptor, ScriptRole,
    ScriptSelector, SignStateGuard, UpdateContext, canonical_script, check_key, check_path,
    create_key_publication_pop, verify_evidence, verify_key_publication_pop,
};
use multi_trait::Null as _;
use multi_transcript::TranscriptMode;

/// the key path the publication statements of these tests publish into
const PATH: &str = "key-publication-gate-context";

/// the application context the key-publication statements of these tests
/// publish into
const CONTEXT: &[u8] = PATH.as_bytes();

/// the registered `XEdDSA` suite of these tests
const XEDDSA_SUITE: &str = "xeddsa-x25519-v1";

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
        log_genesis_cid: fixed_cid(b"key-publication-gate genesis entry"),
        prev_cid: fixed_cid(b"key-publication-gate previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"key-publication-gate-subject".to_vec(),
        log_vlad: b"key-publication-gate log vlad".to_vec(),
        update_content: b"key-publication-gate proposal content".to_vec(),
    }
}

/// a secret key built from fixed key bytes
fn fixed_secret(codec: Codec, bytes: &[u8]) -> Multikey {
    MultikeyBuilder::new(codec)
        .with_key_bytes(bytes)
        .try_build()
        .expect("a fixed-secret key builds")
}

/// the fixed Alice X25519 secret key
fn alice_secret() -> Multikey {
    fixed_secret(Codec::X25519Priv, &ALICE_SEED)
}

/// the fixed ML-DSA-65 secret key
fn ml_dsa_65_secret() -> Multikey {
    fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32])
}

/// the fixed Ed25519 secret key
fn ed25519_secret() -> Multikey {
    fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32])
}

/// an X25519 public key over the given coordinate
fn x25519_pub(u: &[u8; 32]) -> Multikey {
    MultikeyBuilder::new(Codec::X25519Pub)
        .with_key_bytes(u)
        .try_build()
        .expect("an X25519 public key builds")
}

/// the Ed25519 public key the fixed seed derives
#[cfg(not(feature = "compat"))]
fn ed25519_public_key() -> Multikey {
    MultikeyViewBuilder::new(&ed25519_secret())
        .conv()
        .build()
        .expect("the conv view opens")
        .to_public_key()
        .expect("the public key derives")
}

/// the canonical `Multikey` wire of the Alice public key the fixture derives
fn alice_public() -> Vec<u8> {
    Vec::from(
        MultikeyViewBuilder::new(&alice_secret())
            .conv()
            .build()
            .expect("the conv view opens")
            .to_public_key()
            .expect("the public key derives"),
    )
}

/// the proposed-update-event record the binding negatives verify through:
/// its position values mirror the position fixture and it publishes the
/// Alice key into this suite's path
fn update_context() -> UpdateContext {
    let position = position();
    UpdateContext {
        subject: position.subject.clone(),
        seqno: position.seqno,
        prev_cid: position.prev_cid.clone(),
        lipmaa_cid: position.lipmaa_cid.clone(),
        log_genesis_cid: position.log_genesis_cid.clone(),
        entry_version: position.entry_version,
        protocol_version: position.protocol_version,
        published_key: alice_public(),
        published_path: PATH.to_string(),
        log_vlad: position.log_vlad.clone(),
        update_content: position.update_content,
    }
}

/// the publication statement of the `XedDSA` suite, over the gate's position
/// fixture
fn publication_statement() -> Multiproof {
    let pop = create_key_publication_pop(&alice_secret(), XEDDSA_SUITE, CONTEXT, &position())
        .expect("the XEdDSA suite publishes in every build");
    pop.proof
}

// -- the predicate in isolation

/// every post-quantum sigil and the `XEdDSA` codec pass the predicate in
/// every build
#[test]
fn test_predicate_accepts_the_pq_list_and_xeddsa() {
    for codec in PQ_ONLY_SIGIL_CODECS {
        assert!(
            authorize_key_publication_role(codec).is_ok(),
            "{codec:?} must stay a publication codec of every build"
        );
    }
    assert!(
        authorize_key_publication_role(Codec::XeddsaMsig).is_ok(),
        "the XEdDSA codec bypasses the publication gate in every build"
    );
}

/// the KEM key codecs and the identity codec report the gate error: a KEM
/// key codec is not a publication proof codec, and the identity codec has
/// no built-in publication family
#[test]
fn test_predicate_rejects_the_kem_list_and_the_identity_codec() {
    for codec in KEM_POP_CODECS {
        let err = authorize_key_publication_role(codec)
            .expect_err("a KEM key codec is not a publication proof codec");
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::NonPqKeyPublication(reported))
                    if reported == codec
            ),
            "{codec:?} must report NonPqKeyPublication, got {err:?}"
        );
    }
    let err = authorize_key_publication_role(Codec::Identity)
        .expect_err("the identity codec has no built-in publication family");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqKeyPublication(Codec::Identity))
        ),
        "expected NonPqKeyPublication, got {err:?}"
    );
}

// -- round trips

/// the `XEdDSA` suite publishes an X25519 key end to end in every build
#[test]
fn test_xeddsa_publication_round_trip() {
    let position = position();
    let pop = create_key_publication_pop(&alice_secret(), XEDDSA_SUITE, CONTEXT, &position)
        .expect("the XEdDSA suite publishes in every build");
    assert!(
        pop.advanced_key.is_none(),
        "the stateless XEdDSA codec returns no advanced key"
    );
    verify_key_publication_pop(&pop.proof, &position, None)
        .expect("the XEdDSA publication statement verifies");
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the XEdDSA publication statement verifies with a guard too");
}

/// the ML-DSA-65 publication control round trips in every build: opening
/// the compat list never displaces the default publication set
#[test]
fn test_pq_publication_round_trip_ml_dsa_65() {
    let position = position();
    let pop = create_key_publication_pop(&ml_dsa_65_secret(), "ml-dsa-65-v1", CONTEXT, &position)
        .expect("a post-quantum suite publishes in every build");
    assert!(pop.advanced_key.is_none(), "ML-DSA does not advance");
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the post-quantum publication statement verifies");
    verify_key_publication_pop(&pop.proof, &position, None)
        .expect("the stateless key verifies without a guard too");
}

/// the Ed25519 classic class round trips under the `compat` feature
#[cfg(feature = "compat")]
#[test]
fn test_classic_publication_round_trip_ed25519() {
    let position = position();
    let pop = create_key_publication_pop(&ed25519_secret(), "eddsa-msig-v1", CONTEXT, &position)
        .expect("the compat feature authorizes classic-key publication");
    assert!(pop.advanced_key.is_none(), "Ed25519 does not advance");
    let mut guard = SignStateGuard::new();
    verify_key_publication_pop(&pop.proof, &position, Some(&mut guard))
        .expect("the classic publication statement verifies");
    verify_key_publication_pop(&pop.proof, &position, None)
        .expect("the stateless key verifies without a guard too");
}

// -- the fail-closed paths without the compat feature

/// a hand-built Ed25519 key-publication statement over the given freshness
///
/// The wire facts are real: the public-key attribute carries the Ed25519
/// key the fixed seed derives, and the proof role, scheme suite, and
/// transcript mode are the registered Ed25519 class. The statement builds
/// in every build; only the publication gate rejects it without the
/// `compat` feature.
#[cfg(not(feature = "compat"))]
fn ed25519_publication_statement(freshness: &[u8; 32]) -> Multiproof {
    let key_wire = Vec::from(ed25519_public_key());
    StatementBuilder::new(Codec::EddsaMsig)
        .with_comment("key-publication-gate unit statement")
        .with_proof_data(&[0u8; 64])
        .with_proof_role(ProofRole::KeyPublication.id())
        .with_key_algorithm(Codec::Ed25519Pub)
        .with_public_key(&key_wire)
        .with_context(CONTEXT)
        .with_subject(&position().subject)
        .with_freshness(freshness)
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect("a classic key-publication statement builds in every build")
}

/// the prover declines a classic publication without the `compat` feature
#[cfg(not(feature = "compat"))]
#[test]
fn test_prover_rejects_classic_publication() {
    let err = create_key_publication_pop(&ed25519_secret(), "eddsa-msig-v1", CONTEXT, &position())
        .expect_err("a classic codec fails the gate without the compat feature");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqKeyPublication(Codec::EddsaMsig))
        ),
        "expected NonPqKeyPublication, got {err:?}"
    );
}

/// the verifier declines a classic publication statement without the
/// `compat` feature, before freshness and proof rules run
#[cfg(not(feature = "compat"))]
#[test]
fn test_verifier_rejects_classic_publication_statement() {
    let statement = ed25519_publication_statement(&position().derive_freshness().unwrap());
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a classic statement fails the gate without the compat feature");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqKeyPublication(Codec::EddsaMsig))
        ),
        "expected NonPqKeyPublication, got {err:?}"
    );
}

/// the gate precedes the freshness rule: the same classic statement holding
/// an intentionally wrong freshness still reports the gate error
#[cfg(not(feature = "compat"))]
#[test]
fn test_gate_precedes_the_freshness_rule() {
    let statement = ed25519_publication_statement(&[0xEEu8; 32]);
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("the gate fires before the freshness rule");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqKeyPublication(Codec::EddsaMsig))
        ),
        "expected NonPqKeyPublication, got {err:?}"
    );
}

/// the role check precedes the gate: a classic statement of the
/// authorization role through the key-publication entry point reports the
/// role error, not the publication gate error
#[cfg(not(feature = "compat"))]
#[test]
fn test_role_mismatch_precedes_the_gate() {
    let key_wire = Vec::from(ed25519_public_key());
    let statement = StatementBuilder::new(Codec::EddsaMsig)
        .with_comment("key-publication-gate unit statement")
        .with_proof_data(&[0u8; 64])
        .with_proof_role(ProofRole::Authorization.id())
        .with_key_algorithm(Codec::Ed25519Pub)
        .with_public_key(&key_wire)
        .with_key_purpose(0)
        .with_subject(&position().subject)
        .with_freshness(&position().derive_freshness().unwrap())
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect("a classic authorization statement builds in every build");
    let err = verify_key_publication_pop(&statement, &position(), None)
        .expect_err("a wrong-role statement reports the role error");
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
}

// -- the registry mirror

/// for every active registered suite, the predicate's admission matches the
/// registry's key-publication role logic: post-quantum and `XEdDSA` codecs
/// publish in every build, compat codecs only with the
/// `compat` feature
#[test]
fn test_predicate_mirrors_the_registry_publication_roles() {
    for row in SCHEME_SUITES {
        if row.status != SuiteStatus::Active {
            continue;
        }
        let Some(codec) = row.proof_codec else {
            continue;
        };
        let suite = row.suite;
        if is_pq_signature_codec(codec) || codec == Codec::XeddsaMsig {
            assert!(
                authorize_key_publication_role(codec).is_ok(),
                "{suite}: {codec:?} must publish in every build"
            );
        } else if is_compat_signature_codec(codec) {
            #[cfg(feature = "compat")]
            assert!(
                authorize_key_publication_role(codec).is_ok(),
                "{suite}: the compat feature must admit {codec:?} for publication"
            );
            #[cfg(not(feature = "compat"))]
            assert!(
                authorize_key_publication_role(codec).is_err(),
                "{suite}: {codec:?} must publish only under the compat feature"
            );
        } else {
            let err = authorize_key_publication_role(codec)
                .expect_err("an active proof codec outside the checked lists rejects");
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::NonPqKeyPublication(_))
                ),
                "expected NonPqKeyPublication, got {err:?}"
            );
        }
    }
}

/// every codec of the predicate's checked lists resolves to an active
/// registry row whose key-publication flag allows the statement
#[test]
fn test_admitted_codecs_resolve_to_active_publication_rows() {
    for codec in PQ_ONLY_SIGIL_CODECS
        .into_iter()
        .chain(COMPAT_SIG_CODECS)
        .chain([Codec::XeddsaMsig])
    {
        let row = suite_for_proof_codec(codec).expect("every admitted codec has a registry row");
        assert_eq!(
            row.status,
            SuiteStatus::Active,
            "{codec:?}: the admitted codec's suite must stay active"
        );
        assert!(
            row.roles.key_publication,
            "{codec:?}: the admitted codec's suite must allow the key-publication role"
        );
    }
}

// -- the authorization gate stays outside the publication exemption

/// the publication exemption for the `XEdDSA` codec does not leak into the
/// authorization gate: the authorization consult rejects the codec with
/// `NonPqAuthorization`, and the registered `xeddsa-x25519-v1` role table
/// rejects the authorization statement itself at the build
#[test]
fn test_authorization_gate_rejects_xeddsa() {
    let err = authorize_authorization_role(Codec::XeddsaMsig)
        .expect_err("an XEdDSA authorization consult rejects closed");
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::NonPqAuthorization(Codec::XeddsaMsig))
        ),
        "expected NonPqAuthorization, got {err:?}"
    );

    let key = x25519_pub(&ALICE_U);
    let err = StatementBuilder::new(Codec::XeddsaMsig)
        .with_comment("key-publication-gate unit statement")
        .with_proof_data(&[0u8; 1])
        .with_proof_role(ProofRole::Authorization.id())
        .with_key_algorithm(Codec::X25519Pub)
        .with_public_key(&Vec::from(key))
        .with_key_purpose(0)
        .with_subject(&position().subject)
        .with_freshness(&position().derive_freshness().unwrap())
        .with_scheme_suite(XEDDSA_SUITE)
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .expect_err("the xeddsa role table rejects an authorization statement");
    let Error::Multiproof(MultiproofError::RoleNotAllowed { suite, role }) = err else {
        panic!("expected RoleNotAllowed, got {err:?}")
    };
    assert_eq!(suite, XEDDSA_SUITE);
    assert_eq!(role, ProofRole::Authorization);
}

// -- the binding negatives through the uniform pipeline

/// A context attribute that does not bind the event's key path rejects with
/// the exact path-binding error, and `check_path` alone reports the same.
#[test]
fn test_a_foreign_key_path_rejects_with_the_path_binding_error() {
    let proof = publication_statement();
    let mut update = update_context();
    update.published_path = "other/published-key-path".to_string();

    let err = verify_evidence(&proof, &update, None)
        .expect_err("an evidence must not bind a foreign key path");
    assert_eq!(
        err.to_string(),
        "the evidence's context does not bind the key path of the proposed update event"
    );
    let Error::Multiproof(MultiproofError::PathBindingMismatch) = err else {
        panic!("expected PathBindingMismatch, got {err:?}")
    };

    let err = check_path(&proof, &update).expect_err("the direct path check rejects too");
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::PathBindingMismatch)),
        "unexpected direct error: {err:?}"
    );
}

/// A published key the evidence does not carry rejects with the exact
/// key-binding error, and `check_key` alone reports the same.
#[test]
fn test_a_foreign_published_key_rejects_with_the_key_binding_error() {
    let proof = publication_statement();
    let mut update = update_context();
    update.published_key = Vec::from(x25519_pub(&[0x01u8; 32]));

    let err = verify_evidence(&proof, &update, None)
        .expect_err("an evidence of one key must not verify against a different published key");
    assert_eq!(
        err.to_string(),
        "the evidence's public key does not equal the key the proposed update event publishes"
    );
    let Error::Multiproof(MultiproofError::KeyBindingMismatch) = err else {
        panic!("expected KeyBindingMismatch, got {err:?}")
    };

    let err = check_key(&proof, &update).expect_err("the direct key check rejects too");
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::KeyBindingMismatch)),
        "unexpected direct error: {err:?}"
    );
}

/// A stale event position derives a freshness the statement's freshness
/// attribute can no longer match, and the freshness gate reports it before
/// any binding check runs.
#[test]
fn test_a_stale_position_rejects_with_the_freshness_error() {
    let proof = publication_statement();
    let mut update = update_context();
    update.seqno += 1;

    let err = verify_evidence(&proof, &update, None)
        .expect_err("an evidence must not verify at a position it did not bind");
    assert_eq!(
        err.to_string(),
        "freshness attribute does not match the position-derived freshness"
    );
    let Error::Multiproof(MultiproofError::FreshnessMismatch) = err else {
        panic!("expected FreshnessMismatch, got {err:?}")
    };

    // only the freshness moved: at the fresh position the same record binds
    let mut fresh = update_context();
    fresh.published_key = update.published_key;
    fresh.published_path = update.published_path;
    check_path(&proof, &fresh).expect("the same statement binds at the fresh position");
}

// -- the key path drives the script selection

/// the delegated entry of the publication policy: the path this suite
/// publishes into selects the delegated script
fn publication_policy() -> PrefixPolicy {
    PrefixPolicy::new().with_prefix(
        PATH,
        ScriptDescriptor {
            component: b"delegated publication script".to_vec(),
            digest: [0x7Eu8; 32],
        },
    )
}

/// the canonical proof-of-possession verifier descriptor: the committed
/// artifact's bytes and its active pin digest
fn canonical_pop_verifier() -> ScriptDescriptor {
    canonical_script(ScriptRole::Verifier, ProofKind::ProofOfPossession).descriptor()
}

/// The publication path's delegated entry selects its own script for the
/// path and every path below it, and the consult dispatches through the
/// trait interface the runtime drives.
#[test]
fn test_the_publication_path_selects_the_delegated_script() {
    let policy = publication_policy();
    let selector: &dyn ScriptSelector = &policy;

    let delegated = selector.select(PATH).expect("the delegated prefix selects");
    assert_eq!(
        delegated.component,
        b"delegated publication script".to_vec()
    );
    assert_ne!(
        delegated.digest,
        canonical_pop_verifier().digest,
        "the delegated entry must not inherit the canonical pin"
    );
    // a path below the delegated prefix rides it
    let below = policy.select(&format!("{PATH}/extra"));
    assert_eq!(
        below.map(|descriptor| descriptor.component),
        Some(b"delegated publication script".to_vec())
    );
}

/// Every path the policy selects nothing for falls back to the canonical
/// proof-of-possession verifier, whose descriptor pins the committed
/// artifact bytes and the active digest constant.
#[test]
fn test_the_other_paths_select_the_canonical_verifier() {
    let policy = publication_policy();
    let canonical = canonical_pop_verifier();

    let selected = policy
        .select("unmanaged/path")
        .unwrap_or_else(|| canonical.clone());
    assert_eq!(selected.component, Vec::from(ARE_BELONG_TO_US_WASM));
    assert_eq!(selected.digest, ARE_BELONG_TO_US_HASH);

    // the delegated path never falls back
    assert!(policy.select(PATH).is_some());

    // the empty policy selects nothing for every key path
    for path in [PATH, "unmanaged/path"] {
        assert!(PrefixPolicy::new().select(path).is_none());
    }
}
