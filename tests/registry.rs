// SPDX-License-Identifier: Apache-2.0
//! Scheme-suite registry integration tests: the row counts, the one-to-one
//! suite and codec pairing, the lookup functions, the per-class caps, the
//! purpose rules, the codec allowlists' uniqueness and membership, the
//! purpose consults through the build feature, and the ML-DSA pairing over
//! the position attributes.

use multi_codec::Codec;
use multi_proof::registry::{
    AuthorizationPolicy, CAP_COMPAT_SIG, CAP_FRODOKEM, CAP_ML_KEM, CAP_PQ_SIG, CAP_UNSET,
    CAP_XEDDSA, SCHEME_SUITES, SuiteRow, SuiteStatus, suite_for_key_codec, suite_for_name,
    suite_for_proof_codec,
};
use multi_proof::{
    AttrId, Builder, Error, Family, Multiproof, MultiproofError, Purpose, Role, SCHEME_SUITE_MAX,
    SITE_LOCAL_BASE, allowlist,
};
use multi_sponge::SpongeMode;
use multi_util::CodecInfo as _;

/// a suite string is non-empty lowercase ASCII of bounded length; digits and
/// dashes shape registered names
fn is_well_formed_suite(suite: &str) -> bool {
    !suite.is_empty()
        && suite.len() <= SCHEME_SUITE_MAX
        && !suite
            .bytes()
            .any(|byte| byte.is_ascii_uppercase() || !byte.is_ascii())
}

#[test]
fn test_row_count_and_status_split() {
    assert_eq!(SCHEME_SUITES.len(), 57);
    let active = SCHEME_SUITES
        .iter()
        .filter(|row| row.status == SuiteStatus::Active)
        .count();
    let pending = SCHEME_SUITES
        .iter()
        .filter(|row| row.status == SuiteStatus::GatePending)
        .count();
    assert_eq!(active, 40);
    assert_eq!(pending, 17);
}

#[test]
fn test_suite_strings_unique_and_well_formed() {
    for (index, row) in SCHEME_SUITES.iter().enumerate() {
        assert!(
            is_well_formed_suite(row.suite),
            "suite `{}` is not well formed",
            row.suite
        );
        for other in &SCHEME_SUITES[index + 1..] {
            assert_ne!(
                row.suite, other.suite,
                "suite `{}` appears twice",
                row.suite
            );
        }
    }
}

#[test]
fn test_key_codecs_unique() {
    for (index, row) in SCHEME_SUITES.iter().enumerate() {
        for other in &SCHEME_SUITES[index + 1..] {
            assert_ne!(
                row.key_codec, other.key_codec,
                "key codec {:?} appears twice",
                row.key_codec
            );
        }
    }
}

#[test]
fn test_proof_codecs_unique_over_some_rows() {
    let some_rows: Vec<&SuiteRow> = SCHEME_SUITES
        .iter()
        .filter(|row| row.proof_codec.is_some())
        .collect();
    assert_eq!(some_rows.len(), 40);
    for (index, row) in some_rows.iter().enumerate() {
        for other in &some_rows[index + 1..] {
            assert_ne!(
                row.proof_codec, other.proof_codec,
                "proof codec {:?} appears twice",
                row.proof_codec
            );
        }
    }
}

#[test]
fn test_proof_codec_none_rows_are_exactly_the_kem_rows() {
    let none_key_codecs: Vec<Codec> = SCHEME_SUITES
        .iter()
        .filter(|row| row.proof_codec.is_none())
        .map(|row| row.key_codec)
        .collect();
    assert_eq!(none_key_codecs.len(), 17);
    for codec in &none_key_codecs {
        assert!(
            allowlist::is_kem_pop_codec(*codec),
            "codec {codec:?} has no proof codec but is not a KEM codec"
        );
    }
}

#[test]
fn test_suite_for_name_round_trip_and_case_sensitivity() {
    for row in &SCHEME_SUITES {
        let found = suite_for_name(row.suite).expect("every registered suite looks up");
        assert_eq!(*found, *row);
    }
    let uppercased = SCHEME_SUITES[0].suite.to_ascii_uppercase();
    assert_eq!(
        suite_for_name(uppercased.as_str()),
        None,
        "suite lookup is case-sensitive"
    );
    assert_eq!(suite_for_name(""), None);
    assert_eq!(suite_for_name("no-such-suite-v1"), None);
}

#[test]
fn test_suite_for_key_codec_round_trip() {
    for row in &SCHEME_SUITES {
        let found =
            suite_for_key_codec(row.key_codec).expect("every registered key codec looks up");
        assert_eq!(*found, *row);
    }
    assert_eq!(suite_for_key_codec(Codec::Ed25519Pub), None);
    assert_eq!(suite_for_key_codec(Codec::Identity), None);
}

#[test]
fn test_suite_for_proof_codec_round_trip() {
    for row in &SCHEME_SUITES {
        if let Some(proof_codec) = row.proof_codec {
            let found =
                suite_for_proof_codec(proof_codec).expect("every registered proof codec looks up");
            assert_eq!(*found, *row);
        }
    }
    // Mayo2 and the Ed25519 ML-DSA hybrid sig are signature codecs the
    // registry deliberately does not register
    assert_eq!(suite_for_proof_codec(Codec::Mayo2Msig), None);
    assert_eq!(suite_for_proof_codec(Codec::Ed25519Mldsa65Msig), None);
    assert_eq!(suite_for_proof_codec(Codec::Identity), None);
}

#[test]
fn test_caps_per_class() {
    for row in &SCHEME_SUITES {
        let cap = if allowlist::is_pq_signature_codec(row.key_codec) {
            CAP_PQ_SIG
        } else if allowlist::is_compat_signature_codec(row.key_codec) {
            CAP_COMPAT_SIG
        } else if row.suite == "xeddsa-x25519-v1" {
            CAP_XEDDSA
        } else if row.suite.starts_with("ml-kem-") {
            CAP_ML_KEM
        } else if row.suite.starts_with("frodokem-") {
            CAP_FRODOKEM
        } else {
            // sntrup and the hybrids keep their cap unset at the gate
            CAP_UNSET
        };
        assert_eq!(row.cap, cap, "cap mismatch for suite `{}`", row.suite);
    }
    assert_eq!(CAP_UNSET, 0);
}

#[test]
fn test_status_by_class() {
    for row in &SCHEME_SUITES {
        if allowlist::is_kem_pop_codec(row.key_codec) {
            assert_eq!(
                row.status,
                SuiteStatus::GatePending,
                "suite `{}` must stay gate-pending",
                row.suite
            );
        } else {
            assert_eq!(
                row.status,
                SuiteStatus::Active,
                "suite `{}` must be active",
                row.suite
            );
        }
    }
}

#[test]
fn test_purpose_rules_by_class() {
    for row in &SCHEME_SUITES {
        assert!(
            row.roles.key_publication,
            "every suite may publish keys: {}",
            row.suite
        );
        assert!(
            row.roles.allows(Purpose::KeyPublicationAuthorization),
            "key publication allowed for suite `{}`",
            row.suite
        );
        assert!(
            !row.roles.allows(Purpose::SiteLocal(SITE_LOCAL_BASE)),
            "site-local purposes are a site-local policy question"
        );
    }
    // the 33 log-event-capable PQ suites allow the log-event purpose
    let pq_rows = SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_pq_signature_codec(row.key_codec))
        .count();
    assert_eq!(pq_rows, 33);
    for row in SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_pq_signature_codec(row.key_codec))
    {
        assert_eq!(
            row.roles.log_event_authorization,
            AuthorizationPolicy::Always
        );
        assert!(row.roles.allows(Purpose::LogEventAuthorization));
    }
    // the six compat suites track the policy the build consults through the
    // `compat` feature gate in authorize_log_event
    let compat_rows = SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_compat_signature_codec(row.key_codec))
        .count();
    assert_eq!(compat_rows, 6);
    for row in SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_compat_signature_codec(row.key_codec))
    {
        assert_eq!(
            row.roles.log_event_authorization,
            AuthorizationPolicy::CompatFeature
        );
        assert!(
            row.roles.allows(Purpose::LogEventAuthorization),
            "SuiteRoles tracks the policy, not the build feature; the feature \
             gate lives in authorize_log_event"
        );
    }
}

#[test]
fn test_gate_pending_rows_fail_closed() {
    let pending: Vec<&SuiteRow> = SCHEME_SUITES
        .iter()
        .filter(|row| row.status == SuiteStatus::GatePending)
        .collect();
    assert_eq!(pending.len(), 17);
    for row in pending {
        assert!(
            row.proof_codec.is_none(),
            "gate-pending suite `{}` publishes no proof codec",
            row.suite
        );
        assert!(
            !row.roles.allows(Purpose::LogEventAuthorization),
            "gate-pending suite `{}` rejects the log-event purpose",
            row.suite
        );
    }
}

#[test]
fn test_registry_and_allowlist_disjoint_negatives() {
    // no McEliece codec is registered anywhere
    #[allow(deprecated)]
    let mceliece = [Codec::Mceliece348864Pub, Codec::Mceliece348864Priv];
    for codec in mceliece {
        assert_eq!(suite_for_key_codec(codec), None);
        assert_eq!(suite_for_proof_codec(codec), None);
    }
    assert_eq!(suite_for_name("mceliece-348864-vg-v1"), None);
}

// -- the codec allowlists ported here: the lists stay unique over every
// build, and the membership predicates carve the codec space cleanly

/// the three codec lists stay without repeats
#[test]
fn test_allowlists_unique() {
    for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
        assert_eq!(
            allowlist::PQ_ONLY_SIGIL_CODECS
                .iter()
                .filter(|entry| **entry == codec)
                .count(),
            1,
            "PQ list repeats {codec:?}"
        );
    }
    for codec in allowlist::COMPAT_SIG_CODECS {
        assert_eq!(
            allowlist::COMPAT_SIG_CODECS
                .iter()
                .filter(|entry| **entry == codec)
                .count(),
            1,
            "compat list repeats {codec:?}"
        );
    }
    for codec in allowlist::KEM_POP_CODECS {
        assert_eq!(
            allowlist::KEM_POP_CODECS
                .iter()
                .filter(|entry| **entry == codec)
                .count(),
            1,
            "KEM list repeats {codec:?}"
        );
    }
}

/// the membership predicates carve the codec space into the three disjoint
/// classes, and codecs between the classes sit in none of them
#[test]
fn test_allowlist_predicates_match_membership() {
    for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
        assert!(allowlist::is_pq_signature_codec(codec));
        assert!(!allowlist::is_compat_signature_codec(codec));
        assert!(!allowlist::is_kem_pop_codec(codec));
    }
    for codec in allowlist::COMPAT_SIG_CODECS {
        assert!(allowlist::is_compat_signature_codec(codec));
        assert!(!allowlist::is_pq_signature_codec(codec));
        assert!(!allowlist::is_kem_pop_codec(codec));
    }
    for codec in allowlist::KEM_POP_CODECS {
        assert!(allowlist::is_kem_pop_codec(codec));
        assert!(!allowlist::is_pq_signature_codec(codec));
        assert!(!allowlist::is_compat_signature_codec(codec));
    }
    for codec in [
        Codec::Mayo2Msig,
        Codec::Ed25519Mldsa65Msig,
        Codec::Ed25519Pub,
        Codec::Identity,
    ] {
        assert!(!allowlist::is_pq_signature_codec(codec));
        assert!(!allowlist::is_compat_signature_codec(codec));
        assert!(!allowlist::is_kem_pop_codec(codec));
    }
}

/// every post-quantum sigil authorizes the log-event purpose in every
/// build
#[test]
fn test_log_event_purpose_allows_the_pq_list() {
    for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
        assert!(
            allowlist::authorize_log_event(codec).is_ok(),
            "{codec:?} must authorize in every build"
        );
    }
}

/// the codecs both lists reject report their codec through the named
/// authorization error, in whichever configuration the build runs
#[test]
fn test_log_event_purpose_rejects_the_same_codecs_in_either_configuration() {
    for codec in [
        Codec::Ed25519Mldsa65Msig,
        Codec::Mayo2Msig,
        Codec::LamportSha3256Sig,
        Codec::X25519Pub,
    ]
    .into_iter()
    .chain(allowlist::KEM_POP_CODECS)
    {
        let err = allowlist::authorize_log_event(codec)
            .expect_err("a codec outside both allowlists never authorizes");
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::NonPqAuthorization(reported)) if reported == codec
            ),
            "codec {codec:?} must report NonPqAuthorization"
        );
    }
}

/// the compat-policy rows consult the build feature through the
/// authorization gate, so the registry rows and the gate cannot drift
#[test]
fn test_compat_rows_consult_the_build_feature() {
    for codec in allowlist::COMPAT_SIG_CODECS {
        let row = suite_for_proof_codec(codec)
            .expect("every compat codec carries its registered suite row");
        assert_eq!(
            row.roles.log_event_authorization,
            AuthorizationPolicy::CompatFeature,
            "{codec:?}: the registry row must carry the compat policy"
        );
        #[cfg(feature = "compat")]
        assert!(
            allowlist::authorize_log_event(codec).is_ok(),
            "the compat feature must admit {codec:?}"
        );
        #[cfg(not(feature = "compat"))]
        assert!(
            allowlist::authorize_log_event(codec).is_err(),
            "{codec:?} must stay unauthorized without the compat feature"
        );
    }
}

/// the pipeline purpose consults ride the row purpose tables through the
/// build feature: for every implemented suite row, the consult answers what
/// the row's policy answers, the feature gap of the compat policy aside
#[test]
fn test_purpose_consults_ride_the_row_tables() {
    for row in &SCHEME_SUITES {
        let Some(proof_codec) = row.proof_codec else {
            continue;
        };
        // the row policy is build-independent: the consult carries the
        // feature gate the compat rows track as policy
        let consult = allowlist::authorize_purpose(Purpose::LogEventAuthorization, proof_codec);
        match row.roles.log_event_authorization {
            AuthorizationPolicy::Never => {
                assert!(
                    consult.is_err(),
                    "`{}` never serves the log-event purpose",
                    row.suite
                );
            }
            AuthorizationPolicy::Always => {
                assert!(
                    consult.is_ok(),
                    "`{}` serves the log-event purpose",
                    row.suite
                );
            }
            AuthorizationPolicy::CompatFeature => {
                #[cfg(feature = "compat")]
                assert!(
                    consult.is_ok(),
                    "the compat feature admits the log-event purpose of `{}`",
                    row.suite
                );
                #[cfg(not(feature = "compat"))]
                assert!(
                    consult.is_err(),
                    "`{}` serves the log-event purpose only under the compat feature",
                    row.suite
                );
            }
        }
        // the key-publication consult admits the xeddsa codec and the PQ
        // codecs in every build, and the compat codecs only under the
        // feature the compat rows track as policy
        let consult =
            allowlist::authorize_purpose(Purpose::KeyPublicationAuthorization, proof_codec);
        if allowlist::is_pq_signature_codec(proof_codec) || proof_codec == Codec::XeddsaMsig {
            assert!(
                consult.is_ok(),
                "`{}` publishes keys in every build: {proof_codec:?}",
                row.suite
            );
        } else {
            #[cfg(feature = "compat")]
            assert!(
                consult.is_ok(),
                "the compat feature admits the key publication of `{}`",
                row.suite
            );
            #[cfg(not(feature = "compat"))]
            assert!(
                consult.is_err(),
                "`{}` publishes keys only under the compat feature",
                row.suite
            );
        }
    }
}

/// a fixed ML-DSA-65 statement of either purpose carries all six position
/// attributes, reads its purpose back through the header, and survives the
/// wire round trip under the registered suite
#[test]
fn test_ml_dsa_suite_carries_position_attributes_for_both_purposes() {
    let row = suite_for_proof_codec(Codec::MlDsa65Msig).expect("the ML-DSA-65 suite row registers");
    let (public_wire, public_codec) = ml_dsa_65_pub_key();
    let genesis_link = fixed_multihash(b"registry genesis entry");
    let prev_link = fixed_multihash(b"registry previous entry");

    for purpose in [
        Purpose::LogEventAuthorization,
        Purpose::KeyPublicationAuthorization,
    ] {
        let mut builder = Builder::new(Role::Prover, Family::SignedChallenge, purpose)
            .with_payload(vec![0x5Au8; 48])
            .with_subject(b"registry-subject")
            .with_freshness(&[0x11u8; 32])
            .with_scheme_suite(row.suite)
            .with_sponge_mode(SpongeMode::ACTIVE)
            .with_seq_no(7)
            .with_prev_link(&prev_link)
            .with_lipmaa_link(&multi_proof::null_link())
            .with_genesis_link(&genesis_link)
            .with_entry_version(1)
            .with_protocol_version(1);
        // the key-publication statement adds the key facts of the suite's
        // key codec and the context, the authorization statement names the
        // key purpose
        builder = if purpose == Purpose::KeyPublicationAuthorization {
            builder
                .with_key_algorithm(public_codec)
                .with_public_key(&public_wire)
                .with_context(&b"registry/published-key-path"[..])
        } else {
            builder.with_key_purpose(0)
        };
        let mp = builder.try_build().unwrap();

        assert_eq!(mp.purpose(), purpose);
        let bytes: Vec<u8> = mp.clone().into();
        let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, mp);
        assert_eq!(decoded.purpose(), purpose);
        for id in [
            AttrId::SeqNo,
            AttrId::PrevLink,
            AttrId::LipmaaLink,
            AttrId::GenesisLink,
            AttrId::EntryVersion,
            AttrId::ProtocolVersion,
        ] {
            assert!(
                decoded.attributes.contains_key(&id),
                "{purpose:?}: the decoded statement lost {id:?}"
            );
        }
    }
}

/// a sha2-256 multihash over fixed bytes, as the links of the pairing tests need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a deterministic ML-DSA-65 public key in canonical `Multikey` wire form,
/// with the key codec the derived key names
fn ml_dsa_65_pub_key() -> (Vec<u8>, Codec) {
    let sk = multi_key::Builder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x42u8; 32])
        .try_build()
        .unwrap();
    let conv = multi_key::ViewBuilder::new(&sk).conv().build().unwrap();
    let public = conv.to_public_key().unwrap();
    let codec = public.codec();
    (Vec::from(public), codec)
}
