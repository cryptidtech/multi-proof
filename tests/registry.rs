// SPDX-License-Identifier: Apache-2.0
//! Scheme-suite registry integration tests: the row counts, the one-to-one
//! suite and codec pairing, the lookup functions, the per-class caps, and
//! the proof-role rules.

use multi_codec::Codec;
use multi_proof::ProofRole;
use multi_proof::registry::{
    AuthorizationPolicy, CAP_COMPAT_SIG, CAP_FRODOKEM, CAP_ML_KEM, CAP_PQ_SIG, CAP_UNSET,
    CAP_XEDDSA, SCHEME_SUITES, SuiteRow, SuiteStatus, suite_for_key_codec, suite_for_name,
    suite_for_proof_codec,
};
use multi_proof::{SCHEME_SUITE_MAX, allowlist};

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
fn test_role_rules_by_class() {
    for row in &SCHEME_SUITES {
        assert!(
            row.roles.key_publication,
            "every suite may publish keys: {}",
            row.suite
        );
        assert!(
            row.roles.allows(ProofRole::KeyPublication),
            "key publication allowed for suite `{}`",
            row.suite
        );
        assert!(
            row.roles
                .allows(ProofRole::SiteLocal(multi_proof::ROLE_SITE_LOCAL_BASE)),
            "site-local roles are a site-local policy question"
        );
    }
    // the 33 authorization-capable PQ suites allow the authorization role
    let pq_rows = SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_pq_signature_codec(row.key_codec))
        .count();
    assert_eq!(pq_rows, 33);
    for row in SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_pq_signature_codec(row.key_codec))
    {
        assert_eq!(row.roles.authorization, AuthorizationPolicy::Always);
        assert!(row.roles.allows(ProofRole::Authorization));
    }
    // the six compat suites allow the authorization role only through the
    // `compat` feature gate in authorize_authorization_role
    let compat_rows = SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_compat_signature_codec(row.key_codec))
        .count();
    assert_eq!(compat_rows, 6);
    for row in SCHEME_SUITES
        .iter()
        .filter(|row| allowlist::is_compat_signature_codec(row.key_codec))
    {
        assert_eq!(row.roles.authorization, AuthorizationPolicy::CompatFeature);
        assert!(
            row.roles.allows(ProofRole::Authorization),
            "SuiteRoles tracks the policy, not the build feature; the feature \
             gate lives in authorize_authorization_role"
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
            !row.roles.allows(ProofRole::Authorization),
            "gate-pending suite `{}` rejects the authorization role",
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
