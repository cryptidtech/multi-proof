// SPDX-License-Identifier: Apache-2.0
//! Codec-allowlist integration tests: allowlist uniqueness, multi-sig
//! sigil coverage, multi-key signature-view dispatch per post-quantum
//! family, KEM codec registration, the `McEliece` scope cut, and the
//! authorization policy consulted through the build's allowlist.

use multi_codec::Codec;
use multi_key::error::ConversionsError;
use multi_key::{
    Builder, Error as MultikeyError, FN_DSA_KEY_CODECS, LAMPORT_MERKLE_KEY_CODECS,
    ML_DSA_KEY_CODECS, Multikey, SLH_DSA_KEY_CODECS,
};
use multi_proof::allowlist::authorize_authorization_role;
use multi_proof::registry::{SuiteStatus, suite_for_key_codec};
use multi_proof::{Error, MultiproofError, SCHEME_SUITE_MAX, allowlist};
use multi_util::CodecInfo;

/// deterministic nonzero key material: the seeds and raw secret keys of the
/// covered families accept arbitrary byte values, and the pattern avoids
/// both the all-zero and the all-ones edge
fn deterministic_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(u8::MAX))
        .collect()
}

/// sigil codec, private-key codec, and private-key material length for the
/// 17 PQ sigil codecs whose keys build through public multi-key
/// constructors: ML-DSA keys carry the 32-byte seed the family expands,
/// MAYO keys carry the 24-, 32-, and 40-byte seeds, and SLH-DSA keys carry
/// the seed/prf/pk-seed/pk-root secret key of 4·n bytes (64, 96, 128 by
/// security level)
const DRIVEABLE_KEY_MATERIAL: [(Codec, Codec, usize); 17] = [
    (Codec::MlDsa65Msig, Codec::MlDsa65Priv, 32),
    (Codec::MlDsa87Msig, Codec::MlDsa87Priv, 32),
    (Codec::Mayo1Msig, Codec::Mayo1Priv, 24),
    (Codec::Mayo3Msig, Codec::Mayo3Priv, 32),
    (Codec::Mayo5Msig, Codec::Mayo5Priv, 40),
    (Codec::SlhDsaSha2128FMsig, Codec::SlhDsaSha2128FPriv, 64),
    (Codec::SlhDsaSha2128SMsig, Codec::SlhDsaSha2128SPriv, 64),
    (Codec::SlhDsaSha2192FMsig, Codec::SlhDsaSha2192FPriv, 96),
    (Codec::SlhDsaSha2192SMsig, Codec::SlhDsaSha2192SPriv, 96),
    (Codec::SlhDsaSha2256FMsig, Codec::SlhDsaSha2256FPriv, 128),
    (Codec::SlhDsaSha2256SMsig, Codec::SlhDsaSha2256SPriv, 128),
    (Codec::SlhDsaShake128FMsig, Codec::SlhDsaShake128FPriv, 64),
    (Codec::SlhDsaShake128SMsig, Codec::SlhDsaShake128SPriv, 64),
    (Codec::SlhDsaShake192FMsig, Codec::SlhDsaShake192FPriv, 96),
    (Codec::SlhDsaShake192SMsig, Codec::SlhDsaShake192SPriv, 96),
    (Codec::SlhDsaShake256FMsig, Codec::SlhDsaShake256FPriv, 128),
    (Codec::SlhDsaShake256SMsig, Codec::SlhDsaShake256SPriv, 128),
];

/// sigil codec and private-key codec for the 16 remaining PQ sigil codecs,
/// whose keygen has no public deterministic multi-key constructor: the
/// three XMSS parameter sets hold full tree state, the two Fn-DSA parameter
/// sets hold bit-packed secret keys, and the eleven Lamport-Merkle
/// parameter sets hold stateful leaf blocks
///
/// These families fall back to the exported per-family private-key codec
/// lists (the pinned XMSS spellings below, since multi-key exports no XMSS
/// key-codec list); the stand-in lengths only drive the dispatch arms, so
/// they name no family wire length.
const STANDIN_KEY_MATERIAL: [(Codec, Codec); 16] = [
    (Codec::XmssSha210256Msig, Codec::XmssSha210256Priv),
    (Codec::XmssSha216256Msig, Codec::XmssSha216256Priv),
    (Codec::XmssSha220256Msig, Codec::XmssSha220256Priv),
    (Codec::FnDsa512Msig, Codec::FnDsa512Priv),
    (Codec::FnDsa1024Msig, Codec::FnDsa1024Priv),
    (
        Codec::LamportMerkleSha3512Sig,
        Codec::LamportMerkleSha3512Priv,
    ),
    (
        Codec::LamportMerkleSha3384Sig,
        Codec::LamportMerkleSha3384Priv,
    ),
    (
        Codec::LamportMerkleSha3256Sig,
        Codec::LamportMerkleSha3256Priv,
    ),
    (
        Codec::LamportMerkleSha2512Sig,
        Codec::LamportMerkleSha2512Priv,
    ),
    (
        Codec::LamportMerkleSha2384Sig,
        Codec::LamportMerkleSha2384Priv,
    ),
    (
        Codec::LamportMerkleSha2256Sig,
        Codec::LamportMerkleSha2256Priv,
    ),
    (
        Codec::LamportMerkleBlake2B512Sig,
        Codec::LamportMerkleBlake2B512Priv,
    ),
    (
        Codec::LamportMerkleBlake2S256Sig,
        Codec::LamportMerkleBlake2S256Priv,
    ),
    (
        Codec::LamportMerkleBlake3256Sig,
        Codec::LamportMerkleBlake3256Priv,
    ),
    (
        Codec::LamportMerkleShake128Sig,
        Codec::LamportMerkleShake128Priv,
    ),
    (
        Codec::LamportMerkleShake256Sig,
        Codec::LamportMerkleShake256Priv,
    ),
];

/// the XMSS private-codec spellings: multi-key exports no XMSS key-codec
/// list, so the private counterparts of the three registered XMSS suites
/// are pinned here
const XMSS_KEY_CODES: [Codec; 3] = [
    Codec::XmssSha210256Priv,
    Codec::XmssSha216256Priv,
    Codec::XmssSha220256Priv,
];

/// whether the error reports that a key codec lost its family view
const fn is_unsupported_codec(err: &MultikeyError) -> bool {
    matches!(
        err,
        MultikeyError::Conversions(ConversionsError::UnsupportedCodec(_))
    )
}

/// both view entry points of a real private key must dispatch
///
/// The deprecated shim trait is the published dispatch surface this
/// invariant pins.
#[allow(deprecated)]
fn assert_dispatches(key: &Multikey) {
    use multi_key::views::Views;
    let _sign = key
        .sign_view()
        .expect("the sign view of a built PQ family key dispatches");
    let _verify = key
        .verify_view()
        .expect("the verify view of a built PQ family key dispatches");
}

/// both view entry points of a stand-in key must still reach the family arm,
/// never the unsupported-codec failure the invariant guards against
#[allow(deprecated)]
fn assert_arm_dispatch(key: &Multikey) {
    use multi_key::views::Views;
    if let Err(err) = key.sign_view() {
        assert!(
            !is_unsupported_codec(&err),
            "a stand-in key must reach its family arm, not report: {err}"
        );
    }
    if let Err(err) = key.verify_view() {
        assert!(
            !is_unsupported_codec(&err),
            "a stand-in key must reach its family arm, not report: {err}"
        );
    }
}

#[test]
fn test_allowlists_unique() {
    for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
        assert!(
            allowlist::PQ_ONLY_SIGIL_CODECS.contains(&codec),
            "codec {codec:?} is in the PQ list by construction"
        );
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

#[test]
fn test_predicates_match_membership() {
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
    // signature and key codecs that sit in none of the lists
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

#[test]
fn test_pq_sigil_codecs_in_multi_sig_table() {
    for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
        assert!(
            multi_sig::SIG_CODECS.contains(&codec),
            "{codec:?} must stay a multi-sig signature codec"
        );
    }
}

#[test]
fn test_driveable_pq_families_build_keys_and_dispatch() {
    for (sigil, priv_codec, len) in DRIVEABLE_KEY_MATERIAL {
        assert!(
            allowlist::PQ_ONLY_SIGIL_CODECS.contains(&sigil),
            "{sigil:?} must be a registered PQ sigil"
        );
        let key = Builder::new(priv_codec)
            .with_key_bytes(&deterministic_bytes(len))
            .try_build()
            .expect("a deterministic private seed or secret key builds");
        assert_eq!(key.codec(), priv_codec);
        assert_dispatches(&key);
    }
}

#[test]
fn test_driveable_pq_families_export_private_key_codecs() {
    for (_, priv_codec, _) in DRIVEABLE_KEY_MATERIAL {
        let exported = ML_DSA_KEY_CODECS
            .iter()
            .chain(SLH_DSA_KEY_CODECS.iter())
            .chain(multi_key::mk::MAYO_KEY_CODECS.iter())
            .any(|entry| *entry == priv_codec);
        assert!(
            exported,
            "{priv_codec:?} must stay in multi-key's exported per-family key-codec lists"
        );
    }
}

#[test]
fn test_standin_pq_families_export_private_key_codecs_and_dispatch() {
    for (sigil, priv_codec) in STANDIN_KEY_MATERIAL {
        assert!(
            allowlist::PQ_ONLY_SIGIL_CODECS.contains(&sigil),
            "{sigil:?} must be a registered PQ sigil"
        );
        let exported = FN_DSA_KEY_CODECS
            .iter()
            .chain(LAMPORT_MERKLE_KEY_CODECS.iter())
            .chain(XMSS_KEY_CODES.iter())
            .any(|entry| *entry == priv_codec);
        assert!(
            exported,
            "{priv_codec:?} must stay in an exported family list or the pinned XMSS spellings"
        );
        let key = Builder::new(priv_codec)
            .with_key_bytes(&deterministic_bytes(64))
            .try_build()
            .expect("a stand-in key builds");
        assert_arm_dispatch(&key);
    }
}

#[test]
fn test_kem_pop_codecs_have_registered_gate_pending_suites() {
    for codec in allowlist::KEM_POP_CODECS {
        let row = suite_for_key_codec(codec).expect("every KEM codec registers a suite");
        assert!(
            !row.suite.is_empty()
                && row.suite.len() <= SCHEME_SUITE_MAX
                && !row
                    .suite
                    .bytes()
                    .any(|byte| byte.is_ascii_uppercase() || !byte.is_ascii()),
            "the suite string of {codec:?} must be non-empty lowercase ASCII"
        );
        assert_eq!(
            row.status,
            SuiteStatus::GatePending,
            "KEM suite {} must stay gate-pending",
            row.suite
        );
    }
}

#[test]
#[allow(deprecated)]
fn test_mceliece_absent_from_every_allowlist_and_registry() {
    for codec in [Codec::Mceliece348864Pub, Codec::Mceliece348864Priv] {
        for (name, list) in [
            ("pq", allowlist::PQ_ONLY_SIGIL_CODECS.as_slice()),
            ("compat", allowlist::COMPAT_SIG_CODECS.as_slice()),
            ("kem", allowlist::KEM_POP_CODECS.as_slice()),
        ] {
            assert!(
                !list.contains(&codec),
                "the {name} allowlist contains {codec:?}: McEliece is cut from the scheme-suite scope"
            );
        }
        assert_eq!(suite_for_key_codec(codec), None, "no McEliece registry row");
    }
}

#[test]
fn test_authorization_role_allows_the_pq_list() {
    for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
        assert!(
            authorize_authorization_role(codec).is_ok(),
            "{codec:?} must authorize in every build"
        );
    }
}

#[test]
fn test_authorization_role_rejects_the_same_codecs_in_either_configuration() {
    for codec in [
        Codec::Ed25519Mldsa65Msig,
        Codec::Mayo2Msig,
        Codec::LamportSha3256Sig,
        Codec::X25519Pub,
    ]
    .into_iter()
    .chain(allowlist::KEM_POP_CODECS)
    {
        let err = authorize_authorization_role(codec)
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

#[test]
#[cfg(not(feature = "compat"))]
fn test_compat_codecs_stay_unauthorized_without_the_feature() {
    for codec in allowlist::COMPAT_SIG_CODECS {
        let err = authorize_authorization_role(codec)
            .expect_err("the classic sigils stay unauthorized without the compat feature");
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::NonPqAuthorization(reported)) if reported == codec
            ),
            "codec {codec:?} must report NonPqAuthorization"
        );
    }
}

#[test]
#[cfg(feature = "compat")]
fn test_compat_codecs_authorized_with_the_feature() {
    for codec in allowlist::COMPAT_SIG_CODECS {
        assert!(
            authorize_authorization_role(codec).is_ok(),
            "the compat feature authorizes {codec:?}"
        );
    }
}
