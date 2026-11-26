// SPDX-License-Identifier: Apache-2.0
//! Known-answer table for the scheme-suite registry
//!
//! Pins every registered suite row against committed literal data: suite
//! string, key codec, cap, activation status, authorization policy, scheme
//! class, and one-time property. Also
//! pins the allowlists to the registry rows they derive from and the PQ
//! list to the first 33 entries of
//! [`PROOF_CODECS`](multi_proof::PROOF_CODECS), so silent registry drift
//! fails the build.

use multi_codec::Codec;
use multi_proof::registry::{
    AuthorizationPolicy, OneTimeProperty, SCHEME_SUITES, SchemeClass, SuiteStatus,
};
use multi_proof::{PROOF_CODECS, allowlist};

/// one committed expected registry row: suite string, key codec, cap,
/// status, authorization policy, key publication, scheme class, one-time
/// property
type Expected = (
    &'static str,
    Codec,
    usize,
    SuiteStatus,
    AuthorizationPolicy,
    bool,
    SchemeClass,
    OneTimeProperty,
);

/// the committed 57-row scheme-suite table, in registry order
///
/// Caps are literals: 262144 bytes (256 KiB) for the PQ signature rows,
/// 4096 bytes (4 KiB) for the compat signature rows and the `XEdDSA` row,
/// 2097152 bytes (2 MiB) for the ML-KEM rows, 4194304 bytes (4 MiB) for the
/// `FrodoKEM` rows, and 0 (unset at the gate) for sntrup and the X25519
/// hybrids. Every row is single-signer; the stateful XMSS and
/// Lamport-Merkle signature rows and the KEM rows are one-time, and every
/// other row is reusable.
#[allow(clippy::large_const_arrays)]
const EXPECTED_TABLE: [Expected; 57] = [
    // 33 post-quantum signature suites: cap 256 KiB, every protocol purpose
    (
        "xmss-2-10-256-v1",
        Codec::XmssSha210256Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "xmss-2-16-256-v1",
        Codec::XmssSha216256Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "xmss-2-20-256-v1",
        Codec::XmssSha220256Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "ml-dsa-65-v1",
        Codec::MlDsa65Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "ml-dsa-87-v1",
        Codec::MlDsa87Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-sha2-128f-v1",
        Codec::SlhDsaSha2128FMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-sha2-128s-v1",
        Codec::SlhDsaSha2128SMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-sha2-192f-v1",
        Codec::SlhDsaSha2192FMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-sha2-192s-v1",
        Codec::SlhDsaSha2192SMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-sha2-256f-v1",
        Codec::SlhDsaSha2256FMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-sha2-256s-v1",
        Codec::SlhDsaSha2256SMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-shake-128f-v1",
        Codec::SlhDsaShake128FMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-shake-128s-v1",
        Codec::SlhDsaShake128SMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-shake-192f-v1",
        Codec::SlhDsaShake192FMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-shake-192s-v1",
        Codec::SlhDsaShake192SMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-shake-256f-v1",
        Codec::SlhDsaShake256FMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "slh-dsa-shake-256s-v1",
        Codec::SlhDsaShake256SMsig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "mayo-1-v1",
        Codec::Mayo1Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "mayo-3-v1",
        Codec::Mayo3Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "mayo-5-v1",
        Codec::Mayo5Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "fn-dsa-512-v1",
        Codec::FnDsa512Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "fn-dsa-1024-v1",
        Codec::FnDsa1024Msig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "lamport-merkle-sha3-512-v1",
        Codec::LamportMerkleSha3512Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-sha3-384-v1",
        Codec::LamportMerkleSha3384Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-sha3-256-v1",
        Codec::LamportMerkleSha3256Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-sha2-512-v1",
        Codec::LamportMerkleSha2512Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-sha2-384-v1",
        Codec::LamportMerkleSha2384Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-sha2-256-v1",
        Codec::LamportMerkleSha2256Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-blake2b-512-v1",
        Codec::LamportMerkleBlake2B512Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-blake2s-256-v1",
        Codec::LamportMerkleBlake2S256Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-blake3-256-v1",
        Codec::LamportMerkleBlake3256Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-shake-128-v1",
        Codec::LamportMerkleShake128Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "lamport-merkle-shake-256-v1",
        Codec::LamportMerkleShake256Sig,
        262_144,
        SuiteStatus::Active,
        AuthorizationPolicy::Always,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    // 6 compat signature suites: cap 4 KiB, authorization under the compat feature
    (
        "eddsa-msig-v1",
        Codec::EddsaMsig,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::CompatFeature,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "es256k-msig-v1",
        Codec::Es256KMsig,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::CompatFeature,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "es256-msig-v1",
        Codec::Es256Msig,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::CompatFeature,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "es384-msig-v1",
        Codec::Es384Msig,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::CompatFeature,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "es521-msig-v1",
        Codec::Es521Msig,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::CompatFeature,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    (
        "rs256-msig-v1",
        Codec::Rs256Msig,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::CompatFeature,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    // the XEdDSA suite: an X25519 key published under a 4 KiB proof
    (
        "xeddsa-x25519-v1",
        Codec::X25519Pub,
        4_096,
        SuiteStatus::Active,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::Reusable,
    ),
    // 2 ML-KEM rows: gate-pending key publication, cap 2 MiB
    (
        "ml-kem-768-vg-v1",
        Codec::Mlkem768Pub,
        2_097_152,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "ml-kem-1024-vg-v1",
        Codec::Mlkem1024Pub,
        2_097_152,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    // 6 FrodoKEM rows: gate-pending key publication, cap 4 MiB
    (
        "frodokem-640-aes-vg-v1",
        Codec::FrodoKem640AesPub,
        4_194_304,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "frodokem-640-shake-vg-v1",
        Codec::FrodoKem640ShakePub,
        4_194_304,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "frodokem-976-aes-vg-v1",
        Codec::FrodoKem976AesPub,
        4_194_304,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "frodokem-976-shake-vg-v1",
        Codec::FrodoKem976ShakePub,
        4_194_304,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "frodokem-1344-aes-vg-v1",
        Codec::FrodoKem1344AesPub,
        4_194_304,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "frodokem-1344-shake-vg-v1",
        Codec::FrodoKem1344ShakePub,
        4_194_304,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    // 5 sntrup rows: gate-pending, cap unset at the gate
    (
        "sntrup-761-vg-v1",
        Codec::Sntrup761Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "sntrup-857-vg-v1",
        Codec::Sntrup857Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "sntrup-953-vg-v1",
        Codec::Sntrup953Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "sntrup-1013-vg-v1",
        Codec::Sntrup1013Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "sntrup-1277-vg-v1",
        Codec::Sntrup1277Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    // 4 X25519-hybrid rows: gate-pending, cap unset at the gate
    (
        "x25519-sntrup761-vg-v1",
        Codec::X25519Sntrup761Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "x25519-mlkem768-vg-v1",
        Codec::X25519Mlkem768Pub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "x25519-frodokem640aes-vg-v1",
        Codec::X25519Frodokem640AesPub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
    (
        "x25519-frodokem640shake-vg-v1",
        Codec::X25519Frodokem640ShakePub,
        0,
        SuiteStatus::GatePending,
        AuthorizationPolicy::Never,
        true,
        SchemeClass::SingleSigner,
        OneTimeProperty::OneTime,
    ),
];

/// every registry row equals its committed known-answer row
#[test]
fn registry_rows_match_the_committed_table() {
    assert_eq!(
        SCHEME_SUITES.len(),
        EXPECTED_TABLE.len(),
        "the registry must hold exactly the 57 committed suites"
    );
    for (row, expected) in SCHEME_SUITES.iter().zip(EXPECTED_TABLE.iter()) {
        let (suite, key_codec, cap, status, policy, key_publication, class, one_time) = *expected;
        assert_eq!(
            row.suite, suite,
            "suite string drift at codec {key_codec:?}"
        );
        assert_eq!(row.key_codec, key_codec, "key codec drift at suite {suite}");
        assert_eq!(row.cap, cap, "cap drift at suite {suite}");
        assert_eq!(row.status, status, "status drift at suite {suite}");
        assert_eq!(
            row.roles.log_event_authorization, policy,
            "log-event authorization policy drift at suite {suite}"
        );
        assert_eq!(
            row.roles.key_publication, key_publication,
            "key-publication policy drift at suite {suite}"
        );
        assert_eq!(row.class, class, "scheme-class drift at suite {suite}");
        assert_eq!(
            row.one_time, one_time,
            "one-time property drift at suite {suite}"
        );
    }
}

/// the `XEdDSA` row pins the one suite whose proof and key codecs differ
#[test]
fn xeddsa_row_pairs_the_x25519_key_with_the_xeddsa_proof_codec() {
    let row = &SCHEME_SUITES[39];
    assert_eq!(row.suite, "xeddsa-x25519-v1");
    assert_eq!(row.key_codec, Codec::X25519Pub);
    assert_eq!(row.proof_codec, Some(Codec::XeddsaMsig));
}

/// the allowlists are the codec projections of the committed rows, and the
/// PQ list is the head of the built-in proof-codec table
#[test]
fn allowlists_match_the_registry_rows() {
    let pq_key_codecs: Vec<Codec> = SCHEME_SUITES[..33]
        .iter()
        .map(|row| row.key_codec)
        .collect();
    let compat_key_codecs: Vec<Codec> = SCHEME_SUITES[33..39]
        .iter()
        .map(|row| row.key_codec)
        .collect();
    let kem_key_codecs: Vec<Codec> = SCHEME_SUITES[40..]
        .iter()
        .map(|row| row.key_codec)
        .collect();
    assert_eq!(
        allowlist::PQ_ONLY_SIGIL_CODECS.as_slice(),
        pq_key_codecs.as_slice()
    );
    assert_eq!(
        allowlist::COMPAT_SIG_CODECS.as_slice(),
        compat_key_codecs.as_slice()
    );
    assert_eq!(
        allowlist::KEM_POP_CODECS.as_slice(),
        kem_key_codecs.as_slice()
    );
    assert_eq!(
        allowlist::PQ_ONLY_SIGIL_CODECS.as_slice(),
        &PROOF_CODECS[..33]
    );
}
