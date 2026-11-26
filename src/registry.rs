// SPDX-License-Identifier: Apache-2.0

//! The scheme-suite registry
//!
//! Every published statement names the scheme suite its proof-system codec
//! pairs with. The registry answers, for a suite: which key codec it
//! publishes, which proof-system codec its containers carry, which
//! container family the suite serves, how large a proof it accepts, and
//! which purposes its statements may carry. Each row also carries two
//! classification fields, the scheme class and the one-time property: the
//! class feeds the check positions of a governing declaration and the
//! winner rules of the provenance-log protocol, and the one-time property
//! marks the codecs whose proofs consume a one-time state position.
//!
//! Suites the crate registers without implementing are
//! [`SuiteStatus::GatePending`] and fail closed at statement validation
//! until their proof gate passes. The registry deliberately carries no
//! Classic McEliece suite: key-recovery attacks now solve the TII McEliece
//! challenges, and the scheme is cut from the statement protocol. Suite
//! strings and key codecs pair one-to-one; the allowlists in
//! [`crate::allowlist`] and the statement pairing rules build on this table.

use crate::role::{Family, Purpose};
use multi_codec::Codec;

/// cap for suites whose maximum proof size is set at their future gate
///
/// A suite whose cap its gate has not decided carries this value: the
/// ML-KEM and `FrodoKEM` rows carry real caps despite being `GatePending`,
/// while sntrup and the X25519-hybrid suites carry this value until their
/// gates set the real cap.
pub const CAP_UNSET: usize = 0;

/// per-suite cap of the PQ signature rows
pub const CAP_PQ_SIG: usize = 256 * 1024;

/// per-suite cap of the compat signature rows
pub const CAP_COMPAT_SIG: usize = 4 * 1024;

/// per-suite cap of the xeddsa-x25519-v1 row
pub const CAP_XEDDSA: usize = 4 * 1024;

/// per-suite cap of the ml-kem rows
pub const CAP_ML_KEM: usize = 2 * 1024 * 1024;

/// per-suite cap of the frodokem rows
pub const CAP_FRODOKEM: usize = 4 * 1024 * 1024;

/// the activation status of a registered scheme suite
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteStatus {
    /// the suite's family is implemented and its gate has passed
    Active,
    /// the suite is registered but its proof gate has not passed; it fails
    /// closed
    GatePending,
}

/// the authorization policy of a suite's proofs for the
/// log-event-authorization purpose
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationPolicy {
    /// proofs of this suite are never authorized to carry the
    /// log-event-authorization purpose
    Never,
    /// proofs of this suite may carry the log-event-authorization purpose
    Always,
    /// proofs of this suite may carry the log-event-authorization purpose
    /// only when the crate is built with the `compat` feature
    CompatFeature,
}

/// the purposes a suite's statements may carry
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteRoles {
    /// the policy for the log-event-authorization purpose
    pub log_event_authorization: AuthorizationPolicy,
    /// whether proofs of this suite may carry the
    /// key-publication-authorization purpose
    pub key_publication: bool,
}

impl SuiteRoles {
    /// whether the suite allows a purpose
    ///
    /// The registry constrains the two protocol purposes. A site-local
    /// purpose is a site-local policy question on top of the publishing
    /// act, and no built-in suite serves one: a consult that carries the
    /// purpose against a built-in suite fails closed.
    #[must_use]
    pub const fn allows(&self, purpose: Purpose) -> bool {
        match purpose {
            Purpose::LogEventAuthorization => {
                !matches!(self.log_event_authorization, AuthorizationPolicy::Never)
            }
            Purpose::KeyPublicationAuthorization => self.key_publication,
            Purpose::SiteLocal(_) => false,
        }
    }
}

/// the scheme class a registry row classifies its codec into
///
/// A `single-signer` codec binds its proof to one public key, and a
/// `threshold` codec checks its proof over a t-of-n share set. Every row of
/// this version classifies `single-signer`: a threshold codec enters
/// through the site-local extension of a threshold scheme. The class feeds
/// the check positions of a governing declaration
/// ([`crate::declaration`]) and the winner rules of the provenance-log
/// protocol, where the threshold class outranks the single-signer class.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum SchemeClass {
    /// the codec binds its proof to one public key
    SingleSigner,
    /// the codec checks its proof over a t-of-n share set
    Threshold,
}

impl SchemeClass {
    /// the wire byte of the classification: `0` is single-signer, `1` is
    /// threshold
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::SingleSigner => 0,
            Self::Threshold => 1,
        }
    }

    /// the classification a wire byte carries, or `None` for a byte outside
    /// the two defined values
    #[must_use]
    pub const fn from_wire(wire: u8) -> Option<Self> {
        match wire {
            0 => Some(Self::SingleSigner),
            1 => Some(Self::Threshold),
            _ => None,
        }
    }
}

/// the one-time property a registry row classifies its codec into
///
/// A `one-time` codec consumes one-time state per proof, and the consumed
/// datum is the codec's one-time state position; a `reusable` codec carries
/// no such consumption. The XMSS rows, the Lamport-Merkle rows, and the
/// MPCitH KEM rows classify `one-time`; every other row classifies
/// `reusable`. A governing declaration admits one-time codecs only, so the
/// evidence a governing run verifies consumes a one-time state position.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum OneTimeProperty {
    /// the codec carries no per-proof one-time state
    Reusable,
    /// the codec consumes one-time state per proof
    OneTime,
}

impl OneTimeProperty {
    /// the wire byte of the property: `0` is reusable, `1` is one-time
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::Reusable => 0,
            Self::OneTime => 1,
        }
    }

    /// the property a wire byte carries, or `None` for a byte outside the
    /// two defined values
    #[must_use]
    pub const fn from_wire(wire: u8) -> Option<Self> {
        match wire {
            0 => Some(Self::Reusable),
            1 => Some(Self::OneTime),
            _ => None,
        }
    }
}

/// one registered scheme suite
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteRow {
    /// the registered scheme-suite string
    pub suite: &'static str,
    /// the key codec the suite publishes; exactly one row names each codec
    pub key_codec: Codec,
    /// the proof-system codec of containers the implemented family produces,
    /// `None` for suites this round registers but does not implement
    pub proof_codec: Option<Codec>,
    /// the container family the suite's statements carry
    ///
    /// The field joins the row to the container dispatch of the header: a
    /// statement whose family differs from its suite's row rejects with
    /// [`crate::MultiproofError::FamilyMismatch`]. The signature suites and
    /// the XEdDSA suite carry the signed-challenge family, and the MPCitH
    /// KEM suites carry the mpcith family.
    pub family: Family,
    /// the purposes the suite's statements may carry
    pub roles: SuiteRoles,
    /// the scheme class the suite classifies into
    pub class: SchemeClass,
    /// the one-time property the suite classifies into
    pub one_time: OneTimeProperty,
    /// the per-suite maximum proof size in bytes
    pub cap: usize,
    /// the activation status
    pub status: SuiteStatus,
}

/// an active signature suite whose proof codec and key codec are the same
/// signing codec named by the suite
const fn sig_row(
    suite: &'static str,
    codec: Codec,
    policy: AuthorizationPolicy,
    cap: usize,
) -> SuiteRow {
    SuiteRow {
        suite,
        key_codec: codec,
        proof_codec: Some(codec),
        family: Family::SignedChallenge,
        roles: SuiteRoles {
            log_event_authorization: policy,
            key_publication: true,
        },
        class: SchemeClass::SingleSigner,
        one_time: if crate::signature::is_stateful_codec(codec) {
            OneTimeProperty::OneTime
        } else {
            OneTimeProperty::Reusable
        },
        cap,
        status: SuiteStatus::Active,
    }
}

/// a gate-pending KEM suite row; it publishes its key codec but has no proof
/// system implemented yet, so its proof codec is `None` and it fails closed
///
/// The MPCitH KEM suites carry the mpcith family: their gate release proves
/// key generation through the MPC-in-the-head family.
const fn kem_row(suite: &'static str, codec: Codec, cap: usize) -> SuiteRow {
    SuiteRow {
        suite,
        key_codec: codec,
        proof_codec: None,
        family: Family::Mpcith,
        roles: SuiteRoles {
            log_event_authorization: AuthorizationPolicy::Never,
            key_publication: true,
        },
        class: SchemeClass::SingleSigner,
        one_time: OneTimeProperty::OneTime,
        cap,
        status: SuiteStatus::GatePending,
    }
}

/// the complete scheme-suite registry, one row per registered suite
///
/// Row order: the 33 post-quantum signature suites, the six compat signature
/// suites, the XEdDSA suite, and the 17 gate-pending KEM suites (ML-KEM,
/// FrodoKEM, sntrup, and the X25519 hybrids). Suite strings and key codecs
/// are globally unique. Gate-pending KEM rows fail closed: they have no
/// proof system implemented this round. The signature suites and the XEdDSA
/// suite carry the signed-challenge family; the gate-pending KEM suites
/// carry the mpcith family.
#[allow(clippy::large_const_arrays)]
pub const SCHEME_SUITES: [SuiteRow; 57] = [
    // post-quantum signature suites, cap 256 KiB, all protocol roles
    sig_row(
        "xmss-2-10-256-v1",
        Codec::XmssSha210256Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "xmss-2-16-256-v1",
        Codec::XmssSha216256Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "xmss-2-20-256-v1",
        Codec::XmssSha220256Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "ml-dsa-65-v1",
        Codec::MlDsa65Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "ml-dsa-87-v1",
        Codec::MlDsa87Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-128f-v1",
        Codec::SlhDsaSha2128FMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-128s-v1",
        Codec::SlhDsaSha2128SMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-192f-v1",
        Codec::SlhDsaSha2192FMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-192s-v1",
        Codec::SlhDsaSha2192SMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-256f-v1",
        Codec::SlhDsaSha2256FMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-256s-v1",
        Codec::SlhDsaSha2256SMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-128f-v1",
        Codec::SlhDsaShake128FMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-128s-v1",
        Codec::SlhDsaShake128SMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-192f-v1",
        Codec::SlhDsaShake192FMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-192s-v1",
        Codec::SlhDsaShake192SMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-256f-v1",
        Codec::SlhDsaShake256FMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-256s-v1",
        Codec::SlhDsaShake256SMsig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "mayo-1-v1",
        Codec::Mayo1Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "mayo-3-v1",
        Codec::Mayo3Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "mayo-5-v1",
        Codec::Mayo5Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "fn-dsa-512-v1",
        Codec::FnDsa512Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "fn-dsa-1024-v1",
        Codec::FnDsa1024Msig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha3-512-v1",
        Codec::LamportMerkleSha3512Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha3-384-v1",
        Codec::LamportMerkleSha3384Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha3-256-v1",
        Codec::LamportMerkleSha3256Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha2-512-v1",
        Codec::LamportMerkleSha2512Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha2-384-v1",
        Codec::LamportMerkleSha2384Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha2-256-v1",
        Codec::LamportMerkleSha2256Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake2b-512-v1",
        Codec::LamportMerkleBlake2B512Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake2s-256-v1",
        Codec::LamportMerkleBlake2S256Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake3-256-v1",
        Codec::LamportMerkleBlake3256Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-shake-128-v1",
        Codec::LamportMerkleShake128Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-shake-256-v1",
        Codec::LamportMerkleShake256Sig,
        AuthorizationPolicy::Always,
        CAP_PQ_SIG,
    ),
    // compat signature suites, cap 4 KiB, authorization under the `compat` feature
    sig_row(
        "eddsa-msig-v1",
        Codec::EddsaMsig,
        AuthorizationPolicy::CompatFeature,
        CAP_COMPAT_SIG,
    ),
    sig_row(
        "es256k-msig-v1",
        Codec::Es256KMsig,
        AuthorizationPolicy::CompatFeature,
        CAP_COMPAT_SIG,
    ),
    sig_row(
        "es256-msig-v1",
        Codec::Es256Msig,
        AuthorizationPolicy::CompatFeature,
        CAP_COMPAT_SIG,
    ),
    sig_row(
        "es384-msig-v1",
        Codec::Es384Msig,
        AuthorizationPolicy::CompatFeature,
        CAP_COMPAT_SIG,
    ),
    sig_row(
        "es521-msig-v1",
        Codec::Es521Msig,
        AuthorizationPolicy::CompatFeature,
        CAP_COMPAT_SIG,
    ),
    sig_row(
        "rs256-msig-v1",
        Codec::Rs256Msig,
        AuthorizationPolicy::CompatFeature,
        CAP_COMPAT_SIG,
    ),
    // XEdDSA over an X25519 key, cap 4 KiB, key publication only: the
    // suite publishes X25519 keys and its proof codec is the XEdDSA
    // multi-signature
    SuiteRow {
        suite: "xeddsa-x25519-v1",
        key_codec: Codec::X25519Pub,
        proof_codec: Some(Codec::XeddsaMsig),
        family: Family::SignedChallenge,
        roles: SuiteRoles {
            log_event_authorization: AuthorizationPolicy::Never,
            key_publication: true,
        },
        class: SchemeClass::SingleSigner,
        one_time: OneTimeProperty::Reusable,
        cap: CAP_XEDDSA,
        status: SuiteStatus::Active,
    },
    // gate-pending KEM suites: registered keys only, fail closed at statement validation
    kem_row("ml-kem-768-vg-v1", Codec::Mlkem768Pub, CAP_ML_KEM),
    kem_row("ml-kem-1024-vg-v1", Codec::Mlkem1024Pub, CAP_ML_KEM),
    kem_row(
        "frodokem-640-aes-vg-v1",
        Codec::FrodoKem640AesPub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-640-shake-vg-v1",
        Codec::FrodoKem640ShakePub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-976-aes-vg-v1",
        Codec::FrodoKem976AesPub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-976-shake-vg-v1",
        Codec::FrodoKem976ShakePub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-1344-aes-vg-v1",
        Codec::FrodoKem1344AesPub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-1344-shake-vg-v1",
        Codec::FrodoKem1344ShakePub,
        CAP_FRODOKEM,
    ),
    kem_row("sntrup-761-vg-v1", Codec::Sntrup761Pub, CAP_UNSET),
    kem_row("sntrup-857-vg-v1", Codec::Sntrup857Pub, CAP_UNSET),
    kem_row("sntrup-953-vg-v1", Codec::Sntrup953Pub, CAP_UNSET),
    kem_row("sntrup-1013-vg-v1", Codec::Sntrup1013Pub, CAP_UNSET),
    kem_row("sntrup-1277-vg-v1", Codec::Sntrup1277Pub, CAP_UNSET),
    kem_row(
        "x25519-sntrup761-vg-v1",
        Codec::X25519Sntrup761Pub,
        CAP_UNSET,
    ),
    kem_row("x25519-mlkem768-vg-v1", Codec::X25519Mlkem768Pub, CAP_UNSET),
    kem_row(
        "x25519-frodokem640aes-vg-v1",
        Codec::X25519Frodokem640AesPub,
        CAP_UNSET,
    ),
    kem_row(
        "x25519-frodokem640shake-vg-v1",
        Codec::X25519Frodokem640ShakePub,
        CAP_UNSET,
    ),
];

/// whether every row of a scheme-suite slice pairs its cap and status legally
///
/// A [`SuiteStatus::Active`] row must carry a cap other than [`CAP_UNSET`],
/// and only a [`SuiteStatus::GatePending`] row may carry [`CAP_UNSET`]:
/// statement validation only rejects proof payloads that exceed a row's
/// cap, so an active row without a cap would accept proof payloads up to
/// the container decode limit. The `const` block next to [`SCHEME_SUITES`]
/// asserts this over the registry, so a registry edit that breaks the
/// pairing stops the build.
const fn registry_caps_complete(rows: &[SuiteRow]) -> bool {
    let mut i = 0;
    while i < rows.len() {
        let row = &rows[i];
        if matches!(row.status, SuiteStatus::Active) && row.cap == CAP_UNSET {
            return false;
        }
        if row.cap == CAP_UNSET && !matches!(row.status, SuiteStatus::GatePending) {
            return false;
        }
        i += 1;
    }
    true
}

/// the compile-time cap-status invariant of [`SCHEME_SUITES`]
///
/// The assertion runs [`registry_caps_complete`] over the registry, so a
/// registry edit that breaks the pairing above fails to build with this
/// message.
const _: () = assert!(
    registry_caps_complete(&SCHEME_SUITES),
    "the scheme-suite registry has an Active row with cap CAP_UNSET, or a CAP_UNSET row whose status is not GatePending",
);

/// the registered suite row of a scheme-suite string, matching case-sensitively
///
/// The lookup is total over [`SCHEME_SUITES`]: every registered suite string
/// resolves to exactly one row, and any other string resolves to `None`.
#[must_use]
pub fn suite_for_name(suite: &str) -> Option<&'static SuiteRow> {
    SCHEME_SUITES.iter().find(|row| row.suite == suite)
}

/// the registered suite row of a published key codec
///
/// Every registered suite names exactly one key codec, so the lookup
/// resolves for each registered key codec and is `None` for every codec the
/// registry does not publish.
#[must_use]
pub fn suite_for_key_codec(codec: Codec) -> Option<&'static SuiteRow> {
    SCHEME_SUITES.iter().find(|row| row.key_codec == codec)
}

/// the registered suite row of a proof-system codec
///
/// Only active signature suites implement a proof system, so the lookup
/// resolves for their proof codecs; a `GatePending` suite has no proof
/// codec and never resolves through this lookup.
#[must_use]
pub fn suite_for_proof_codec(codec: Codec) -> Option<&'static SuiteRow> {
    SCHEME_SUITES
        .iter()
        .find(|row| row.proof_codec == Some(codec))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_rows_pair_caps_and_status() {
        for row in &SCHEME_SUITES {
            if row.status == SuiteStatus::Active {
                assert_ne!(
                    row.cap, CAP_UNSET,
                    "suite {} is Active with cap CAP_UNSET",
                    row.suite
                );
            }
            if row.cap == CAP_UNSET {
                assert_eq!(
                    row.status,
                    SuiteStatus::GatePending,
                    "suite {} carries cap CAP_UNSET but is not GatePending",
                    row.suite
                );
            }
        }
    }

    #[test]
    fn test_registry_rows_carry_their_spec_families() {
        // the signature suites and the XEdDSA suite carry the
        // signed-challenge family, and the gate-pending MPCitH KEM suites
        // carry the mpcith family
        for row in &SCHEME_SUITES {
            let expected = if row.proof_codec.is_some() {
                Family::SignedChallenge
            } else {
                Family::Mpcith
            };
            assert_eq!(
                row.family, expected,
                "suite {} carries family {}",
                row.suite, row.family
            );
        }
    }

    #[test]
    fn test_suite_roles_allow_the_protocol_purposes() {
        // the PQ rows serve both protocol purposes; the XEdDSA row serves
        // key publication only; a site-local purpose is a fail-closed
        // consult against every built-in suite
        let local = Purpose::SiteLocal(1 << 32);
        for row in &SCHEME_SUITES {
            if row.suite == "xeddsa-x25519-v1" {
                assert!(!row.roles.allows(Purpose::LogEventAuthorization));
                assert!(row.roles.allows(Purpose::KeyPublicationAuthorization));
            } else if matches!(row.status, SuiteStatus::Active) {
                assert!(row.roles.allows(Purpose::LogEventAuthorization));
                assert!(row.roles.allows(Purpose::KeyPublicationAuthorization));
            }
            assert!(
                !row.roles.allows(local),
                "suite {} must not serve a site-local purpose",
                row.suite
            );
        }
    }

    #[test]
    fn test_compat_rows_carry_the_compat_policy() {
        for suite in [
            "eddsa-msig-v1",
            "es256k-msig-v1",
            "es256-msig-v1",
            "es384-msig-v1",
            "es521-msig-v1",
            "rs256-msig-v1",
        ] {
            let row = suite_for_name(suite).unwrap();
            assert_eq!(
                row.roles.log_event_authorization,
                AuthorizationPolicy::CompatFeature
            );
            assert!(
                row.roles.key_publication,
                "suite {} must serve key publication",
                suite
            );
        }
    }

    #[test]
    fn test_registry_caps_complete_rejects_active_uncapped_row() {
        assert!(registry_caps_complete(&SCHEME_SUITES));

        let uncapped_active = SuiteRow {
            suite: "synthetic-uncapped-active-v1",
            key_codec: Codec::MlDsa65Msig,
            proof_codec: Some(Codec::MlDsa65Msig),
            family: Family::SignedChallenge,
            roles: SuiteRoles {
                log_event_authorization: AuthorizationPolicy::Always,
                key_publication: true,
            },
            class: SchemeClass::SingleSigner,
            one_time: OneTimeProperty::Reusable,
            cap: CAP_UNSET,
            status: SuiteStatus::Active,
        };
        assert!(!registry_caps_complete(&[uncapped_active]));
    }
}
