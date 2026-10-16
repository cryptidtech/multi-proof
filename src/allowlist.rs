// SPDX-License-Identifier: Apache-2.0

//! Codec allowlists
//!
//! Three positive codec lists drive statement authorization and codec
//! gating, all fail-closed: a codec outside the consultable lists never
//! authorizes. `PQ_ONLY_SIGIL_CODECS` names the post-quantum signature
//! sigils authorized for the authorization role in every build;
//! `COMPAT_SIG_CODECS` names the six classic sigils that the `compat`
//! feature additionally authorizes; and `KEM_POP_CODECS` names the KEM
//! public-key codecs of the gate-pending KEM suites. Authorization
//! consults only the first list, through
//! [`authorize_authorization_role`]; key publication consults
//! [`authorize_key_publication_role`], which admits the XEdDSA codec
//! alongside the post-quantum list in every build and the compat list
//! only under the `compat` feature.

use crate::error::MultiproofError;
use crate::xeddsa::is_xeddsa_codec;
use multi_codec::Codec;

/// the post-quantum signature sigils authorized for the authorization role
/// in every build, in the order of
/// [`crate::PROOF_CODECS`](crate::views::PROOF_CODECS)
///
/// The list covers the XMSS, ML-DSA, SLH-DSA, MAYO, Fn-DSA, and
/// Lamport-Merkle families. Plain Lamport codecs and signature-share codecs
/// are outside the list: they are not sigil signature suites of the
/// statement protocol.
pub const PQ_ONLY_SIGIL_CODECS: [Codec; 33] = [
    Codec::XmssSha210256Msig,
    Codec::XmssSha216256Msig,
    Codec::XmssSha220256Msig,
    Codec::MlDsa65Msig,
    Codec::MlDsa87Msig,
    Codec::SlhDsaSha2128FMsig,
    Codec::SlhDsaSha2128SMsig,
    Codec::SlhDsaSha2192FMsig,
    Codec::SlhDsaSha2192SMsig,
    Codec::SlhDsaSha2256FMsig,
    Codec::SlhDsaSha2256SMsig,
    Codec::SlhDsaShake128FMsig,
    Codec::SlhDsaShake128SMsig,
    Codec::SlhDsaShake192FMsig,
    Codec::SlhDsaShake192SMsig,
    Codec::SlhDsaShake256FMsig,
    Codec::SlhDsaShake256SMsig,
    Codec::Mayo1Msig,
    Codec::Mayo3Msig,
    Codec::Mayo5Msig,
    Codec::FnDsa512Msig,
    Codec::FnDsa1024Msig,
    Codec::LamportMerkleSha3512Sig,
    Codec::LamportMerkleSha3384Sig,
    Codec::LamportMerkleSha3256Sig,
    Codec::LamportMerkleSha2512Sig,
    Codec::LamportMerkleSha2384Sig,
    Codec::LamportMerkleSha2256Sig,
    Codec::LamportMerkleBlake2B512Sig,
    Codec::LamportMerkleBlake2S256Sig,
    Codec::LamportMerkleBlake3256Sig,
    Codec::LamportMerkleShake128Sig,
    Codec::LamportMerkleShake256Sig,
];

/// the six classic signature sigils the `compat` feature additionally
/// admits for the authorization and key-publication proof roles
pub const COMPAT_SIG_CODECS: [Codec; 6] = [
    Codec::EddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
];

/// the KEM public-key codecs of the 17 registered gate-pending KEM suites,
/// in the order of the [`SCHEME_SUITES`](crate::registry::SCHEME_SUITES)
/// KEM rows: ML-KEM, FrodoKEM (each size group aes then shake), sntrup, and
/// the X25519 hybrids
pub const KEM_POP_CODECS: [Codec; 17] = [
    Codec::Mlkem768Pub,
    Codec::Mlkem1024Pub,
    Codec::FrodoKem640AesPub,
    Codec::FrodoKem640ShakePub,
    Codec::FrodoKem976AesPub,
    Codec::FrodoKem976ShakePub,
    Codec::FrodoKem1344AesPub,
    Codec::FrodoKem1344ShakePub,
    Codec::Sntrup761Pub,
    Codec::Sntrup857Pub,
    Codec::Sntrup953Pub,
    Codec::Sntrup1013Pub,
    Codec::Sntrup1277Pub,
    Codec::X25519Sntrup761Pub,
    Codec::X25519Mlkem768Pub,
    Codec::X25519Frodokem640AesPub,
    Codec::X25519Frodokem640ShakePub,
];

/// whether the codec is a post-quantum signature sigil authorized for the
/// authorization role in every build
#[must_use]
pub fn is_pq_signature_codec(codec: Codec) -> bool {
    PQ_ONLY_SIGIL_CODECS.contains(&codec)
}

/// whether the codec is one of the classic signature sigils the `compat`
/// feature additionally authorizes
#[must_use]
pub fn is_compat_signature_codec(codec: Codec) -> bool {
    COMPAT_SIG_CODECS.contains(&codec)
}

/// whether the codec is a KEM public-key codec of a registered gate-pending
/// KEM suite
#[must_use]
pub fn is_kem_pop_codec(codec: Codec) -> bool {
    KEM_POP_CODECS.contains(&codec)
}

/// consult the authorization allowlist active in this build for a codec
///
/// Returns `Ok(())` for the post-quantum list unconditionally. Returns
/// `Ok(())` for the compat list only when the `compat` feature is active.
/// Every other codec in either configuration reports
/// [`MultiproofError::NonPqAuthorization`] with the codec.
///
/// # Errors
///
/// Reports [`MultiproofError::NonPqAuthorization`] for every codec outside
/// the allowlist active in this build.
pub fn authorize_authorization_role(codec: Codec) -> Result<(), crate::Error> {
    if is_pq_signature_codec(codec) {
        return Ok(());
    }
    #[cfg(feature = "compat")]
    if is_compat_signature_codec(codec) {
        return Ok(());
    }
    Err(MultiproofError::NonPqAuthorization(codec).into())
}

/// consult the key-publication allowlist active in this build for a codec
///
/// Returns `Ok(())` for the XEdDSA codec in every build — the XEdDSA family
/// is key-publication only, so its proof codec sits outside the signature
/// lists — for the post-quantum list unconditionally, and for the compat
/// list only when the `compat` feature is active. Every other codec in
/// either configuration reports [`MultiproofError::NonPqKeyPublication`]
/// with the codec.
///
/// # Errors
///
/// Reports [`MultiproofError::NonPqKeyPublication`] for every codec outside
/// the allowlist active in this build.
pub fn authorize_key_publication_role(codec: Codec) -> Result<(), crate::Error> {
    if is_xeddsa_codec(codec) || is_pq_signature_codec(codec) {
        return Ok(());
    }
    #[cfg(feature = "compat")]
    if is_compat_signature_codec(codec) {
        return Ok(());
    }
    Err(MultiproofError::NonPqKeyPublication(codec).into())
}

/// consult the codec allowlist of a proof kind in this build
///
/// The kind gate of the uniform pipeline: an evidence self-identifies its
/// kind through the proof-role attribute, and the kind's role consults its
/// own allowlist — the authorization consult for the authorization kind,
/// the key-publication consult for the proof-of-possession kind.
///
/// # Errors
///
/// Reports the consult's named error when the codec is outside the
/// allowlist the kind's role consults in this build.
pub fn authorize_kind(kind: crate::ProofKind, codec: Codec) -> Result<(), crate::Error> {
    if kind == crate::ProofKind::Authorization {
        authorize_authorization_role(codec)
    } else {
        authorize_key_publication_role(codec)
    }
}
