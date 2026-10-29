// SPDX-License-Identifier: Apache-2.0

//! The signature proof family: framing, canonicalization, and verification.
//!
//! A signature-family proof payload is one `Multisig` of the statement's own
//! signing codec: the proof-system codec and the payload codec must be
//! equal, the payload must decode completely and canonically re-encode to
//! the bytes the statement carries, and the signature must verify against
//! the public key the statement publishes for the `sign-message` challenge
//! the statement transcript derives. The transcript binds the proof-free
//! statement, so no circularity exists between the challenge and the
//! signature that answers it; these rules are what bind the proof bytes
//! instead.
//!
//! ## Canonicalization rules
//!
//! - The re-encode rule: the decoded `Multisig` must re-encode to exactly
//!   the proof-data attribute bytes, which rejects trailing bytes, an
//!   alternative attribute order, and any other non-canonical framing on
//!   the wire.
//! - Algorithmic codec equality: the proof codec must belong to the same
//!   key algorithm the statement's public key names, so a statement cannot
//!   label one algorithm with another algorithm's signature codec.
//! - ECDSA low-`s`: the Es256, Es384, and Es521 codecs verify only a
//!   signature whose `s` component is in the lower half of the curve order.
//!   The underlying curve crates accept both halves, so the verifier-side
//!   bound is enforced here. The Es256K codec carries no bound here: its
//!   signing stack already emits the strict low-`s` form, while its
//!   verification path accepts any `s` the curve math accepts, so that
//!   codec's low-`s` guarantee rests on the prover side, not the verifier
//!   side. Ed25519 enforces RFC 8032 canonically on both sides, so it needs
//!   no bound either.
//!
//! ## Stateful keys
//!
//! The XMSS and Lamport-Merkle codecs consume a leaf per signature. The
//! verifier's guard bookkeeps which leaf indexes it has backed per public
//! key: monotonic non-regression on the highest index seen, a used-set that
//! rejects any index already backed for the same key in any role, and no
//! verification of a stateful signature without a guard at all. Record
//! precedes the cryptographic verify and an unbacked entry rolls back on a
//! failed verify: bookkeeping covers only entries the signature backs.

use crate::error::MultiproofError;
use crate::verifier::SignStateGuard;
use crate::{AttrId, Error, Multiproof, allowlist};
use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_sig::{Multisig, ViewBuilder as MultisigViewBuilder};
use multi_trait::TryDecodeFrom;
use multi_util::CodecInfo;

/// Curve bounds. The secp256k1 signing stack emits the strict low-`s`
/// form, but its verification path does not enforce one, and this module
/// supplies a verifier-side bound only for the three NIST curve codecs
/// below; secp256k1 carries no bound here.
///
/// Curve orders and their halves, as big-endian byte arrays. A signature
/// component `s` is in the lower half exactly when `1 <= s <= n/2`, the
/// comparison the underlying crates apply (`s > n >> 1` is high). The
/// constants are the verified P-256, P-384, and P-521 orders (NIST SP
/// 800-186, cross-checked against the curve crates' own constants), each
/// shifted right by one bit.
pub const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// the lower half of the P-384 curve order
pub const P384_HALF_ORDER: [u8; 48] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
];

/// the lower half of the P-521 curve order
pub const P521_HALF_ORDER: [u8; 66] = [
    0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xfd, 0x28, 0xc3, 0x43, 0xc1, 0xdf, 0x97, 0xcb, 0x35, 0xbf, 0xe6, 0x00, 0xa4, 0x7b, 0x84,
    0xd2, 0xe8, 0x1d, 0xda, 0xe4, 0xdc, 0x44, 0xce, 0x23, 0xd7, 0x5d, 0xb7, 0xdb, 0x8f, 0x48, 0x9c,
    0x32, 0x04,
];

/// the full curve order of P-256, the minuend of the prover's low-`s`
/// normalization (`s' = n - s`)
pub const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// the full curve order of P-384
pub const P384_ORDER: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// the full curve order of P-521
pub const P521_ORDER: [u8; 66] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38,
    0x64, 0x09,
];

/// whether the proof-system codec is one of the signature-family codecs
/// this family verifies: the post-quantum list in every build, plus the
/// compat list under the `compat` feature
#[must_use]
pub(crate) fn is_signature_codec(codec: Codec) -> bool {
    allowlist::is_pq_signature_codec(codec) || allowlist::is_compat_signature_codec(codec)
}

/// whether the signature codec consumes a leaf per signature: the XMSS and
/// Lamport-Merkle codecs
#[must_use]
pub(crate) const fn is_stateful_codec(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::XmssSha210256Msig
            | Codec::XmssSha216256Msig
            | Codec::XmssSha220256Msig
            | Codec::LamportMerkleSha3512Sig
            | Codec::LamportMerkleSha3384Sig
            | Codec::LamportMerkleSha3256Sig
            | Codec::LamportMerkleSha2512Sig
            | Codec::LamportMerkleSha2384Sig
            | Codec::LamportMerkleSha2256Sig
            | Codec::LamportMerkleBlake2B512Sig
            | Codec::LamportMerkleBlake2S256Sig
            | Codec::LamportMerkleBlake3256Sig
            | Codec::LamportMerkleShake128Sig
            | Codec::LamportMerkleShake256Sig
    )
}

/// the public-key codecs the proof codec's signing algorithm accepts
///
/// The exact codec the algorithm signs for, or the codec family for RSA:
/// every RSA size signs RSASSA-PKCS1-v1_5 over SHA-256 (`rs256-msig`),
/// while every other algorithm is one public-key codec. Codecs outside the
/// signature family map to an empty list, which rejects them.
#[must_use]
pub(crate) const fn acceptable_key_codecs(proof: Codec) -> &'static [Codec] {
    match proof {
        Codec::XmssSha210256Msig => &[Codec::XmssSha210256Pub],
        Codec::XmssSha216256Msig => &[Codec::XmssSha216256Pub],
        Codec::XmssSha220256Msig => &[Codec::XmssSha220256Pub],
        Codec::MlDsa65Msig => &[Codec::MlDsa65Pub],
        Codec::MlDsa87Msig => &[Codec::MlDsa87Pub],
        Codec::SlhDsaSha2128FMsig => &[Codec::SlhDsaSha2128FPub],
        Codec::SlhDsaSha2128SMsig => &[Codec::SlhDsaSha2128SPub],
        Codec::SlhDsaSha2192FMsig => &[Codec::SlhDsaSha2192FPub],
        Codec::SlhDsaSha2192SMsig => &[Codec::SlhDsaSha2192SPub],
        Codec::SlhDsaSha2256FMsig => &[Codec::SlhDsaSha2256FPub],
        Codec::SlhDsaSha2256SMsig => &[Codec::SlhDsaSha2256SPub],
        Codec::SlhDsaShake128FMsig => &[Codec::SlhDsaShake128FPub],
        Codec::SlhDsaShake128SMsig => &[Codec::SlhDsaShake128SPub],
        Codec::SlhDsaShake192FMsig => &[Codec::SlhDsaShake192FPub],
        Codec::SlhDsaShake192SMsig => &[Codec::SlhDsaShake192SPub],
        Codec::SlhDsaShake256FMsig => &[Codec::SlhDsaShake256FPub],
        Codec::SlhDsaShake256SMsig => &[Codec::SlhDsaShake256SPub],
        Codec::Mayo1Msig => &[Codec::Mayo1Pub],
        Codec::Mayo3Msig => &[Codec::Mayo3Pub],
        Codec::Mayo5Msig => &[Codec::Mayo5Pub],
        Codec::FnDsa512Msig => &[Codec::FnDsa512Pub],
        Codec::FnDsa1024Msig => &[Codec::FnDsa1024Pub],
        Codec::LamportMerkleSha3512Sig => &[Codec::LamportMerkleSha3512Pub],
        Codec::LamportMerkleSha3384Sig => &[Codec::LamportMerkleSha3384Pub],
        Codec::LamportMerkleSha3256Sig => &[Codec::LamportMerkleSha3256Pub],
        Codec::LamportMerkleSha2512Sig => &[Codec::LamportMerkleSha2512Pub],
        Codec::LamportMerkleSha2384Sig => &[Codec::LamportMerkleSha2384Pub],
        Codec::LamportMerkleSha2256Sig => &[Codec::LamportMerkleSha2256Pub],
        Codec::LamportMerkleBlake2B512Sig => &[Codec::LamportMerkleBlake2B512Pub],
        Codec::LamportMerkleBlake2S256Sig => &[Codec::LamportMerkleBlake2S256Pub],
        Codec::LamportMerkleBlake3256Sig => &[Codec::LamportMerkleBlake3256Pub],
        Codec::LamportMerkleShake128Sig => &[Codec::LamportMerkleShake128Pub],
        Codec::LamportMerkleShake256Sig => &[Codec::LamportMerkleShake256Pub],
        Codec::EddsaMsig => &[Codec::Ed25519Pub],
        Codec::Es256KMsig => &[Codec::Secp256K1Pub],
        Codec::Es256Msig => &[Codec::P256Pub],
        Codec::Es384Msig => &[Codec::P384Pub],
        Codec::Es521Msig => &[Codec::P521Pub],
        Codec::Rs256Msig => &[Codec::Rsa2048Pub, Codec::Rsa3072Pub, Codec::Rsa4096Pub],
        _ => &[],
    }
}

/// the low-`s` bound of an ECDSA codec and the byte offset of its `s`
/// component in the `r || s` signature form, or `None` for codecs without
/// a bound to enforce: Secp256k1 enforces its own form, and non-ECDSA
/// codecs have no scalar component
const fn low_s_bound(proof: Codec) -> Option<(&'static [u8], usize)> {
    match proof {
        Codec::Es256Msig => Some((&P256_HALF_ORDER, 32)),
        Codec::Es384Msig => Some((&P384_HALF_ORDER, 48)),
        Codec::Es521Msig => Some((&P521_HALF_ORDER, 66)),
        _ => None,
    }
}

/// the full curve order behind a low-`s` bound, by scalar byte width
///
/// `None` for any width the bounds table does not name, so a future width
/// added to `low_s_bound` without an order here fails closed in the
/// caller's named error instead of subtracting against a wrong order.
const fn order_of(scalar_len: usize) -> Option<&'static [u8]> {
    match scalar_len {
        32 => Some(&P256_ORDER),
        48 => Some(&P384_ORDER),
        66 => Some(&P521_ORDER),
        _ => None,
    }
}

/// reject a signature whose `s` component is not in the lower half of its
/// curve order
///
/// The signature data is the fixed-width `r || s` big-endian form the
/// signing stack emits. A signature shorter than `r || s` rejects before
/// the scalar split, and a high-`s` component rejects with the named
/// attribute error.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidAttribute`] on the proof-data
/// attribute for a short signature or an `s` component above
/// `floor(n/2)`, and the transparent multi-sig error when the statement
/// carries no signature data at all.
pub(crate) fn require_low_s(proof: Codec, ms: &Multisig) -> Result<(), Error> {
    let Some((half, scalar_len)) = low_s_bound(proof) else {
        return Ok(());
    };
    let sig_data = sig_data(ms)?;
    if sig_data.len() != 2 * scalar_len {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "signature data does not have the r||s length of the codec",
        )
        .into());
    }
    let s = &sig_data[scalar_len..];
    if s > half {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "signature s is not in the lower half of the curve order",
        )
        .into());
    }
    Ok(())
}

/// normalize an ECDSA signature of a bound codec into its low-`s` form
///
/// The prover side of [`require_low_s`]: when the `s` component of the
/// `r || s` signature data sits in the upper half of the curve order, it is
/// replaced in place with `s' = n - s`, the algebraically equivalent
/// component the low-`s` bound verifies. Codecs without a bound pass
/// through unchanged. secp256k1 signatures never need this: their stack
/// already emits the low-`s` form only.
///
/// # Errors
///
/// Reports the transparent multi-sig error when the signature carries no
/// signature data, [`MultiproofError::InvalidAttribute`] when the
/// signature data does not have exactly the `r || s` length of the codec,
/// and the same error for an `s` component at or above the curve order,
/// which no curve signature can carry.
pub(crate) fn normalize_low_s(proof: Codec, sig_data: &mut [u8]) -> Result<(), Error> {
    let Some((half, scalar_len)) = low_s_bound(proof) else {
        return Ok(());
    };
    if sig_data.len() != 2 * scalar_len {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "signature data does not have the r||s length of the codec",
        )
        .into());
    }
    let s = &mut sig_data[scalar_len..];
    if &*s > half {
        // a component at or above the curve order names no curve scalar: a
        // freshly signed component is always below it, so this is caller
        // misuse, not a form to normalize
        let Some(order) = order_of(scalar_len) else {
            return Err(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "the codec carries no curve order behind its low-s bound",
            )
            .into());
        };
        if &*s >= order {
            return Err(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "signature s is at or above the curve order",
            )
            .into());
        }
        let normalized = big_endian_sub(order, s);
        s.copy_from_slice(&normalized);
    }
    Ok(())
}

/// big-endian subtraction `minuend - subtrahend` over equal-length slices
///
/// Both slices must have the same length; the debug assertion enforces it
/// and both present callers enforce it before the call. The caller
/// subtracts a value strictly below the minuend, so the final borrow is
/// always zero.
fn big_endian_sub(minuend: &[u8], subtrahend: &[u8]) -> Vec<u8> {
    debug_assert_eq!(minuend.len(), subtrahend.len());
    let mut out = vec![0u8; minuend.len()];
    let mut borrow = 0u16;
    for i in (0..minuend.len()).rev() {
        let a = u16::from(minuend[i]);
        let b = u16::from(subtrahend[i]) + borrow;
        if a < b {
            out[i] = (a + 256 - b) as u8;
            borrow = 1;
        } else {
            out[i] = (a - b) as u8;
            borrow = 0;
        }
    }
    debug_assert_eq!(borrow, 0);
    out
}

/// the raw signature-data attribute of a decoded Multisig
///
/// # Errors
///
/// Reports the transparent multi-sig error when the signature carries no
/// signature-data attribute.
fn sig_data(ms: &Multisig) -> Result<Vec<u8>, Error> {
    MultisigViewBuilder::new(ms)
        .data()
        .build()?
        .sig_bytes()
        .map_err(Error::from)
}

/// the leaf index a stateful signature consumed
///
/// The XMSS codecs carry the consumed leaf index as their `sig-index`
/// attribute; the Lamport-Merkle codecs frame it as the second byte of the
/// signature-data form `[depth, index, ...]`.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidAttribute`] on the proof-data
/// attribute for a stateful signature without its index: an XMSS signature
/// without the index attribute, or a Merkle signature shorter than its
/// framed header.
fn stateful_leaf_index(codec: Codec, ms: &Multisig) -> Result<u64, Error> {
    if matches!(
        codec,
        Codec::XmssSha210256Msig | Codec::XmssSha216256Msig | Codec::XmssSha220256Msig
    ) {
        let index = ms.sig_index().ok_or(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "stateful signature without its leaf index",
        ))?;
        return Ok(u64::from(index));
    }
    let data = sig_data(ms)?;
    let Some(&index) = data.get(1) else {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "merkle signature is shorter than its framed header",
        )
        .into());
    };
    // byte 0 is the Merkle depth, byte 1 the consumed leaf index; the depth
    // agreements (wire form, key, depth attribute) are the cryptographic
    // verify's own cross-checks, which run after the guard books the index
    Ok(u64::from(index))
}

/// verify the signature-family proof of a statement
///
/// Runs the family rules in the order they bind: the payload decodes
/// completely and canonically re-encodes, the payload codec equals the
/// statement's proof-system codec, the statement's public key belongs to the
/// codec's signing algorithm, the low-`s` bound holds for the bound codecs,
/// and the signature verifies against the public key for the statement's
/// `sign-message` challenge. A stateful codec additionally consumes its
/// leaf through the guard: the guard check refuses without a guard before
/// any key parsing or cryptographic work, the record precedes the
/// cryptographic verify, and a failed verify rolls the unbacked entry back.
///
/// Statement validation already ran (a `Multiproof` a statement transcript
/// accepted is valid), so a missing proof-data or public-key attribute
/// reports [`MultiproofError::MissingAttribute`] through the same named
/// channel even though only containers assembled outside the statement
/// rules can reach it.
///
/// # Errors
///
/// Reports [`MultiproofError::UnsupportedProofCodec`] for a codec outside
/// the signature family (site-local and XEdDSA systems hold their own
/// callers), [`MultiproofError::CodecMismatch`] for a payload codec or key
/// algorithm the statement does not name, the named low-`s` and
/// canonicalization attribute errors, the stateful-guard errors, and the
/// transparent multi-key error of a failing signature.
pub(crate) fn verify(
    mp: &Multiproof,
    challenge: &[u8; 32],
    guard: Option<&mut SignStateGuard>,
) -> Result<(), Error> {
    let codec = mp.codec();
    if !is_signature_codec(codec) {
        return Err(MultiproofError::UnsupportedProofCodec(codec).into());
    }

    // the payload is a Multisig of the statement's own codec, decoded
    // completely and canonically re-encoded against the statement's bytes
    let proof_bytes = crate::views::attribute_bytes(mp, AttrId::ProofData)?;
    let (ms, rest) = Multisig::try_decode_from(proof_bytes)?;
    if !rest.is_empty() {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "trailing bytes after the proof signature object",
        )
        .into());
    }
    // the canonical re-encode rule: the decoded signature object must
    // re-encode to exactly the bytes the statement carries, which rejects
    // every non-canonical framing the decoder tolerates
    if Vec::from(ms.clone()) != *proof_bytes {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::ProofData,
            "the proof signature object does not canonically re-encode",
        )
        .into());
    }
    if ms.codec() != codec {
        return Err(MultiproofError::CodecMismatch {
            statement: codec,
            signature: ms.codec(),
        }
        .into());
    }

    // a stateful signature consumes a leaf, and only a guarded verifier may
    // back that consumption: the guard check fails closed before any key
    // parsing or cryptographic work, the record precedes the cryptographic
    // verify, and a failed verify rolls the unbacked entry back
    let guarded = if is_stateful_codec(codec) {
        let Some(guard) = guard else {
            return Err(MultiproofError::StatefulKeyUnguarded(codec).into());
        };
        Some(guard)
    } else {
        None
    };

    // the proof speaks for the public key the statement publishes, and the
    // public key's algorithm matches the proof codec's algorithm
    let key_bytes = crate::views::attribute_bytes(mp, AttrId::PublicKey)?;
    let public_key = Multikey::try_from(key_bytes)?;
    if !acceptable_key_codecs(codec).contains(&public_key.codec()) {
        return Err(MultiproofError::CodecMismatch {
            statement: codec,
            signature: public_key.codec(),
        }
        .into());
    }

    // the ECDSA codecs with a bound verify only the low-s form; secp256k1
    // emits its strict form from its signing stack and carries no
    // verifier-side bound here
    require_low_s(codec, &ms)?;

    if let Some(guard) = guarded {
        let index = stateful_leaf_index(codec, &ms)?;
        let key = MultikeyViewBuilder::new(&public_key)
            .data()
            .build()?
            .key_bytes()?
            .to_vec();
        guard.record(key.clone(), index)?;
        let result = crypto_verify(&public_key, &ms, challenge);
        if result.is_err() {
            guard.rollback(&key, index);
        }
        result
    } else {
        crypto_verify(&public_key, &ms, challenge)
    }
}

/// the cryptographic verify against the statement's public key
fn crypto_verify(public_key: &Multikey, ms: &Multisig, challenge: &[u8; 32]) -> Result<(), Error> {
    MultikeyViewBuilder::new(public_key)
        .verify()
        .build()?
        .verify(ms, Some(challenge))
        .map_err(Error::from)
}

/// the declared public key of an evidence statement
///
/// Returns the canonical [`Multikey`] wire bytes the statement declares in
/// its `public-key` attribute ([`AttrId::PublicKey`], id 0x04, documented
/// in `crate::attribute` as the canonical `Multikey` wire bytes of the
/// proven public key). The bytes are content-determined and arrive in
/// exactly one canonical form, which makes them the comparison value when
/// competing statements declare equal-class evidence: the winner rules
/// compare the declared keys byte for byte, and competitors whose equal
/// facts fall to the key rung separate on these bytes.
///
/// # Errors
///
/// Reports [`MultiproofError::MissingAttribute`] when the statement
/// carries no public-key attribute, and
/// [`MultiproofError::InvalidPublishedKey`] when the attribute bytes do
/// not decode as a `Multikey`.
pub fn declared_public_key(mp: &Multiproof) -> Result<Vec<u8>, MultiproofError> {
    let bytes = crate::views::attribute_bytes(mp, AttrId::PublicKey).map_err(|err| match err {
        // the shared attribute reader reports only the named sibling
        // above: a lookup in the attribute table raises no other error
        Error::Multiproof(err) => err,
        _ => MultiproofError::MissingAttribute(AttrId::PublicKey),
    })?;
    Multikey::try_from(bytes).map_err(|_| MultiproofError::InvalidPublishedKey)?;
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use multi_transcript::TranscriptMode;

    #[test]
    fn test_is_signature_codec() {
        assert!(is_signature_codec(Codec::MlDsa65Msig));
        assert!(is_signature_codec(Codec::Es256Msig));
        assert!(!is_signature_codec(Codec::Identity));
        assert!(
            !is_signature_codec(Codec::XeddsaMsig),
            "the XEdDSA family holds its own callers"
        );
    }

    #[test]
    fn test_is_stateful_codec() {
        assert!(is_stateful_codec(Codec::XmssSha210256Msig));
        assert!(is_stateful_codec(Codec::LamportMerkleSha3256Sig));
        assert!(!is_stateful_codec(Codec::MlDsa65Msig));
        assert!(!is_stateful_codec(Codec::Es256Msig));
    }

    #[test]
    fn test_acceptable_key_codecs_cover_the_signature_family() {
        // every PQ codec and every compat codec maps to its key codecs, and
        // codecs outside the family map to none
        for codec in allowlist::PQ_ONLY_SIGIL_CODECS {
            assert!(
                !acceptable_key_codecs(codec).is_empty(),
                "missing key codecs for {codec:?}"
            );
        }
        for codec in allowlist::COMPAT_SIG_CODECS {
            assert!(
                !acceptable_key_codecs(codec).is_empty(),
                "missing key codecs for {codec:?}"
            );
        }
        assert_eq!(acceptable_key_codecs(Codec::XeddsaMsig), []);
        assert_eq!(acceptable_key_codecs(Codec::Identity), []);
        assert_eq!(acceptable_key_codecs(Codec::X25519Pub), []);
    }

    #[test]
    fn test_acceptable_key_codecs_pairings() {
        assert_eq!(
            acceptable_key_codecs(Codec::MlDsa65Msig),
            [Codec::MlDsa65Pub]
        );
        assert_eq!(acceptable_key_codecs(Codec::Es256Msig), [Codec::P256Pub]);
        assert_eq!(acceptable_key_codecs(Codec::EddsaMsig), [Codec::Ed25519Pub]);
        assert_eq!(
            acceptable_key_codecs(Codec::Rs256Msig),
            [Codec::Rsa2048Pub, Codec::Rsa3072Pub, Codec::Rsa4096Pub,]
        );
    }

    #[test]
    fn test_require_low_s_bounds() {
        // s == floor(n/2) is low, s == floor(n/2) + 1 is high, per the
        // is_high semantics of the underlying stack
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&P256_HALF_ORDER);
        require_low_s(
            Codec::Es256Msig,
            &multisig_with_sig(Codec::Es256Msig, &data),
        )
        .unwrap();
        data[63] += 1;
        let err = require_low_s(
            Codec::Es256Msig,
            &multisig_with_sig(Codec::Es256Msig, &data),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "signature s is not in the lower half of the curve order"
            ))
        ));

        // the same bound at the P-384 and P-521 widths
        let mut data = [0u8; 96];
        data[48..].copy_from_slice(&P384_HALF_ORDER);
        require_low_s(
            Codec::Es384Msig,
            &multisig_with_sig(Codec::Es384Msig, &data),
        )
        .unwrap();
        data[95] += 1;
        assert!(
            matches!(
                require_low_s(
                    Codec::Es384Msig,
                    &multisig_with_sig(Codec::Es384Msig, &data)
                ),
                Err(Error::Multiproof(MultiproofError::InvalidAttribute(
                    AttrId::ProofData,
                    "signature s is not in the lower half of the curve order"
                )))
            ),
            "expected the named low-s rejection at the P-384 width"
        );

        let mut data = [0u8; 132];
        data[66..].copy_from_slice(&P521_HALF_ORDER);
        require_low_s(
            Codec::Es521Msig,
            &multisig_with_sig(Codec::Es521Msig, &data),
        )
        .unwrap();
        data[131] += 1;
        assert!(
            matches!(
                require_low_s(
                    Codec::Es521Msig,
                    &multisig_with_sig(Codec::Es521Msig, &data)
                ),
                Err(Error::Multiproof(MultiproofError::InvalidAttribute(
                    AttrId::ProofData,
                    "signature s is not in the lower half of the curve order"
                )))
            ),
            "expected the named low-s rejection at the P-521 width"
        );

        // Es256K carries no bound here: its signing stack emits the strict
        // low-s form already, so a maximal s component is not a
        // verification-policy error on this side
        let high = [0xffu8; 64];
        require_low_s(
            Codec::Es256KMsig,
            &multisig_with_sig(Codec::Es256KMsig, &high),
        )
        .unwrap();
    }

    #[test]
    fn test_require_low_s_form_lengths() {
        // data not exactly at the codec's r||s length rejects before the
        // bound comparison
        for len in [63usize, 65, 32, 0] {
            let short = multisig_with_sig(Codec::Es256Msig, &vec![0x01; len]);
            let err = require_low_s(Codec::Es256Msig, &short).unwrap_err();
            assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::ProofData, _))
            ));
        }
    }

    #[test]
    fn test_normalize_low_s_rounds() {
        // a low-s component passes through unchanged
        let mut data = [0x01u8; 64];
        normalize_low_s(Codec::Es256Msig, &mut data).unwrap();
        assert_eq!(data, [0x01u8; 64]);

        // a high-s component normalizes into a form the bound accepts; the
        // fixture component is the curve order minus one, the largest value
        // a curve signature can carry
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&P256_ORDER);
        data[63] -= 1;
        normalize_low_s(Codec::Es256Msig, &mut data).unwrap();
        // n - (n - 1) == 1: the normalized component is a single unit
        let mut unit = vec![0u8; 32];
        unit[31] = 1;
        assert_eq!(&data[32..], unit.as_slice());
        require_low_s(
            Codec::Es256Msig,
            &multisig_with_sig(Codec::Es256Msig, &data),
        )
        .unwrap();

        // normalization is idempotent
        let before = data;
        normalize_low_s(Codec::Es256Msig, &mut data).unwrap();
        assert_eq!(data, before);

        // a component at or above the curve order is caller misuse
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&P256_ORDER);
        let err = normalize_low_s(Codec::Es256Msig, &mut data).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(
                AttrId::ProofData,
                "signature s is at or above the curve order"
            ))
        ));

        // codecs without a bound pass through unchanged
        let mut unbound = [0xffu8; 64];
        normalize_low_s(Codec::Es256KMsig, &mut unbound).unwrap();
        assert_eq!(unbound, [0xffu8; 64]);
    }

    #[test]
    fn test_normalize_low_s_length_check() {
        let mut data = [0u8; 32];
        let err = normalize_low_s(Codec::Es256Msig, &mut data).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::ProofData, _))
        ));
    }

    #[test]
    fn test_big_endian_sub() {
        // n - n = 0
        assert_eq!(big_endian_sub(&P256_ORDER, &P256_ORDER), vec![0u8; 32]);
        // n - 1 decrements the last byte only
        let one = {
            let mut v = vec![0u8; 32];
            v[31] = 1;
            v
        };
        let mut expected = P256_ORDER;
        expected[31] -= 1;
        assert_eq!(big_endian_sub(&P256_ORDER, &one), expected.to_vec());
        // borrow propagation across the whole width: n - half == half + 1,
        // which holds because all three orders are odd
        for (order, half) in [
            (&P256_ORDER[..], &P256_HALF_ORDER[..]),
            (&P384_ORDER[..], &P384_HALF_ORDER[..]),
            (&P521_ORDER[..], &P521_HALF_ORDER[..]),
        ] {
            let mut half_plus_one = Vec::from(half);
            *half_plus_one.last_mut().unwrap() += 1;
            assert_eq!(
                big_endian_sub(order, half),
                half_plus_one,
                "n - floor(n/2) must equal floor(n/2) + 1 for odd n"
            );
        }
    }

    #[test]
    fn test_stateful_leaf_index() {
        // an XMSS multisig without its sig-index attribute reports the named
        // attribute error
        let ms = multi_sig::Builder::new(Codec::XmssSha210256Msig)
            .with_message_bytes(&[0u8; 32])
            .try_build()
            .unwrap();
        let err = stateful_leaf_index(Codec::XmssSha210256Msig, &ms).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::ProofData, _))
        ));

        // a Lamport-Merkle signature indexes from its framed header's second
        // byte: [depth, index, ...]
        let ms = multisig_with_sig(Codec::LamportMerkleBlake3256Sig, &[0x01, 0x03, 0xAA]);
        assert_eq!(
            stateful_leaf_index(Codec::LamportMerkleBlake3256Sig, &ms).unwrap(),
            3
        );
    }

    /// a Multisig of the requested codec with r||s signature data
    fn multisig_with_sig(codec: Codec, data: &[u8]) -> Multisig {
        let data = data.to_vec();
        multi_sig::Builder::new(codec)
            .with_message_bytes(&[0u8; 32])
            .with_signature_bytes(&data)
            .try_build()
            .expect("a multisig with signature data builds")
    }

    #[test]
    fn test_site_local_statement_rejects_at_family_dispatch() {
        // a site-local statement passes statement validation but holds its
        // own proof system: the signature entry point rejects its codec
        let mp = Builder::new(Codec::Identity)
            .with_proof_data(&[0x77u8; 16])
            .with_proof_role(crate::ROLE_SITE_LOCAL_BASE + 7)
            .with_role_name("site")
            .with_algorithm_name("site-alg")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let mut guard = crate::verifier::SignStateGuard::new();
        let err = verify(&mp, &[0u8; 32], Some(&mut guard)).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::UnsupportedProofCodec(Codec::Identity))
        ));
    }

    #[test]
    fn test_key_algorithm_mismatch_rejects_at_family_dispatch_pairing() {
        // an EddsaMsig statement whose published key is an ML-DSA key
        // rejects the algorithmic codec pairing: the statement validation
        // accepted key-algorithm == public-key codec, but the proof codec's
        // signing algorithm is Ed25519, which speaks for no ML-DSA key
        let key = multi_key::Builder::new(Codec::MlDsa65Pub)
            .with_key_bytes(&[0x05u8; 64])
            .try_build()
            .unwrap();
        let ms = multi_sig::Builder::new(Codec::EddsaMsig)
            .with_message_bytes(&[0u8; 32])
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        let mp = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&Vec::from(ms))
            .with_proof_role(0)
            .with_key_algorithm(Codec::MlDsa65Pub)
            .with_public_key(&Vec::from(key))
            .with_freshness(&[0u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let err = verify(&mp, &[0u8; 32], None).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::CodecMismatch {
                    statement: Codec::EddsaMsig,
                    signature: Codec::MlDsa65Pub,
                })
            ),
            "expected CodecMismatch, got {err:?}"
        );
    }

    /// the Ed25519 public key the declared-key tests publish
    fn declared_key() -> Multikey {
        multi_key::Builder::new(Codec::Ed25519Pub)
            .with_key_bytes(&[0x05u8; 32])
            .try_build()
            .unwrap()
    }

    /// an eddsa-msig-v1 statement that declares the given public key
    fn statement_declaring(key: Multikey) -> Multiproof {
        let ms = multisig_with_sig(Codec::EddsaMsig, &[0u8; 64]);
        Builder::new(Codec::EddsaMsig)
            .with_proof_data(&Vec::from(ms))
            .with_proof_role(0)
            .with_key_algorithm(key.codec())
            .with_public_key(&Vec::from(key))
            .with_freshness(&[0u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap()
    }

    #[test]
    fn test_declared_public_key_returns_the_declared_wire_bytes() {
        let key = declared_key();
        let expected = Vec::from(key.clone());
        let mp = statement_declaring(key);
        assert_eq!(declared_public_key(&mp).unwrap(), expected);
    }

    #[test]
    fn test_declared_public_key_reports_missing_attribute() {
        // a statement the statement rules accepted always publishes a key,
        // so the miss is reachable only through containers assembled
        // outside the statement rules; the reader names it like the other
        // attribute rules do
        let mp = statement_declaring(declared_key());
        let mut missing = mp.clone();
        missing.attributes.remove(&AttrId::PublicKey);
        let err = declared_public_key(&missing).unwrap_err();
        assert!(matches!(
            err,
            MultiproofError::MissingAttribute(AttrId::PublicKey)
        ));
    }

    #[test]
    fn test_declared_public_key_rejects_undecodable_key_bytes() {
        // an attribute table assembled outside the statement rules may
        // hold key bytes that decode as no Multikey; those bytes report
        // the invalid published-key error, not the transparent decode error
        let mp = statement_declaring(declared_key());
        let mut malformed = mp.clone();
        malformed.attributes.insert(AttrId::PublicKey, Vec::new());
        let err = declared_public_key(&malformed).unwrap_err();
        assert!(matches!(err, MultiproofError::InvalidPublishedKey));
    }
}
