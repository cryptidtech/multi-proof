// SPDX-License-Identifier: Apache-2.0

//! The XEdDSA proof family: the canonical Edwards lift of an X25519 key,
//! its point-validation rules, and the transcript specialization.
//!
//! An XEdDSA proof shows that the holder of an X25519 secret key published a
//! matching key. The proof payload is one `Multisig` of the `xeddsa-msig`
//! codec whose signature body is the 64-byte `R || s` Ed25519 form, signed
//! by the multi-key XEdDSA views over the 32-byte `sign-message` challenge
//! the statement transcript derives. The family adds no signing primitives:
//! it owns the lift, the point rules, and the transcript steps that bind
//! them.
//!
//! ## The canonical lift
//!
//! The verification point is the Edwards point the statement's Montgomery
//! `u` coordinate lifts to with the compressed encoding's sign-of-x bit
//! forced to zero, the deterministic canonical lift the XEdDSA
//! specification defines. There is no sign ambiguity: a signature verifies
//! only against that form.
//!
//! ## Point validation
//!
//! The verifier rejects, in this order:
//!
//! 1. a non-canonical `u` encoding (`u >= p`);
//! 2. a `u` that does not lift (the coordinate is on the twist, not on the
//!    curve);
//! 3. a small-order lifted point;
//! 4. a mixed-order lifted point, checked as `L * A_ed == identity`, where
//!    `L` is the prime subgroup order — a point with a torsion component
//!    fails the check while the pure-torsion points fail rule 3;
//! 5. a lift whose Montgomery round trip does not reproduce the encoded `u`.
//!
//! A validated lift recompresses to its sign-zero form, which is exactly the
//! bytes the verification equation consumes.
//!
//! ## Transcript specialization
//!
//! After the fourteen base statement steps, the family absorbs two further
//! labeled steps and derives the challenge:
//!
//! 1. `montgomery-public-key` — the statement's raw `u` coordinate bytes
//! 2. `edwards-public-key` — the compressed sign-zero lift of that `u`
//! 3. `sign-message` — the 32-byte signing challenge
//!
//! The verifier recomputes the lift itself from the statement's public key
//! before deriving the challenge, so the transcript binds both coordinate
//! forms of the verified point. Provers and verifiers replay one absorb
//! history over one transcript object through [`xeddsa::sign_message`]; no
//! prover-supplied challenge exists anywhere.
//!
//! ## Roles
//!
//! The family is key-publication only. The registered suite publishes an
//! X25519 key and names no authorization policy, so every authorization
//! consult rejects closed with [`MultiproofError::NonPqAuthorization`],
//! prover side and verifier side alike. The multi-key XEdDSA sign view keeps
//! its 32-byte-message restriction; transcript challenges are exactly that
//! size.

use crate::error::MultiproofError;
use crate::freshness::PositionContext;
use crate::prover::CreatedPop;
use crate::{AttrId, Builder, Error, Multiproof, ProofRole, transcript, views};
use curve25519_dalek::{edwards::EdwardsPoint, montgomery::MontgomeryPoint};
use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_sig::Multisig;
use multi_trait::TryDecodeFrom;
use multi_transcript::{Multitranscript, TranscriptMode};
use multi_util::CodecInfo as _;
use std::cmp::Ordering;

/// the label the family derives the signing challenge under, the same
/// protocol label the verifier derives over the same transcript object
const SIGN_MESSAGE_LABEL: &[u8] = b"sign-message";

/// the Montgomery prime `p = 2^255 - 19`, little-endian; a `u` coordinate at
/// or above this value is a non-canonical encoding the point rules reject
const MONTGOMERY_PRIME: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// whether the proof-system codec belongs to the XEdDSA family
#[must_use]
pub(crate) const fn is_xeddsa_codec(codec: Codec) -> bool {
    matches!(codec, Codec::XeddsaMsig)
}

/// the public-key codecs an XEdDSA proof speaks for: the X25519 public key
/// alone. Codecs outside the family map to an empty list, which rejects
/// them.
#[must_use]
pub(crate) const fn acceptable_key_codecs(proof: Codec) -> &'static [Codec] {
    match proof {
        Codec::XeddsaMsig => &[Codec::X25519Pub],
        _ => &[],
    }
}

/// whether a `u` encoding is non-canonical, as a little-endian comparison
/// against `p`
///
/// `u == p` is non-canonical too: the encoding range is half-open below the
/// prime.
fn is_non_canonical(u: &[u8; 32]) -> bool {
    for index in (0..32).rev() {
        match u[index].cmp(&MONTGOMERY_PRIME[index]) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
    }
    true
}

/// compute the canonical Edwards lift of a Montgomery `u` coordinate
///
/// The lift forces the compressed encoding's sign-of-x bit to zero, the
/// deterministic form the XEdDSA specification recovers. The result passes the full
/// point-validation matrix of the module documentation: a non-canonical `u`
/// encoding, a `u` off the curve, a small-order lift, a mixed-order lift,
/// and a lift that fails its Montgomery round trip each reject with the
/// named public-key attribute error.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidAttribute`] on the public-key
/// attribute for every rejection of the point-validation matrix, in the
/// order non-canonical, off-curve, small-order, mixed-order, round trip.
pub(crate) fn canonical_lift(u: &[u8; 32]) -> Result<EdwardsPoint, Error> {
    // the encoding must sit below the Montgomery prime before any field
    // arithmetic sees it
    if is_non_canonical(u) {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::PublicKey,
            "non-canonical X25519 public key encoding",
        )
        .into());
    }

    let montgomery_point = MontgomeryPoint(*u);
    // sign zero is the canonical lift: the compressed re-encoding of the
    // recovered point carries the sign bit cleared
    let Some(a_ed) = montgomery_point.to_edwards(0) else {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::PublicKey,
            "X25519 key is not on the curve",
        )
        .into());
    };

    // a pure-torsion point (identity, order 2, 4, or 8) cannot serve as a
    // proof key
    if a_ed.is_small_order() {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::PublicKey,
            "small-order X25519 public key",
        )
        .into());
    }

    // the mixed-order rule: the point must satisfy L * A_ed == identity, so
    // a curve point with a torsion component rejects
    if !a_ed.is_torsion_free() {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::PublicKey,
            "mixed-order X25519 public key",
        )
        .into());
    }

    // the round-trip guard against any encoding drift between the lift and
    // the encoded coordinate
    if a_ed.to_montgomery() != montgomery_point {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::PublicKey,
            "X25519 public key does not round-trip through the canonical lift",
        )
        .into());
    }

    Ok(a_ed)
}

/// the X25519 `u` coordinate bytes of a statement's public-key attribute
///
/// # Errors
///
/// Reports the transparent multi-key error when the attribute does not
/// decode as a `Multikey`, and [`MultiproofError::InvalidAttribute`] when
/// the key bytes are not 32.
fn montgomery_bytes(mp: &Multiproof) -> Result<[u8; 32], Error> {
    let key = Multikey::try_from(views::attribute_bytes(mp, AttrId::PublicKey)?)?;
    let bytes = MultikeyViewBuilder::new(&key).data().build()?.key_bytes()?;
    let u: Option<[u8; 32]> = bytes.as_slice().try_into().ok();
    let Some(u) = u else {
        return Err(MultiproofError::InvalidAttribute(
            AttrId::PublicKey,
            "not a 32-byte X25519 public key",
        )
        .into());
    };
    Ok(u)
}

/// the labels of the XEdDSA family's two transcript-specialization steps,
/// in absorb order
///
/// The steps ride directly behind the fourteen base steps of
/// [`crate::transcript::STEP_LABELS`]; no other label is absorbed between
/// them.
pub(crate) const SPECIALIZATION_LABELS: [&[u8]; 2] =
    [b"montgomery-public-key", b"edwards-public-key"];

/// the labeled absorb steps of the family's transcript specialization
///
/// Returns the `(label, data)` pairs [`absorb_specialization`] absorbs: the
/// Montgomery point bytes of the statement's public key and their canonical
/// Edwards lift, in that order. The pair list is what the host's
/// `evidence-step-values` operation reports behind the base steps for
/// XEdDSA-family statements.
///
/// # Errors
///
/// Reports the point-validation errors of [`canonical_lift`].
pub(crate) fn specialization_steps(
    mp: &Multiproof,
) -> Result<Vec<crate::transcript::StepBytes>, Error> {
    let u = montgomery_bytes(mp)?;
    let a_ed = canonical_lift(&u)?;
    Ok(vec![
        (SPECIALIZATION_LABELS[0], u.to_vec()),
        (
            SPECIALIZATION_LABELS[1],
            a_ed.compress().to_bytes().to_vec(),
        ),
    ])
}

/// absorb the family's transcript-specialization steps into a transcript
///
/// Absorbs `montgomery-public-key` and `edwards-public-key`, in that order,
/// over the lifted point of the statement's public key. Call it directly
/// after [`transcript::statement_transcript`]'s fourteen base steps and
/// before any challenge derivation. The lift runs under the full
/// point-validation matrix, so an invalid key rejects before the absorb
/// history grows.
///
/// # Errors
///
/// Reports the statement-rule errors of the base transcript constructor and
/// the point-validation errors of [`canonical_lift`].
pub(crate) fn absorb_specialization(
    transcript: &mut Multitranscript,
    mp: &Multiproof,
) -> Result<(), Error> {
    for (label, data) in specialization_steps(mp)? {
        transcript.append_label(label, &data);
    }
    Ok(())
}

/// derive the `sign-message` challenge of an XEdDSA statement
///
/// The challenge the prover signs and the verifier verifies: the base
/// statement transcript, the two family specializations, and the 32-byte
/// challenge squeeze. Prover and verifier call this one function, so both
/// sides replay one absorb history over one transcript object. The proof
/// payload never enters the history — the transcript binds the proof-free
/// statement — so a placeholder statement and the final statement derive
/// one identical challenge.
///
/// # Errors
///
/// Reports [`MultiproofError::UnsupportedProofCodec`] for a statement whose
/// proof-system codec is not `xeddsa-msig`, the statement-rule errors of the
/// base transcript constructor, the point-validation errors of the lift, and
/// the transparent multitranscript error of a failed squeeze.
///
/// # Examples
///
/// ```
/// use multi_cid::Cid;
/// use multi_codec::Codec;
/// use multi_key::Builder as MultikeyBuilder;
/// use multi_proof::freshness::PositionContext;
/// use multi_trait::Null;
/// use multi_proof::{Builder, create_key_publication_pop, verify_key_publication_pop, xeddsa};
///
/// let secret = MultikeyBuilder::new(Codec::X25519Priv)
///     .with_key_bytes(&[0x42u8; 32])
///     .try_build()
///     .unwrap();
/// let position = PositionContext {
///     log_genesis_cid: Cid::null(),
///     prev_cid: Cid::null(),
///     seqno: 42,
///     lipmaa_cid: Cid::null(),
///     entry_version: 1,
///     protocol_version: 1,
///     subject: b"example-subject".to_vec(),
///     log_vlad: b"example-log-vlad".to_vec(),
///     update_content: b"example-proposal-content".to_vec(),
/// };
/// let pop = create_key_publication_pop(&secret, "xeddsa-x25519-v1", b"example-context", &position)
///     .unwrap();
///
/// // the statement's own challenge is the one the prover signed
/// let challenge = xeddsa::sign_message(&pop.proof).unwrap();
/// assert_eq!(challenge.len(), 32);
/// verify_key_publication_pop(&pop.proof, &position, None).unwrap();
/// ```
pub fn sign_message(mp: &Multiproof) -> Result<[u8; 32], Error> {
    if !is_xeddsa_codec(mp.codec()) {
        return Err(MultiproofError::UnsupportedProofCodec(mp.codec()).into());
    }
    let mut transcript = transcript::statement_transcript(mp)?;
    absorb_specialization(&mut transcript, mp)?;
    let mut challenge = [0u8; 32];
    transcript.challenge_bytes(SIGN_MESSAGE_LABEL, &mut challenge)?;
    Ok(challenge)
}

/// verify the XEdDSA-family proof of a statement
///
/// Runs the family rules in the order they bind: the payload decodes
/// completely and canonically re-encodes, the payload codec equals the
/// statement's proof-system codec, the statement's public key belongs to the
/// family's key algorithm, the lift passes the point-validation matrix, and
/// the signature verifies strictly against the lifted point for the
/// statement's `sign-message` challenge. The strict verification, including
/// the non-canonical signature-component rejections, comes from the
/// multi-key verification view this family delegates to.
///
/// Statement validation already ran (a `Multiproof` a statement transcript
/// accepted is valid), so a missing attribute reports
/// [`MultiproofError::MissingAttribute`] through the same named channel even
/// though only containers assembled outside the statement rules can reach
/// it.
///
/// # Errors
///
/// Reports [`MultiproofError::UnsupportedProofCodec`] for a codec outside
/// the family (the signature family holds its own callers),
/// [`MultiproofError::CodecMismatch`] for a payload codec or key algorithm
/// the statement does not name, the point-validation attribute errors, and
/// the transparent multi-key error of a failing signature.
pub(crate) fn verify(mp: &Multiproof, challenge: &[u8; 32]) -> Result<(), Error> {
    let codec = mp.codec();
    if !is_xeddsa_codec(codec) {
        return Err(MultiproofError::UnsupportedProofCodec(codec).into());
    }

    // the payload is a xeddsa-msig Multisig, decoded completely and
    // canonically re-encoded against the statement's bytes
    let proof_bytes = views::attribute_bytes(mp, AttrId::ProofData)?;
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

    // the proof speaks for the X25519 public key the statement publishes
    let key = Multikey::try_from(views::attribute_bytes(mp, AttrId::PublicKey)?)?;
    if !acceptable_key_codecs(codec).contains(&key.codec()) {
        return Err(MultiproofError::CodecMismatch {
            statement: codec,
            signature: key.codec(),
        }
        .into());
    }

    // the point-validation matrix binds the lift before the signature rule
    // consults it, and the signature verifies strictly against the lifted
    // point for the derived challenge
    let u = montgomery_bytes(mp)?;
    let _ = canonical_lift(&u)?;
    MultikeyViewBuilder::new(&key)
        .verify()
        .build()?
        .verify(&ms, Some(challenge))
        .map_err(Error::from)
}

/// create a statement's XEdDSA proof-of-possession
///
/// The X25519 form of the statement prover: the secret key derives its
/// public key, the placeholder statement derives the family challenge, and
/// the multi-key XEdDSA sign view signs the 32-byte challenge into the
/// 64-byte `R || s` body of a `xeddsa-msig` Multisig. The final statement
/// rebuilds around the signature and re-runs full statement validation, so
/// a constructed proof is valid by construction before any caller sees it.
///
/// The family is key-publication only: an authorization-role call rejects
/// closed with [`MultiproofError::NonPqAuthorization`], matching the
/// verifier's authorization consult. The sign view draws fresh nonce
/// randomness per run, so the signature is not deterministic; the challenge
/// is, because the transcript binds the proof-free statement.
///
/// # Errors
///
/// Reports [`MultiproofError::NonPqAuthorization`] for the authorization
/// role, [`MultiproofError::CodecMismatch`] when the secret key does not
/// derive an X25519 public key, the statement errors of the builds, the
/// transparent multi-key errors of key derivation and signing, and the
/// point-validation errors the challenge derivation runs.
pub(crate) fn create_pop(
    secret_key: &Multikey,
    suite: &str,
    context: Option<&[u8]>,
    position: &PositionContext,
) -> Result<CreatedPop, Error> {
    // the role follows the shape of the call, as the signature prover does;
    // the authorization role rejects closed at the family
    let (role, statement) = match context {
        Some(context) => (ProofRole::KeyPublication, Some(context)),
        None => {
            return Err(MultiproofError::NonPqAuthorization(Codec::XeddsaMsig).into());
        }
    };

    // the statement speaks for the X25519 public key the secret key derives
    let public_key = MultikeyViewBuilder::new(secret_key)
        .conv()
        .build()?
        .to_public_key()?;
    let key_codec = public_key.codec();
    if !acceptable_key_codecs(Codec::XeddsaMsig).contains(&key_codec) {
        return Err(MultiproofError::CodecMismatch {
            statement: Codec::XeddsaMsig,
            signature: key_codec,
        }
        .into());
    }

    // the statement binds the position: the freshness digest the position
    // derives and the subject the position carries
    let freshness = position.derive_freshness()?;

    // the placeholder form: every attribute of the final statement with a
    // one-byte proof payload standing in for the signature
    let mut builder = Builder::new(Codec::XeddsaMsig)
        .with_proof_data(&[0u8; 1])
        .with_proof_role(role.id())
        .with_key_algorithm(key_codec)
        .with_public_key(&Vec::from(public_key.clone()))
        .with_subject(&position.subject)
        .with_freshness(&freshness)
        .with_scheme_suite(suite)
        .with_transcript_mode(TranscriptMode::ACTIVE);
    builder = match statement {
        // the key-publication role publishes in an application context
        Some(context) => builder.with_context(context),
        None => builder.with_key_purpose(0),
    };
    let placeholder = builder.try_build()?;

    // the signing challenge of the proof-free statement with the family's
    // key-point steps
    let challenge = sign_message(&placeholder)?;

    // the stateless XEdDSA signature of the challenge
    let signed = MultikeyViewBuilder::new(secret_key)
        .sign()
        .build()?
        .sign(&challenge, false, None)?;

    // the final statement carries the real signature and re-runs the full
    // statement validation
    let mut builder = Builder::new(Codec::XeddsaMsig)
        .with_proof_data(&Vec::from(signed))
        .with_proof_role(role.id())
        .with_key_algorithm(key_codec)
        .with_public_key(&Vec::from(public_key))
        .with_subject(&position.subject)
        .with_freshness(&freshness)
        .with_scheme_suite(suite)
        .with_transcript_mode(TranscriptMode::ACTIVE);
    builder = match statement {
        Some(context) => builder.with_context(context),
        None => builder.with_key_purpose(0),
    };
    Ok(CreatedPop {
        proof: builder.try_build()?,
        advanced_key: None,
    })
}

/// a small-order representative of the twist that multi-key's own
/// small-order table carries: the encoding is canonical, so the lift's
/// rejection surfaces at the on-curve step, not the encoding step
#[cfg(test)]
const ORDER_8_U: [u8; 32] = [
    0xe0, 0xeb, 0x7a, 0x7c, 0x28, 0xb3, 0x51, 0xfd, 0x59, 0x9c, 0xae, 0xc3, 0x3f, 0x6d, 0x8a, 0x58,
    0x24, 0x14, 0x0d, 0x0c, 0x7c, 0x2a, 0x36, 0xb5, 0x0f, 0x3e, 0x0d, 0x6f, 0x5d, 0x03, 0x2b, 0x02,
];

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants;
    use multi_cid::Cid;
    use multi_trait::Null as _;

    #[test]
    fn test_is_xeddsa_codec() {
        assert!(is_xeddsa_codec(Codec::XeddsaMsig));
        assert!(!is_xeddsa_codec(Codec::Identity));
        assert!(!is_xeddsa_codec(Codec::EddsaMsig));
    }

    #[test]
    fn test_acceptable_key_codecs() {
        assert_eq!(acceptable_key_codecs(Codec::XeddsaMsig), [Codec::X25519Pub]);
        assert_eq!(acceptable_key_codecs(Codec::Identity), []);
        assert_eq!(acceptable_key_codecs(Codec::Ed25519Pub), []);
    }

    #[test]
    fn test_is_non_canonical_boundaries() {
        // a value below p is canonical
        let mut below = MONTGOMERY_PRIME;
        below[0] -= 1;
        assert!(!is_non_canonical(&below));
        // p itself is non-canonical
        assert!(is_non_canonical(&MONTGOMERY_PRIME));
        // p plus a small step is non-canonical
        let mut above = MONTGOMERY_PRIME;
        above[0] += 6;
        assert!(is_non_canonical(&above));
        // a value with the top bit set is above p and non-canonical
        let mut top = [0u8; 32];
        top[31] = 0x80;
        assert!(is_non_canonical(&top));
    }

    #[test]
    fn test_lift_accepts_and_round_trips() {
        // the ladder output of a fixed seed lifts cleanly, carries a clear
        // sign bit, and round trips to its Montgomery form
        let u: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let a_ed = canonical_lift(&u).unwrap();
        assert_eq!(a_ed.compress().as_bytes()[31] >> 7, 0);
        assert_eq!(a_ed.to_montgomery().as_bytes(), &u);
        // the lift is a pure function
        let again = canonical_lift(&u).unwrap();
        assert_eq!(a_ed, again);
    }

    #[test]
    fn test_lift_rejects_non_canonical_u() {
        // p itself and p + 6 reject before any point arithmetic runs
        let mut above = MONTGOMERY_PRIME;
        above[0] += 6;
        for u in [MONTGOMERY_PRIME, above] {
            let err = canonical_lift(&u).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::InvalidAttribute(
                        AttrId::PublicKey,
                        "non-canonical X25519 public key encoding"
                    ))
                ),
                "expected the non-canonical rejection, got {err:?}"
            );
        }
    }

    #[test]
    fn test_lift_rejects_small_order() {
        // u = 0 lifts to the order-2 point and u = 1 to an order-4 point:
        // the two on-curve small-order u coordinates both reject with the
        // named error
        let mut one = [0u8; 32];
        one[0] = 1;
        for u in [[0u8; 32], one] {
            let err = canonical_lift(&u).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::InvalidAttribute(
                        AttrId::PublicKey,
                        "small-order X25519 public key"
                    ))
                ),
                "expected the small-order rejection, got {err:?}"
            );
        }
    }

    #[test]
    fn test_lift_rejects_off_curve() {
        // the small-order representatives of the twist and a twist
        // coordinate near p carry canonical encodings but do not lift: the
        // rejection surfaces at the on-curve step
        let mut below = MONTGOMERY_PRIME;
        below[0] -= 1;
        for u in [ORDER_8_U, below] {
            let err = canonical_lift(&u).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::InvalidAttribute(
                        AttrId::PublicKey,
                        "X25519 key is not on the curve"
                    ))
                ),
                "expected the off-curve rejection, got {err:?}"
            );
        }
    }

    #[test]
    fn test_lift_rejects_mixed_order() {
        // a prime-order point plus a torsion point is a curve point outside
        // the prime-order subgroup: canonical, not small order, and caught
        // by the L * A_ed == identity rule
        let base = EdwardsPoint::mul_base(&curve25519_dalek::scalar::Scalar::ONE);
        let mixed = base + constants::EIGHT_TORSION[2];
        let u = mixed.to_montgomery().to_bytes();
        assert!(!is_non_canonical(&u));
        let err = canonical_lift(&u).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::InvalidAttribute(
                    AttrId::PublicKey,
                    "mixed-order X25519 public key"
                ))
            ),
            "expected the mixed-order rejection, got {err:?}"
        );
    }

    #[test]
    fn test_sign_message_rejects_non_family_codecs() {
        let key = multi_key::Builder::new(Codec::Ed25519Pub)
            .with_key_bytes(&[0x11u8; 32])
            .try_build()
            .unwrap();
        let mp = Builder::new(Codec::EddsaMsig)
            .with_comment("unit statement")
            .with_proof_data(&[0x42u8; 32])
            .with_proof_role(0)
            .with_key_algorithm(Codec::Ed25519Pub)
            .with_public_key(&Vec::from(key))
            .with_freshness(&[0u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let err = sign_message(&mp).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::UnsupportedProofCodec(Codec::EddsaMsig))
        ));
    }

    #[test]
    fn test_specialization_steps_pair_with_the_absorb() {
        // the (label, data) pairs of the family specialization replay into
        // the identical transcript state absorb_specialization builds
        let secret = multi_key::Builder::new(Codec::X25519Priv)
            .with_key_bytes(&[0x42u8; 32])
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let position = PositionContext {
            log_genesis_cid: Cid::null(),
            prev_cid: Cid::null(),
            seqno: 9,
            lipmaa_cid: Cid::null(),
            entry_version: 1,
            protocol_version: 1,
            subject: b"spec-steps-subject".to_vec(),
            log_vlad: b"spec-steps log vlad".to_vec(),
            update_content: b"spec-steps proposal content".to_vec(),
        };
        let mp = Builder::new(Codec::XeddsaMsig)
            .with_proof_data(&[0u8; 1])
            .with_proof_role(1)
            .with_key_algorithm(public.codec())
            .with_public_key(&Vec::from(public))
            .with_context(b"unit-context")
            .with_subject(&position.subject)
            .with_freshness(&position.derive_freshness().unwrap())
            .with_scheme_suite("xeddsa-x25519-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        let steps = specialization_steps(&mp).unwrap();
        assert_eq!(steps.len(), SPECIALIZATION_LABELS.len());
        for (step, label) in steps.iter().zip(SPECIALIZATION_LABELS.iter()) {
            assert_eq!(step.0, *label);
        }

        let mut direct = Multitranscript::new(b"wacc-pop");
        crate::transcript::absorb(&mp, &mut direct);
        absorb_specialization(&mut direct, &mp).unwrap();
        let mut replay = Multitranscript::new(b"wacc-pop");
        crate::transcript::absorb(&mp, &mut replay);
        for (label, data) in &steps {
            replay.append_label(label, data);
        }
        let mut cd = [0u8; 32];
        let mut cr = [0u8; 32];
        direct.challenge_bytes(b"pin", &mut cd).unwrap();
        replay.challenge_bytes(b"pin", &mut cr).unwrap();
        assert_eq!(cd, cr);
    }

    #[test]
    fn test_sign_message_is_deterministic() {
        // two derivations over the same statement produce one challenge
        let secret = multi_key::Builder::new(Codec::X25519Priv)
            .with_key_bytes(&[0x42u8; 32])
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let position = PositionContext {
            log_genesis_cid: Cid::null(),
            prev_cid: Cid::null(),
            seqno: 7,
            lipmaa_cid: Cid::null(),
            entry_version: 1,
            protocol_version: 1,
            subject: b"determinism-subject".to_vec(),
            log_vlad: b"determinism log vlad".to_vec(),
            update_content: b"determinism proposal content".to_vec(),
        };
        let mp = Builder::new(Codec::XeddsaMsig)
            .with_proof_data(&[0u8; 1])
            .with_proof_role(1)
            .with_key_algorithm(public.codec())
            .with_public_key(&Vec::from(public))
            .with_context(b"unit-context")
            .with_subject(&position.subject)
            .with_freshness(&position.derive_freshness().unwrap())
            .with_scheme_suite("xeddsa-x25519-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        let a = sign_message(&mp).unwrap();
        let b = sign_message(&mp).unwrap();
        assert_eq!(a, b);
    }

    proptest::proptest! {
        /// the lift is a pure function on published coordinates: the ladder
        /// output of a random scalar lifts deterministically, carries a
        /// clear sign bit, and the Montgomery round trip reproduces the
        /// encoded coordinate
        #[test]
        fn test_lift_properties_on_ladder_output(
            seed in proptest::prelude::any::<[u8; 32]>(),
        ) {
            // a random scalar generates the canonical, on-curve,
            // torsion-free coordinate the family verifies; the zero scalar
            // maps to the small-order identity, which the lift rejects, so
            // the test filters it
            let k = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(seed);
            let u = EdwardsPoint::mul_base(&k).to_montgomery().to_bytes();
            let Ok(a_ed) = canonical_lift(&u) else {
                proptest::prelude::prop_assume!(false);
                return Ok(());
            };
            let again = canonical_lift(&u).unwrap();
            proptest::prelude::prop_assert_eq!(a_ed, again);
            proptest::prelude::prop_assert_eq!(a_ed.compress().as_bytes()[31] >> 7, 0);
            proptest::prelude::prop_assert_eq!(*a_ed.to_montgomery().as_bytes(), u);
        }
    }
}
