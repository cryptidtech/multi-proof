// SPDX-License-Identifier: Apache-2.0

//! The statement protocol's proof-of-possession prover.
//!
//! Two entry points create the statement protocol's roles.
//! [`create_key_publication_pop`] builds a key-publication statement for a
//! secret key at a caller-supplied position, and
//! [`create_authorization_pop`] builds an authorization statement. Both
//! share one flow:
//!
//! 1. the scheme suite resolves through the registry to an active suite,
//!    and an unknown or gate-pending suite fails closed before any proof
//!    work;
//! 2. the authorization role additionally consults the build's codec
//!    allowlist, so the prover never emits a statement this build cannot
//!    verify;
//! 3. the statement derives the `sign-message` challenge from a placeholder
//!    form whose proof payload is a one-byte placeholder, which is sound
//!    because the transcript binds the proof-free statement: the proof
//!    payload never enters an absorb history, so the placeholder and the
//!    final statement derive one identical challenge;
//! 4. the secret key signs that challenge, a stateful codec signs through
//!    `multi_key::SignView::sign_advance` and returns the advanced key in
//!    `CreatedPop::advanced_key` for the caller to persist;
//! 5. ECDSA signatures of the Es256, Es384, and Es521 codecs normalize to
//!    the low-`s` form the verifier enforces (`s' = n - s`);
//! 6. the final statement rebuilds around the real signature and re-runs
//!    full statement validation, so a constructed proof is valid by
//!    construction before any caller sees it.
//!
//! The returned statement verifies with the matching entry point of
//! [`crate::verifier`] when the caller supplies the same position context.

use crate::error::MultiproofError;
use crate::freshness::PositionContext;
use crate::{
    Builder, Error, Multiproof, ProofRole, allowlist, registry, signature, transcript, xeddsa,
};
use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_sig::Multisig;
use multi_transcript::TranscriptMode;
use multi_util::CodecInfo;

/// the label the prover derives the signing challenge under, the same
/// protocol label the verifier derives over the same transcript object
const SIGN_MESSAGE_LABEL: &[u8] = b"sign-message";

/// the result of a prover run
///
/// The `proof` verifies against the position the caller supplied, and
/// `advanced_key` carries the successor state of a stateful signing key: a
/// caller that discards it loses the consumed leaf and every later leaf of
/// the tree. A stateless codec returns `None`.
#[derive(Debug, Clone)]
pub struct CreatedPop {
    /// the built statement, valid by construction
    pub proof: Multiproof,
    /// the advanced secret key of a stateful signature, or `None` for the
    /// stateless codecs
    pub advanced_key: Option<Multikey>,
}

/// create a statement's key-publication proof-of-possession
///
/// The entry point for a published key's publication entry. The signature
/// codec comes from the scheme suite, the public key derives from the
/// secret key, and the statement binds the position's freshness digest and
/// subject. A stateful signing key consumes one leaf: the return value
/// carries the advanced key, which the caller must persist before the next
/// signature of the same key.
///
/// # Errors
///
/// Reports the registry's fail-closed error for an unknown or gate-pending
/// scheme suite, [`MultiproofError::UnsupportedProofCodec`] for a suite
/// whose proof system is not the signature family, the transparent
/// multi-key errors of key derivation and signing, and every statement
/// error of the final build.
pub fn create_key_publication_pop(
    secret_key: &Multikey,
    suite: &str,
    context: &[u8],
    position: &PositionContext,
) -> Result<CreatedPop, Error> {
    create_pop(secret_key, suite, position, Some(context))
}

/// create a statement's authorization proof-of-possession
///
/// The entry point for a key's authorization entry. The authorization role
/// consults the build's allowlist before any signature work: a
/// post-quantum signing codec authorizes in every build, and the six
/// classic codecs only under the `compat` feature, so a codec the build has
/// not authorized fails closed instead of producing an unverifiable
/// statement.
///
/// # Errors
///
/// Reports [`MultiproofError::NonPqAuthorization`] for a codec the build
/// does not authorize, the registry's fail-closed error for an unknown or
/// gate-pending scheme suite, and the same errors as
/// [`create_key_publication_pop`] otherwise.
pub fn create_authorization_pop(
    secret_key: &Multikey,
    suite: &str,
    position: &PositionContext,
) -> Result<CreatedPop, Error> {
    create_pop(secret_key, suite, position, None)
}

/// the shared prover flow of the two entry points
///
/// The rules run in the order they bind: the registry resolution first,
/// then the authorization allowlist, then key derivation and the codec
/// pairing, then the freshness derivation, and the signature last.
fn create_pop(
    secret_key: &Multikey,
    suite: &str,
    position: &PositionContext,
    context: Option<&[u8]>,
) -> Result<CreatedPop, Error> {
    // the role follows the shape of the call: a context argument marks a
    // key-publication statement, its absence an authorization statement
    let (role, statement) = match context {
        Some(context) => (ProofRole::KeyPublication, Some(context)),
        None => (ProofRole::Authorization, None),
    };

    // resolve the suite through the registry: an unknown or gate-pending
    // suite fails closed before any signature work
    let row = registry::suite_for_name(suite)
        .ok_or_else(|| MultiproofError::UnsupportedSuite(suite.to_string()))?;
    if matches!(row.status, registry::SuiteStatus::GatePending) {
        return Err(MultiproofError::UnsupportedSuite(suite.to_string()).into());
    }
    let proof_codec = row
        .proof_codec
        .ok_or_else(|| MultiproofError::UnsupportedSuite(suite.to_string()))?;

    // the authorization role consults the build's allowlist before any
    // family work starts, so the prover never emits a statement this build
    // cannot verify
    if role == ProofRole::Authorization {
        allowlist::authorize_authorization_role(proof_codec)?;
    }

    // each family owns the codecs it signs for: the XEdDSA suite holds its
    // own prover, the rest belong to the signature family
    if xeddsa::is_xeddsa_codec(proof_codec) {
        return xeddsa::create_pop(secret_key, suite, context, position);
    }
    if !signature::is_signature_codec(proof_codec) {
        return Err(MultiproofError::UnsupportedProofCodec(proof_codec).into());
    }

    // the statement speaks for the public key the secret key derives, and
    // the proof codec must sign for that key's algorithm: a mismatch here
    // fails at the prover with the family's own named error instead of
    // producing a statement no verifier accepts
    let public_key = MultikeyViewBuilder::new(secret_key)
        .conv()
        .build()?
        .to_public_key()?;
    let key_codec = public_key.codec();
    if !signature::acceptable_key_codecs(proof_codec).contains(&key_codec) {
        return Err(MultiproofError::CodecMismatch {
            statement: proof_codec,
            signature: key_codec,
        }
        .into());
    }

    // the statement binds the position: the freshness digest the position
    // derives and the subject the position carries
    let freshness = position.derive_freshness()?;

    // the placeholder form: every attribute of the final statement with a
    // one-byte proof payload standing in for the signature. The transcript
    // binds the proof-free statement, so the placeholder and the final
    // statement derive one identical challenge.
    let mut builder = Builder::new(proof_codec)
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
        // the authorization role names the purpose the key proves: signing
        None => builder.with_key_purpose(0),
    };
    let placeholder = builder.try_build()?;

    // the signing challenge of the proof-free statement
    let mut ts = transcript::statement_transcript(&placeholder)?;
    let mut challenge = [0u8; 32];
    ts.challenge_bytes(SIGN_MESSAGE_LABEL, &mut challenge)?;

    // a stateful signing key consumes a leaf; the advanced state returns to
    // the caller, who must persist it
    let signing_key = MultikeyViewBuilder::new(secret_key).sign().build()?;
    let (mut signed, advanced_key) = if signature::is_stateful_codec(proof_codec) {
        let (signed, advanced) = signing_key.sign_advance(&challenge, false, None)?;
        (signed, Some(advanced))
    } else {
        (signing_key.sign(&challenge, false, None)?, None)
    };

    // the ECDSA codecs with a bound emit the low-s form the verifier
    // enforces: an s component high in the curve order replaces in place
    // with its algebraically equivalent complement s' = n - s
    normalize_into_signature(&mut signed, proof_codec)?;

    // the final statement carries the real signature and re-runs the full
    // statement validation
    let mut builder = Builder::new(proof_codec)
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
        advanced_key,
    })
}

/// normalize a signed Multisig's ECDSA s component into the low-s form, in
/// place on its signature-data attribute
///
/// Only the Es256, Es384, and Es521 codecs carry a bound; the signature
/// data of every other codec passes through unchanged, and the rest of the
/// signature object keeps its attribute set, so the object still
/// canonically re-encodes.
///
/// # Errors
///
/// Reports the transparent multi-sig error when the signature carries no
/// signature-data attribute, and the same attribute errors the in-crate
/// low-s normalization reports otherwise.
fn normalize_into_signature(signed: &mut Multisig, proof_codec: Codec) -> Result<(), Error> {
    use multi_sig::ViewBuilder as MultisigViewBuilder;
    let mut data = MultisigViewBuilder::new(signed)
        .data()
        .build()?
        .sig_bytes()?;
    signature::normalize_low_s(proof_codec, &mut data)?;
    signed.attributes.insert(multi_sig::AttrId::SigData, data);
    Ok(())
}
