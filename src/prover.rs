// SPDX-License-Identifier: Apache-2.0

//! The statement protocol's proof-of-possession prover.
//!
//! Three entry points create statements. [`create_key_publication_pop`]
//! builds a key-publication statement for a secret key at a
//! caller-supplied position and [`create_authorization_pop`] builds an
//! authorization statement; both share one flow. [`create_site_local_pop`]
//! builds a statement for a proof system the crate does not implement
//! itself: the caller supplies the statement inputs through
//! [`SiteLocalInputs`], and a caller factory stands in for the
//! proof-system view that produces the proof payload from the statement
//! and the challenge.
//!
//! 1. the scheme suite resolves through the registry to an active suite,
//!    and an unknown or gate-pending suite fails closed before any proof
//!    work;
//! 2. each statement purpose also consults the build's codec allowlist —
//!    the key-publication purpose through the publication gate and the
//!    log-event-authorization purpose through the authorization gate — so
//!    the prover never emits a statement this build cannot verify;
//! 3. the statement derives the `sign-message` challenge from a placeholder
//!    form whose family payload is a one-byte placeholder, which is sound
//!    because the transcript binds the proof-free statement: the family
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
//! A site-local statement verifies through its own proof system instead:
//! every built-in verifier rejects the identity codec closed, and a
//! site-local system dispatches through the caller's registered
//! local-codec views, as every site-local system of the `multi-key`
//! family does.

use crate::error::MultiproofError;
use crate::freshness::PositionContext;
use crate::role::{Family, Purpose, Role};
use crate::{Builder, Error, Multiproof, allowlist, registry, signature, transcript, xeddsa};
use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_sig::Multisig;
use multi_sponge::SpongeMode;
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
/// subject. The proof-system codec must be authorized for publication in
/// this build: the XEdDSA codec and the post-quantum codecs in every
/// build, the six classic codecs only under the `compat` feature. A
/// stateful signing key consumes one leaf: the return value carries the
/// advanced key, which the caller must persist before the next signature
/// of the same key.
///
/// # Errors
///
/// Reports the registry's fail-closed error for an unknown or gate-pending
/// scheme suite, [`MultiproofError::NonPqKeyPublication`] for a proof codec
/// the build does not authorize for publication,
/// [`MultiproofError::UnsupportedProofCodec`] for a suite whose proof
/// system is not the signature family, the transparent multi-key errors of
/// key derivation and signing, and every statement error of the final
/// build.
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
/// The entry point for a key's authorization entry. The
/// log-event-authorization purpose consults the build's allowlist before
/// any signature work: a post-quantum signing codec authorizes in every
/// build, and the six classic codecs only under the `compat` feature, so a
/// codec the build has not authorized fails closed instead of producing an
/// unverifiable statement.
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

/// the statement inputs of a site-local proof-of-possession
///
/// A site-local proof system names itself through the identity codec and
/// the algorithm-name attribute instead of a registered scheme suite, so
/// [`create_site_local_pop`] takes its statement facts from this struct.
/// The `family` and `purpose` fields carry the site-local ids the
/// statement's header dispatches on, and the remaining fields mirror the
/// builder setters; the statement rules decide which value requires which
/// field, and an incomplete input reports the named statement error at
/// build.
#[derive(Debug, Clone)]
pub struct SiteLocalInputs<'a> {
    /// the site-local family the statement's header carries
    pub family: Family,
    /// the purpose the statement's header carries
    pub purpose: Purpose,
    /// the role-name attribute a site-local family requires
    pub role_name: Option<&'a str>,
    /// the container comment
    pub comment: Option<&'a str>,
    /// the key codec of the proven public key
    pub key_algorithm: Option<Codec>,
    /// the canonical `Multikey` wire bytes of the proven public key
    pub public_key: Option<&'a [u8]>,
    /// the identity bytes the statement speaks for
    pub subject: Option<&'a [u8]>,
    /// the purpose of the proven key: 0 signing, 1 dh, 2 kem, 3 encryption
    pub key_purpose: Option<u8>,
    /// the application context, e.g. a publication path
    pub context: Option<&'a [u8]>,
    /// the position-derived freshness digest the statement binds
    pub freshness: Option<[u8; 32]>,
    /// the site-local proof-system name the algorithm-name attribute carries
    pub algorithm_name: &'a str,
}

/// create a statement's site-local proof-of-possession
///
/// The entry point for a proof system the crate does not implement itself:
/// the statement carries the identity proof-system codec and names its
/// proof system through the algorithm-name attribute, and the caller's
/// factory produces the proof payload. The flow is the shared one: the
/// placeholder statement derives the `sign-message` challenge from the
/// statement transcript, the factory receives that placeholder statement
/// with the challenge and returns the proof payload, and the final
/// statement rebuilds around the payload and re-runs the full statement
/// validation.
///
/// The factory stands in for the proof-system view of the site-local
/// system: what it produces for a challenge is that system's own contract.
/// Built-in verification never accepts the identity codec — the built-in
/// families reject it closed with
/// [`MultiproofError::UnsupportedProofCodec`], so a site-local statement
/// verifies through the caller's own registered local-codec views,
/// mirroring the site-local systems of the `multi-key` family.
///
/// # Errors
///
/// Reports every statement error of the two builds — the mandatory
/// attribute rules of the statement's purpose and family, the
/// attribute-value rules, and the active sponge-mode binding — the
/// transparent multisponge error of a failed challenge derivation, and the
/// factory's own error.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_proof::{Family, Purpose, Role, SiteLocalInputs, SITE_LOCAL_BASE, create_site_local_pop};
/// use multi_util::CodecInfo as _;
///
/// let pop = create_site_local_pop(
///     SiteLocalInputs {
///         family: Family::SiteLocal(SITE_LOCAL_BASE),
///         purpose: Purpose::SiteLocal(SITE_LOCAL_BASE + 1),
///         role_name: Some("published-attestation"),
///         comment: Some("example"),
///         key_algorithm: None,
///         public_key: None,
///         subject: Some(b"subject identity"),
///         key_purpose: None,
///         context: None,
///         freshness: Some([0u8; 32]),
///         algorithm_name: "example-proof-v1",
///     },
///     |_statement, challenge| {
///         // a real site-local proof system signs the challenge with its
///         // own scheme; the bytes bind as the family payload
///         Ok(challenge.to_vec())
///     },
/// )
/// .unwrap();
/// assert_eq!(pop.proof.codec(), Codec::Identity);
/// assert_eq!(pop.proof.role(), Role::Prover);
/// ```
pub fn create_site_local_pop(
    statement: SiteLocalInputs<'_>,
    factory: impl FnOnce(&Multiproof, &[u8; 32]) -> Result<Vec<u8>, Error>,
) -> Result<CreatedPop, Error> {
    // the placeholder form: every attribute of the final statement with a
    // one-byte family payload standing in for the proof bytes. The
    // transcript binds the proof-free statement, so the placeholder and
    // the final statement derive one identical challenge.
    let placeholder = site_local_builder(&statement)
        .with_payload(vec![0u8; 1])
        .try_build()?;
    let mut ts = transcript::statement_transcript(&placeholder)?;
    let mut challenge = [0u8; 32];
    ts.challenge_bytes(SIGN_MESSAGE_LABEL, &mut challenge)?;

    // the caller's proof-system view produces the proof payload for the
    // challenge, and the final statement carries it as the family payload
    let payload = factory(&placeholder, &challenge)?;
    let proof = site_local_builder(&statement)
        .with_payload(payload)
        .try_build()?;
    Ok(CreatedPop {
        proof,
        advanced_key: None,
    })
}

/// the builder of a site-local statement from its inputs
fn site_local_builder(statement: &SiteLocalInputs<'_>) -> Builder {
    let mut builder = Builder::new(Role::Prover, statement.family, statement.purpose)
        .with_algorithm_name(statement.algorithm_name);
    if let Some(name) = statement.role_name {
        builder = builder.with_role_name(name);
    }
    if let Some(comment) = statement.comment {
        builder = builder.with_comment(comment);
    }
    if let Some(codec) = statement.key_algorithm {
        builder = builder.with_key_algorithm(codec);
    }
    if let Some(public_key) = statement.public_key {
        builder = builder.with_public_key(public_key);
    }
    if let Some(subject) = statement.subject {
        builder = builder.with_subject(subject);
    }
    if let Some(purpose) = statement.key_purpose {
        builder = builder.with_key_purpose(purpose);
    }
    if let Some(context) = statement.context {
        builder = builder.with_context(context);
    }
    if let Some(freshness) = statement.freshness {
        builder = builder.with_freshness(&freshness);
    }
    builder.with_sponge_mode(SpongeMode::ACTIVE)
}

/// the shared prover flow of the two entry points
///
/// The rules run in the order they bind: the registry resolution first,
/// then the purpose's allowlist consult, then key derivation and the codec
/// pairing, then the freshness derivation, and the signature last.
fn create_pop(
    secret_key: &Multikey,
    suite: &str,
    position: &PositionContext,
    context: Option<&[u8]>,
) -> Result<CreatedPop, Error> {
    // the purpose follows the shape of the call: a context argument marks a
    // key-publication statement, its absence a log-event-authorization
    // statement
    let purpose = match context {
        Some(_) => Purpose::KeyPublicationAuthorization,
        None => Purpose::LogEventAuthorization,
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

    // each statement purpose consults the build's allowlist before any
    // family work starts, so the prover never emits a statement this build
    // cannot verify
    match purpose {
        Purpose::LogEventAuthorization => allowlist::authorize_log_event(proof_codec)?,
        Purpose::KeyPublicationAuthorization => allowlist::authorize_key_publication(proof_codec)?,
        Purpose::SiteLocal(_) => {}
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
    // one-byte family payload standing in for the signature. The transcript
    // binds the proof-free statement, so the placeholder and the final
    // statement derive one identical challenge.
    let mut builder = Builder::new(Role::Prover, Family::SignedChallenge, purpose)
        .with_payload(vec![0u8; 1])
        .with_key_algorithm(key_codec)
        .with_public_key(&Vec::from(public_key.clone()))
        .with_subject(&position.subject)
        .with_freshness(&freshness)
        .with_scheme_suite(suite)
        .with_sponge_mode(SpongeMode::ACTIVE);
    builder = match context {
        // the key-publication purpose publishes in an application context
        Some(context) => builder.with_context(context),
        // the log-event-authorization purpose names the purpose the key
        // proves: signing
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
    let mut builder = Builder::new(Role::Prover, Family::SignedChallenge, purpose)
        .with_payload(Vec::from(signed))
        .with_key_algorithm(key_codec)
        .with_public_key(&Vec::from(public_key))
        .with_subject(&position.subject)
        .with_freshness(&freshness)
        .with_scheme_suite(suite)
        .with_sponge_mode(SpongeMode::ACTIVE);
    builder = match context {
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
/// signature-data attribute, and the same family-payload errors the
/// in-crate low-s normalization reports otherwise.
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
