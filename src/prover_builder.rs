// SPDX-License-Identifier: Apache-2.0

//! The producer builder of the statement protocol.
//!
//! The producer builder is the mint of the proof bytes: it takes one
//! verifier container, one push-only prover program, the producing
//! context, and the keys, and its [build](ProverBuilder::build) returns
//! the prover container whose family payload carries the detached
//! signature of the challenge the verifier program squeezes. The builder
//! replaces the derive operation, and both tracing sides run one program:
//! the builder traces the verifier program's absorb list in order against
//! the producing context, so the producer's and the verifier run's absorb
//! histories are byte-identical by construction, no absorb-list diff runs
//! anywhere, and a prover-chosen absorb sequence never enters.
//!
//! The builder reads its challenge specification, the label and the
//! out-length, from the verifier program's `challenge` instruction, whose
//! bytes a verifier program carries in its container payload ([The
//! Program Container](https://cryptid.tech/specs/multi-transcript/0.2.0)
//! of the Multi-Transcript Specification). The trace runs under the sponge
//! mode the program's context prefix carries: a program whose prefix's
//! third public-input value names another mode than the running build
//! rejects, because a challenge history replayed in another mode derives
//! other bytes.
//!
//! The producing context resolves the producing side of every absorb id
//! the verifier program names, in the fail-closed class order the run
//! resolver classes serve:
//!
//! 1. the public-input class, where an id in the reserved `public:<n>`
//!    form resolves only over the verifier program's own public-input
//!    block and never falls through;
//! 2. the canonical statement classes over the placeholder statement the
//!    builder composes from the producing context and the signing key,
//!    the one-byte family payload of the placeholder standing in for the
//!    proof bytes it signs later;
//! 3. the update record's position fields that the producing context
//!    carries;
//! 4. the caller's supplied bytes.
//!
//! An id no class serves rejects: the key-value state pairs and the
//! deposit table of a verifier run have no producing side, and a program
//! that traces its absorbs from them never mints a challenge through the
//! builder. A caller whose verifier program serves ids over run state
//! mirrors those values through its supplied bytes.
//!
//! The mint serves the signed-challenge pairing only. The verifier
//! container must carry the verifier role and the signed-challenge
//! family, its payload must decode to a verifier program, and the
//! prover program must carry the push-only form: an instruction outside
//! the `push` steps rejects. The builder mints the detached form only; a
//! verifier program whose own checks bind a combined multisig signature
//! over no pushed identity commit rejects, and a signature the mint
//! produces with a combined message form never leaves the builder. A
//! combined check that consumes the run's pushed identity commit rides
//! the trace, because that material is never this mint's to produce.
//!
//! A stateful signing key consumes one leaf through the mint. The built
//! result carries the advanced key, which the caller must persist before
//! the next signature of the same key: a caller that discards it loses
//! the consumed leaf and every later leaf of the tree. A stateless key
//! signs through the ordinary signature flow and carries no advanced key.
//! The intermediate challenge buffers the mint squeezes zeroize on drop.
//!
//! # Examples
//!
//! The mint of one canonical key-publication entry's proof bytes over the
//! canonical verifier program and its push-only prover program. The minted
//! statement verifies through the statement path, so the traced history and
//! the statement history are byte-identical:
//!
//! ```
//! use multi_codec::Codec;
//! use multi_key::ViewBuilder as MultikeyViewBuilder;
//! use multi_proof::{
//!     Builder, Family, ProverMultiproof, Purpose, Role, SuppliedValues, UpdateContext,
//!     default_program, null_link, program::STEP_LABELS, verify_key_publication_pop,
//! };
//! use multi_sponge::SpongeMode;
//! use multi_transcript::{Instruction, Program, ProgramRole};
//!
//! let secret = multi_key::Builder::new(Codec::MlDsa65Priv)
//!     .with_key_bytes(&[0x07u8; 32])
//!     .try_build()
//!     .expect("the seed key builds");
//! let public = MultikeyViewBuilder::new(&secret)
//!     .conv()
//!     .build()
//!     .expect("the conv view opens")
//!     .to_public_key()
//!     .expect("the public key derives");
//! let update = UpdateContext {
//!     subject: b"example-actor".to_vec(),
//!     seqno: 1,
//!     prev_link: null_link(),
//!     lipmaa_link: null_link(),
//!     log_genesis_link: null_link(),
//!     entry_version: 1,
//!     protocol_version: 1,
//!     published_key: Vec::from(public.clone()),
//!     published_path: "example/path".to_string(),
//!     log_vlad: b"example-vlad".to_vec(),
//!     update_content: b"example-content".to_vec(),
//! };
//! let verifier_container = Builder::new(
//!     Role::Verifier,
//!     Family::SignedChallenge,
//!     Purpose::KeyPublicationAuthorization,
//! )
//! .with_payload(default_program().encode())
//! .with_key_algorithm(Codec::MlDsa65Pub)
//! .with_public_key(&Vec::from(public.clone()))
//! .with_freshness(
//!     &update
//!         .derived_freshness()
//!         .expect("the pending entry derives its freshness"),
//! )
//! .with_scheme_suite("ml-dsa-65-v1")
//! .with_context(update.published_path.as_bytes())
//! .with_sponge_mode(SpongeMode::ACTIVE)
//! .try_build()
//! .expect("the verifier container builds");
//!
//! // the push-only prover program of the pairing: one push per labeled
//! // step the default verifier program absorbs, so the producing side
//! // records every producing-context value the verifier run resolves
//! let push_instructions: Vec<Instruction> = STEP_LABELS
//!     .iter()
//!     .map(|id| Instruction::Push {
//!         data_id: id.to_vec(),
//!     })
//!     .collect();
//! let prover_program =
//!     Program::new(ProgramRole::Prover, push_instructions)
//!         .expect("the push-only program builds");
//!
//! let created = ProverMultiproof::builder(&verifier_container)
//!     .with_prover_program(&prover_program)
//!     .with_context(&update)
//!     .with_supplied(SuppliedValues::new())
//!     .with_signing_key(&secret)
//!     .build()
//!     .expect("the producer builder mints");
//!
//! verify_key_publication_pop(&created.proof, &update.position(), None)
//!     .expect("the minted statement verifies");
//! ```

use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_sponge::{Multisponge, SpongeMode};
use multi_transcript::{Instruction, MAX_VALUE_LEN, Program, ProgramRole};
use multi_util::{CodecInfo, Varuint};
use zeroize::Zeroizing;

use crate::{
    AttrId, Builder, Error, Family, Multiproof, Purpose, Role, SuppliedValues, UpdateContext,
    allowlist,
    error::MultiproofError,
    host::{SCRIPT_ABSORB_CAP, ScriptContext, resolve_position_field},
    program::{RUN_VALUE_CAP_EXEMPT, resolve as statement_resolve},
    prover::normalize_into_signature,
    registry, signature,
    transcript::DOMAIN,
    xeddsa,
};

/// the produced prover multiproof and its advanced key
///
/// The `proof` carries the minted statement: the family payload holds the
/// detached signature of the challenge the traced verifier program
/// squeezes. The `advanced_key` carries the successor state of a stateful
/// signing key, or `None` for the stateless codecs: the caller must
/// persist it before the next signature of the same key, and a caller
/// that discards it loses the consumed leaf and every later leaf of the
/// tree.
#[derive(Debug, Clone)]
pub struct CreatedMultiproof {
    /// the built prover statement, valid by construction
    pub proof: Multiproof,
    /// the advanced secret key of a stateful signature, or `None` for the
    /// stateless codecs
    pub advanced_key: Option<Multikey>,
}

/// the producer builder's errors
///
/// Every missing input, wrong type, and fail-closed trace the mint
/// rejects carries its own variant.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProverBuilderError {
    /// the builder carries no verifier container
    #[error("the producer builder carries no verifier container")]
    MissingVerifierContainer,
    /// the builder carries no push-only prover program
    #[error("the producer builder carries no push-only prover program")]
    MissingProverProgram,
    /// the builder carries no producing context
    #[error("the producer builder carries no producing context")]
    MissingContext,
    /// the builder carries no signing key
    #[error("the producer builder carries no signing key")]
    MissingSigningKey,
    /// the pairing's container carries a role other than the verifier
    /// role a verifier container carries
    #[error(
        "the pairing's container carries the prover role where a verifier container is required"
    )]
    NotVerifierContainer,
    /// the prover program carries an instruction outside the push-only
    /// form, named by its tag
    #[error(
        "the prover program carries the tag {tag} instruction where the push-only form carries push steps only"
    )]
    NonPushProverInstruction { tag: u64 },
    /// the verifier container carries a family other than the
    /// signed-challenge family the mint serves
    #[error(
        "the verifier container carries the {family:?} family where the signed-challenge pairing is required"
    )]
    UnsupportedFamily { family: Family },
    /// the producing context serves no value for one absorb id the
    /// verifier program names
    #[error("the producing context serves no value for the absorb id {0:?}")]
    UnresolvableAbsorbId(Vec<u8>),
    /// a traced absorb value exceeds the host bound the run resolver
    /// serves
    #[error("the producing context carries an oversized value for the absorb id {0:?}")]
    AbsorbValueTooLarge(Vec<u8>),
    /// the verifier program carries no `challenge` instruction, so the
    /// mint holds no challenge specification
    #[error("the verifier program carries no challenge instruction")]
    MissingChallengeInstruction,
    /// the verifier program's challenge step carries a zero out-length:
    /// the host's challenge-cap rule rejects such a squeeze, so the
    /// paired verifier run would never reproduce the mint's challenge
    #[error(
        "the program's challenge step carries a zero out-length, the form no verifier run squeezes"
    )]
    ZeroChallengeOutLen,
    /// the verifier program's context prefix names a sponge mode other
    /// than the mode this build runs, so the traced history would derive
    /// nothing the verifier run repeats
    #[error("program sponge mode {claimed} does not match the active mode {active}")]
    SpongeModeMismatch {
        /// the first sponge-mode octet the program's context prefix carries
        claimed: u8,
        /// the sponge-mode id of this build
        active: u8,
    },
    /// the verifier program requests the combined signature form over no
    /// pushed identity commit, or the signature view produced a
    /// combined-form multisig; the mint signs the detached form only, and
    /// a combined check whose material is a pushed identity commit rides
    /// the trace instead of rejecting
    #[error("the mint signs the detached form only, and the pairing requests a combined payload")]
    CombinedSigning,
    /// a statement-rule, registry, allowlist, or key-derivation error the
    /// statement prover flow reports
    #[error("the statement prover flow rejected: {0}")]
    Prover(#[from] Error),
}

impl From<MultiproofError> for ProverBuilderError {
    fn from(error: MultiproofError) -> Self {
        Self::Prover(error.into())
    }
}

/// the namespace the producer builder constructs through
///
/// The type carries no data: [`Self::builder`] starts the
/// [`ProverBuilder`] over one verifier container, and the builder's
/// setters supply the remaining inputs in the order the producing side
/// takes them, the push-only prover program first, then the producing
/// context, then the keys.
#[derive(Debug, Clone, Copy)]
pub struct ProverMultiproof;

impl ProverMultiproof {
    /// start the producer builder over one verifier container
    ///
    /// The verifier container carries the verifier program the mint
    /// traces in its own payload. The builder's remaining setters supply
    /// the push-only prover program, the producing context, the supplied
    /// values, and the signing key, and
    /// [`ProverBuilder::build`](crate::ProverBuilder::build) returns the
    /// minted prover container.
    #[must_use]
    pub fn builder(verifier_container: &Multiproof) -> ProverBuilder {
        let mut builder = ProverBuilder::new();
        builder.verifier_container = Some(verifier_container.clone());
        builder
    }
}

/// the producer builder
///
/// The step-wise form [`Self::new`] over the setters serves construction
/// sites that accumulate inputs; [`ProverMultiproof::builder`] seeds the
/// verifier container directly. Every missing or wrong input rejects at
/// [`Self::build`], and the setters themselves carry no failure states:
/// each setter copies its input, so a caller's temporaries and borrowed
/// locals stay borrowed for no longer than the call.
#[derive(Debug, Clone)]
pub struct ProverBuilder {
    verifier_container: Option<Multiproof>,
    prover_program: Option<Program>,
    position: Option<UpdateContext>,
    supplied: SuppliedValues,
    signing_key: Option<Multikey>,
}

impl Default for ProverBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ProverBuilder {
    /// the empty producer builder
    #[must_use]
    pub fn new() -> Self {
        Self {
            verifier_container: None,
            prover_program: None,
            position: None,
            supplied: SuppliedValues::new(),
            signing_key: None,
        }
    }

    /// set the verifier container the mint traces its challenge program
    /// from
    #[must_use]
    pub fn with_verifier_container(mut self, verifier_container: &Multiproof) -> Self {
        self.verifier_container = Some(verifier_container.clone());
        self
    }

    /// set the push-only prover program of the pairing
    ///
    /// The program shape validates at [`Self::build`]: a program that
    /// carries any instruction outside the `push` steps of the prover
    /// side rejects there. The built prover container carries the minted
    /// proof bytes as its family payload; this program stays the caller's
    /// and rides the pairing's entry surface the deposit-table handoff
    /// defines.
    #[must_use]
    pub fn with_prover_program(mut self, prover_program: &Program) -> Self {
        self.prover_program = Some(prover_program.clone());
        self
    }

    /// set the producing context, the pending update record the mint
    /// binds its statements against
    #[must_use]
    pub fn with_context(mut self, position: &UpdateContext) -> Self {
        self.position = Some(position.clone());
        self
    }

    /// set the supplied values the producing context serves
    ///
    /// The map replaces the builder's current supplied values wholesale.
    /// A caller whose verifier program resolves ids over verifier-run
    /// state mirrors those values here.
    #[must_use]
    pub fn with_supplied(mut self, supplied: SuppliedValues) -> Self {
        self.supplied = supplied;
        self
    }

    /// set the signing key the minted proof speaks for
    ///
    /// A stateful key consumes one leaf through
    /// [`Self::build`], which returns the advanced key for the caller to
    /// persist.
    #[must_use]
    pub fn with_signing_key(mut self, signing_key: &Multikey) -> Self {
        self.signing_key = Some(signing_key.clone());
        self
    }

    /// mint the proof bytes and the prover container
    ///
    /// The mint validates its inputs fail-closed, traces the verifier
    /// program's absorb list in order against the producing context,
    /// squeezes the challenge the program's `challenge` instruction
    /// names, signs it detached through the signing key, and returns the
    /// prover container whose family payload carries the signature. A
    /// stateful signing key consumes one leaf and returns the advanced
    /// key; the intermediate challenge buffers zeroize on drop.
    ///
    /// # Errors
    ///
    /// Reports [`ProverBuilderError`] for every missing or wrong input of
    /// the builder's fail-closed set: a missing verifier container,
    /// prover program, producing context, or signing key; a container of
    /// another role or family; a prover program outside the push-only
    /// form; a verifier payload that decodes to no verifier program; a
    /// context prefix that names another sponge mode; an absorb id the
    /// producing context serves no value for, or an oversized one; a
    /// verifier program without a `challenge` instruction; a combined
    /// signature form over no pushed identity commit; and the
    /// statement-rule errors of the suite resolution, the purpose
    /// allowlist, the key derivation, and the container builds.
    pub fn build(self) -> Result<CreatedMultiproof, ProverBuilderError> {
        let verifier_container = self
            .verifier_container
            .ok_or(ProverBuilderError::MissingVerifierContainer)?;
        let prover_program = self
            .prover_program
            .ok_or(ProverBuilderError::MissingProverProgram)?;
        let position = self.position.ok_or(ProverBuilderError::MissingContext)?;
        let signing_key = self
            .signing_key
            .ok_or(ProverBuilderError::MissingSigningKey)?;

        // the pairing's container: the verifier role only, and the
        // signed-challenge family the mint's statement flow serves
        if verifier_container.role() != Role::Verifier {
            return Err(ProverBuilderError::NotVerifierContainer);
        }
        // the push-only rule from the program shape: an instruction
        // outside the prover side's push steps rejects
        for instruction in prover_program.instructions() {
            let Instruction::Push { .. } = instruction else {
                return Err(ProverBuilderError::NonPushProverInstruction {
                    tag: instruction.tag(),
                });
            };
        }
        if verifier_container.family() != Family::SignedChallenge {
            return Err(ProverBuilderError::UnsupportedFamily {
                family: verifier_container.family(),
            });
        }

        // the verifier container's family payload decodes to the
        // verifier program the mint traces; a payload of another side
        // rejects closed
        let verifier_program =
            Program::decode(verifier_container.payload()).map_err(Error::from)?;
        if verifier_program.role() != ProgramRole::Verifier {
            return Err(MultiproofError::InvalidProofPayload(
                "the verifier container's payload carries a prover program",
            )
            .into());
        }
        // the sponge mode the program's context prefix carries: a third
        // context value of another mode rejects, because the traced
        // history would derive nothing the verifier run repeats
        let block: &[Vec<u8>] = verifier_program.public_inputs();
        if !block.is_empty() {
            let claimed = block.get(2).ok_or(MultiproofError::InvalidProofPayload(
                "the verifier program's context prefix carries fewer than three values",
            ))?;
            let active = Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8())));
            if claimed.as_slice() != active.as_slice() {
                return Err(ProverBuilderError::SpongeModeMismatch {
                    claimed: claimed.first().copied().unwrap_or_default(),
                    active: SpongeMode::ACTIVE.as_u8(),
                });
            }
        }

        // the statement inputs follow the statement prover's rules: the
        // suite resolves through the registry fail-closed, the purpose
        // consults the build's codec allowlist, and the context
        // attribute rides the verifier container's binding
        let purpose = verifier_container.purpose();
        let suite_bytes = verifier_container
            .attributes
            .get(&AttrId::SchemeSuite)
            .ok_or(MultiproofError::MissingAttribute(AttrId::SchemeSuite))?;
        let suite = String::from_utf8(suite_bytes.clone()).map_err(Error::from)?;
        let row = registry::suite_for_name(&suite)
            .ok_or(MultiproofError::UnsupportedSuite(suite.clone()))?;
        if matches!(row.status, registry::SuiteStatus::GatePending) {
            return Err(MultiproofError::UnsupportedSuite(suite.clone()).into());
        }
        let Some(proof_codec) = row.proof_codec else {
            return Err(MultiproofError::UnsupportedSuite(suite).into());
        };
        allowlist::authorize_purpose(purpose, proof_codec)?;

        // the xeddsa suite holds its own purpose and context rule: the
        // publication purpose with a bound application context
        let context = verifier_container
            .attributes
            .get(&AttrId::Context)
            .map(Vec::as_slice);
        if xeddsa::is_xeddsa_codec(proof_codec)
            && (!matches!(purpose, Purpose::KeyPublicationAuthorization) || context.is_none())
        {
            return Err(MultiproofError::NonPqAuthorization(Codec::XeddsaMsig).into());
        }

        // the statement speaks for the public key the signing key derives,
        // and the proof codec signs for that key's algorithm
        let public_key = MultikeyViewBuilder::new(&signing_key)
            .conv()
            .build()
            .map_err(Error::from)?
            .to_public_key()
            .map_err(Error::from)?;
        let key_codec = public_key.codec();
        if xeddsa::is_xeddsa_codec(proof_codec) {
            if !xeddsa::acceptable_key_codecs(Codec::XeddsaMsig).contains(&key_codec) {
                return Err(MultiproofError::CodecMismatch {
                    statement: Codec::XeddsaMsig,
                    signature: key_codec,
                }
                .into());
            }
        } else if !signature::acceptable_key_codecs(proof_codec).contains(&key_codec) {
            return Err(MultiproofError::CodecMismatch {
                statement: proof_codec,
                signature: key_codec,
            }
            .into());
        }

        // the freshness digest the producing context derives; the
        // placeholder and final statements compose over the same builder
        let freshness = position.derived_freshness()?;

        // the placeholder form: every attribute of the final statement
        // with a one-byte family payload standing in for the signature
        // bytes it signs later. The ids the statement classes serve carry
        // no family payload, so the placeholder's traced history equals
        // the final statement's.
        let placeholder = statement_builder(
            purpose,
            key_codec,
            &public_key,
            &position.subject,
            &suite,
            &freshness,
            context,
        )
        .with_payload(vec![0u8; 1])
        .try_build()?;

        // the trace of the verifier program's absorb list, in program
        // order, over the producing context's resolution classes: the
        // mint signs over the squeeze the trace records
        let challenge = trace_producing_challenge(
            &verifier_program,
            block,
            &placeholder,
            &position,
            &self.supplied,
        )?;

        // a stateful signing key consumes a leaf; the advanced state
        // returns to the caller, who must persist it
        let key_view = MultikeyViewBuilder::new(&signing_key)
            .sign()
            .build()
            .map_err(Error::from)?;
        let (mut signed, advanced_key) = if signature::is_stateful_codec(proof_codec) {
            let (signed, advanced) = key_view
                .sign_advance(&challenge, false, None)
                .map_err(Error::from)?;
            (signed, Some(advanced))
        } else {
            (
                key_view
                    .sign(&challenge, false, None)
                    .map_err(Error::from)?,
                None,
            )
        };
        // the ECDSA codecs with a bound emit the low-s form the verifier
        // enforces, in place on the signature data; the codecs without a
        // bound carry no normalization facts and pass through unchanged
        normalize_into_signature(&mut signed, proof_codec)?;
        // the mint signs the detached form only; a signature whose codec
        // view embeds a message never leaves the builder
        if !signed.message.is_empty() {
            return Err(ProverBuilderError::CombinedSigning);
        }

        // the final statement carries the real signature
        let proof = statement_builder(
            purpose,
            key_codec,
            &public_key,
            &position.subject,
            &suite,
            &freshness,
            context,
        )
        .with_payload(Vec::from(signed))
        .try_build()?;
        Ok(CreatedMultiproof {
            proof,
            advanced_key,
        })
    }
}

/// the challenge the producing trace squeezes, without signing it
///
/// The producing entry point of signed-challenge mints whose signature the
/// caller composes from several signers: a threshold signature whose
/// shares sign one squeeze the paired verifier run repeats. The call runs
/// the same validation and trace the producer builder's mint runs —
/// container role and family, program decode, sponge mode, suite
/// resolution and codec pairing — and returns the last squeeze the trace
/// records. A caller that signs the squeeze with every signer and
/// combines the results mints the material the verifier run verifies over
/// the same squeeze.
///
/// The producing context resolves the producing side of every absorb id
/// the verifier program names, in the fail-closed class order
/// [`ProverBuilder::build`](crate::ProverBuilder::build) documents. Every
/// id over a producing value rejects closed.
///
/// # Errors
///
/// Reports the producer builder errors of the mint's validation and
/// trace: a container of the verifier role family the mint does not
/// serve, a payload that frames no verifier program, a mode the build
/// does not run, and the registry, allowlist, and codec-pairing errors
/// the statement rules report.
pub fn producing_challenge(
    verifier_container: &Multiproof,
    position: &UpdateContext,
    supplied: &SuppliedValues,
    public_key: &Multikey,
) -> Result<Vec<u8>, ProverBuilderError> {
    // the pairing's container: the verifier role only, and the
    // signed-challenge family the mint's statement flow serves
    if verifier_container.role() != Role::Verifier {
        return Err(ProverBuilderError::NotVerifierContainer);
    }
    if verifier_container.family() != Family::SignedChallenge {
        return Err(ProverBuilderError::UnsupportedFamily {
            family: verifier_container.family(),
        });
    }

    // the verifier container's family payload decodes to the verifier
    // program the trace runs; a payload of another side rejects closed
    let verifier_program = Program::decode(verifier_container.payload()).map_err(Error::from)?;
    if verifier_program.role() != ProgramRole::Verifier {
        return Err(MultiproofError::InvalidProofPayload(
            "the verifier container's payload carries a prover program",
        )
        .into());
    }

    // the sponge mode the program's context prefix carries: a third
    // context value of another mode rejects, because the traced
    // history would derive nothing the verifier run repeats
    let block: &[Vec<u8>] = verifier_program.public_inputs();
    if !block.is_empty() {
        let claimed = block.get(2).ok_or(MultiproofError::InvalidProofPayload(
            "the verifier program's context prefix carries fewer than three values",
        ))?;
        let active = Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8())));
        if claimed.as_slice() != active.as_slice() {
            return Err(ProverBuilderError::SpongeModeMismatch {
                claimed: claimed.first().copied().unwrap_or_default(),
                active: SpongeMode::ACTIVE.as_u8(),
            });
        }
    }

    // the statement inputs follow the statement prover's rules: the
    // suite resolves through the registry fail-closed, the purpose
    // consults the build's codec allowlist, and the context
    // attribute rides the verifier container's binding
    let purpose = verifier_container.purpose();
    let suite_bytes = verifier_container
        .attributes
        .get(&AttrId::SchemeSuite)
        .ok_or(MultiproofError::MissingAttribute(AttrId::SchemeSuite))?;
    let suite = String::from_utf8(suite_bytes.clone()).map_err(Error::from)?;
    let row =
        registry::suite_for_name(&suite).ok_or(MultiproofError::UnsupportedSuite(suite.clone()))?;
    if matches!(row.status, registry::SuiteStatus::GatePending) {
        return Err(MultiproofError::UnsupportedSuite(suite.clone()).into());
    }
    let Some(proof_codec) = row.proof_codec else {
        return Err(MultiproofError::UnsupportedSuite(suite).into());
    };
    allowlist::authorize_purpose(purpose, proof_codec)?;

    // the xeddsa suite holds its own purpose and context rule: the
    // publication purpose with a bound application context
    let context = verifier_container
        .attributes
        .get(&AttrId::Context)
        .map(Vec::as_slice);
    if xeddsa::is_xeddsa_codec(proof_codec)
        && (!matches!(purpose, Purpose::KeyPublicationAuthorization) || context.is_none())
    {
        return Err(MultiproofError::NonPqAuthorization(Codec::XeddsaMsig).into());
    }

    // the codec pairing the mint would enforce: the challenge binds the
    // same key codec class the mint's statements compose
    let key_codec = public_key.codec();
    if xeddsa::is_xeddsa_codec(proof_codec) {
        if !xeddsa::acceptable_key_codecs(Codec::XeddsaMsig).contains(&key_codec) {
            return Err(MultiproofError::CodecMismatch {
                statement: Codec::XeddsaMsig,
                signature: key_codec,
            }
            .into());
        }
    } else if !signature::acceptable_key_codecs(proof_codec).contains(&key_codec) {
        return Err(MultiproofError::CodecMismatch {
            statement: proof_codec,
            signature: key_codec,
        }
        .into());
    }

    // the freshness digest the producing context derives; the
    // placeholder and final statements compose over the same builder
    let freshness = position.derived_freshness()?;

    // the placeholder form: every attribute of the final statement
    // with a one-byte family payload standing in for the signature
    // bytes it signs later. The ids the statement classes serve carry
    // no family payload, so the placeholder's traced history equals
    // the final statement's.
    let placeholder = statement_builder(
        purpose,
        key_codec,
        public_key,
        &position.subject,
        &suite,
        &freshness,
        context,
    )
    .with_payload(vec![0u8; 1])
    .try_build()?;

    let squeeze =
        trace_producing_challenge(&verifier_program, block, &placeholder, position, supplied)?;
    Ok(squeeze.to_vec())
}

fn trace_producing_challenge(
    verifier_program: &Program,
    block: &[Vec<u8>],
    placeholder: &Multiproof,
    position: &UpdateContext,
    supplied: &SuppliedValues,
) -> Result<Zeroizing<Vec<u8>>, ProverBuilderError> {
    // the trace of the verifier program's absorb list, in program
    // order, over the producing context's resolution classes
    let mut sponge = Multisponge::new(DOMAIN);
    let mut recorded: Option<Zeroizing<Vec<u8>>> = None;
    // the pushed identity commits the combined checks can still consume:
    // the ledger of a run consumes the first-unconsumed identity commit
    // per combined check, and the producing trace mirrors that ledger
    let mut vlad_commits = 0usize;
    for instruction in verifier_program.instructions() {
        match instruction {
            Instruction::Absorb { data_id } => {
                let value =
                    resolve_producing_value(data_id, block, placeholder, position, supplied)?;
                if value.len() > SCRIPT_ABSORB_CAP
                    && !RUN_VALUE_CAP_EXEMPT.contains(&data_id.as_slice())
                {
                    return Err(ProverBuilderError::AbsorbValueTooLarge(data_id.clone()));
                }
                sponge.append_label(data_id, &value);
            }
            Instruction::Challenge { label, out_len } => {
                // the label and out-length maxima of the host's
                // challenge rule sit at the program construction, so
                // the zero out-length is the only divergence left: a
                // squeeze no verifier run repeats rejects here
                if *out_len == 0 {
                    return Err(ProverBuilderError::ZeroChallengeOutLen);
                }
                // the trace records the squeezes like the run does, and
                // the last one is the challenge the signature binds
                let mut challenge = Zeroizing::from(vec![0u8; *out_len]);
                sponge
                    .challenge_bytes(label, &mut challenge)
                    .map_err(Error::from)?;
                recorded = Some(challenge);
            }
            // the identity commit is pushing: the run's `pushvlad` step
            // serves the commit, whose material the producing side never
            // mints
            Instruction::PushVladSignature => {
                vlad_commits += 1;
            }
            // the verifier-side instructions bind on the verifier side;
            // the combined check's material is a pushed identity commit
            // the run context serves, never this mint: a check with an
            // unconsumed commit rides that material and rides the trace,
            // and a check over no pushed commit would bind the mint's
            // own statement in the combined form, which the trace
            // rejects
            Instruction::CheckCombinedSignature { .. } => {
                if vlad_commits > 0 {
                    vlad_commits -= 1;
                } else {
                    return Err(ProverBuilderError::CombinedSigning);
                }
            }
            _ => {}
        }
    }
    recorded.ok_or(ProverBuilderError::MissingChallengeInstruction)
}

/// compose the statement builder the mint's placeholder and final
/// statements share, over the statement prover's attribute rules
///
/// The statement speaks for the key codec and public key the signing key
/// derives, the subject the producing context carries, the freshness
/// digest the producing context derives, and the scheme suite the
/// verifier container binds. The context-or-purpose rule splits the two
/// canonical framings: a bound application context marks a
/// key-publication statement, and its absence marks a
/// log-event-authorization statement with the signing key purpose the
/// key proves.
fn statement_builder(
    purpose: Purpose,
    key_codec: Codec,
    public_key: &Multikey,
    subject: &[u8],
    suite: &str,
    freshness: &[u8; 32],
    context: Option<&[u8]>,
) -> Builder {
    let mut builder = Builder::new(Role::Prover, Family::SignedChallenge, purpose)
        .with_key_algorithm(key_codec)
        .with_public_key(&Vec::from(public_key.clone()))
        .with_subject(subject)
        .with_freshness(freshness)
        .with_scheme_suite(suite)
        .with_sponge_mode(SpongeMode::ACTIVE);
    builder = match context {
        // the key-publication purpose publishes in an application context
        Some(context) => builder.with_context(context),
        // the log-event-authorization purpose names the purpose the key
        // proves: signing
        None => builder.with_key_purpose(0),
    };
    builder
}

/// resolve one absorb id over the producing context's resolution classes
///
/// The class order mirrors the run resolver's: the verifier program's own
/// public-input block first, the canonical statement classes over the
/// placeholder statement second, the update record's position fields
/// third, and the caller's supplied bytes last. A class that serves no
/// value falls through to the next, and an id no class serves rejects,
/// because the key-value state pairs and the deposit table of a verifier
/// run have no producing side.
fn resolve_producing_value(
    id: &[u8],
    block: &[Vec<u8>],
    placeholder: &Multiproof,
    position: &UpdateContext,
    supplied: &SuppliedValues,
) -> Result<Vec<u8>, ProverBuilderError> {
    // the public-input class: an id in the reserved form resolves only
    // here, and a resolution below its range fails closed
    if let Some(index) = ScriptContext::public_input_index(id) {
        let Some(value) = block.get(index) else {
            return Err(ProverBuilderError::UnresolvableAbsorbId(id.to_vec()));
        };
        if value.len() > MAX_VALUE_LEN {
            return Err(ProverBuilderError::AbsorbValueTooLarge(id.to_vec()));
        }
        return Ok(value.clone());
    }
    // the canonical statement classes over the placeholder statement
    if let Ok(value) = statement_resolve(placeholder, id) {
        return Ok(value);
    }
    // the update record's position fields
    if let Some(value) = resolve_position_field(position, id) {
        return Ok(value);
    }
    // the caller's supplied bytes
    if let Some(value) = supplied.get(id) {
        return Ok(value.to_vec());
    }
    Err(ProverBuilderError::UnresolvableAbsorbId(id.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SignStateGuard, create_authorization_pop, create_key_publication_pop, default_program,
        null_link,
        program::{SIGN_MESSAGE_LABEL, SIGN_MESSAGE_LEN},
        verify_authorization_pop, verify_key_publication_pop, verify_proof,
    };
    use multi_key::Builder as MultikeyBuilder;
    use multi_transcript::{ProgramRole, public_input_id};
    use zeroize::Zeroize as _;

    /// a fixed ml-dsa-65 seed key and its derived public key
    fn ml_dsa_65_keypair() -> (Multikey, Multikey) {
        let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .expect("a fixed-secret key builds");
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .expect("the conv view opens")
            .to_public_key()
            .expect("the public key derives");
        (secret, public)
    }

    /// the public key a secret key speaks for
    fn public_of(secret: &Multikey) -> Multikey {
        MultikeyViewBuilder::new(secret)
            .conv()
            .build()
            .expect("the conv view opens")
            .to_public_key()
            .expect("the public key derives")
    }

    /// a fixed production update record
    fn update(public: &Multikey) -> UpdateContext {
        UpdateContext {
            subject: b"prover-builder-subject".to_vec(),
            seqno: 42,
            prev_link: null_link(),
            lipmaa_link: null_link(),
            log_genesis_link: null_link(),
            entry_version: 1,
            protocol_version: 1,
            published_key: Vec::from(public.clone()),
            published_path: "prover-builder/publication-path".to_string(),
            log_vlad: b"prover-builder-log-vlad".to_vec(),
            update_content: b"prover-builder-update-content".to_vec(),
        }
    }

    /// a push-only prover program over the given ids
    ///
    /// The prover side's only instruction is `push`, so the program's
    /// deposit list names the values the producing side records for the
    /// paired verifier run.
    fn push_program(ids: &[&[u8]]) -> Program {
        let instructions: Vec<Instruction> = ids
            .iter()
            .map(|id| Instruction::Push {
                data_id: id.to_vec(),
            })
            .collect();
        Program::new(ProgramRole::Prover, instructions)
            .expect("the push-only program satisfies every cap and side rule")
    }

    /// the canonical push-only prover program: one push per labeled step
    /// the default verifier program absorbs
    fn canonical_push_program() -> Program {
        push_program(crate::program::STEP_LABELS.as_slice())
    }

    /// a verifier container whose payload frames the given program
    ///
    /// The statement attributes stay the canonical publication binding:
    /// the key attributes, the freshness digest, the scheme suite, the
    /// sponge mode, and the application context the record's published
    /// path names.
    fn publication_container(
        program: &Program,
        public: &Multikey,
        record: &UpdateContext,
    ) -> Multiproof {
        Builder::new(
            Role::Verifier,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_payload(program.encode())
        .with_key_algorithm(Codec::MlDsa65Pub)
        .with_public_key(&Vec::from(public.clone()))
        .with_freshness(
            &record
                .derived_freshness()
                .expect("the pending entry derives its freshness"),
        )
        .with_scheme_suite("ml-dsa-65-v1")
        .with_context(record.published_path.as_bytes())
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .expect("the verifier container builds")
    }

    /// a verification container that binds nothing but the program
    ///
    /// The authorization-purpose framing: no key attributes, no
    /// application context, so the minted statement names the signing key
    /// purpose instead.
    fn authorization_container(program: &Program, suite: &str) -> Multiproof {
        Builder::new(
            Role::Verifier,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(program.encode())
        .with_freshness(&[0u8; 32])
        .with_scheme_suite(suite)
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .expect("the verifier container builds")
    }

    /// the sponge mode this build does not run
    fn other_mode() -> SpongeMode {
        if SpongeMode::ACTIVE == SpongeMode::Keccak {
            SpongeMode::Shake256
        } else {
            SpongeMode::Keccak
        }
    }

    /// a context-prefixed verifier program: the three public-input
    /// context values first, then the sign-message squeeze
    fn context_prefix_program(mode: SpongeMode) -> Program {
        multi_transcript::Program::new_with_public_inputs(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: public_input_id(0),
                },
                Instruction::Absorb {
                    data_id: public_input_id(1),
                },
                Instruction::Absorb {
                    data_id: public_input_id(2),
                },
                Instruction::Challenge {
                    label: SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: SIGN_MESSAGE_LEN,
                },
            ],
            vec![
                DOMAIN.to_vec(),
                Vec::from(Varuint(crate::transcript::PROTOCOL_VERSION)),
                Vec::from(Varuint(u64::from(mode.as_u8()))),
            ],
        )
        .expect("the context-prefixed program builds")
    }

    // -- the missing-input matrix

    #[test]
    fn the_missing_inputs_reject_in_fail_closed_order() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let container = publication_container(&default_program(), &public, &record);

        let err = ProverBuilder::new()
            .build()
            .expect_err("no inputs reject with the missing-container error");
        assert!(matches!(err, ProverBuilderError::MissingVerifierContainer));
        let err = ProverMultiproof::builder(&container)
            .build()
            .expect_err("a container alone rejects with the missing-program error");
        assert!(matches!(err, ProverBuilderError::MissingProverProgram));
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .build()
            .expect_err("no context rejects with the missing-context error");
        assert!(matches!(err, ProverBuilderError::MissingContext));
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .build()
            .expect_err("no key rejects with the missing-key error");
        assert!(matches!(err, ProverBuilderError::MissingSigningKey));
        let _ = secret;
    }

    #[test]
    fn a_wrong_role_container_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let program = default_program();
        // the same statement facts on the prover role decode into a
        // prover container the mint never accepts as its pairing side
        let prover_container = crate::Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::KeyPublicationAuthorization,
        )
        .with_payload(program.encode())
        .with_key_algorithm(Codec::MlDsa65Pub)
        .with_public_key(&Vec::from(public.clone()))
        .with_freshness(
            &record
                .derived_freshness()
                .expect("the pending entry derives its freshness"),
        )
        .with_scheme_suite("ml-dsa-65-v1")
        .with_context(record.published_path.as_bytes())
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .expect("the prover container builds");
        let err = ProverMultiproof::builder(&prover_container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("a prover-role container rejects");
        assert!(matches!(err, ProverBuilderError::NotVerifierContainer));
    }

    #[test]
    fn a_non_push_prover_program_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let container = publication_container(&default_program(), &public, &record);
        // a verifier program carried as the prover program carries its
        // absorb steps, which the push-only form forbids
        let absorbing = multi_transcript::Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: b"protocol".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"sponge-mode".to_vec(),
                },
            ],
        )
        .expect("the absorbing program builds");
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&absorbing)
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("a non-push prover program rejects");
        assert!(
            matches!(err, ProverBuilderError::NonPushProverInstruction { tag } if tag == 0),
            "expected NonPushProverInstruction {{ tag: 0 }}, got {err:?}"
        );
    }

    #[test]
    fn an_unresolvable_absorb_id_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let program = multi_transcript::Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"published-key".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"never-resolvable".to_vec(),
                },
                Instruction::Challenge {
                    label: SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: SIGN_MESSAGE_LEN,
                },
            ],
        )
        .expect("the tracing program builds");
        let container = publication_container(&program, &public, &record);
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("an unresolvable absorb id rejects");
        assert!(
            matches!(err, ProverBuilderError::UnresolvableAbsorbId(ref id) if id == b"never-resolvable"),
            "expected UnresolvableAbsorbId, got {err:?}"
        );
    }

    #[test]
    fn a_missing_challenge_instruction_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        // three absorb steps and no squeeze
        let program = multi_transcript::Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: b"protocol".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"sponge-mode".to_vec(),
                },
            ],
        )
        .expect("the challenge-free program builds");
        let container = publication_container(&program, &public, &record);
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("a challenge-free program rejects");
        assert!(matches!(
            err,
            ProverBuilderError::MissingChallengeInstruction
        ));
    }

    #[test]
    fn a_zero_out_length_challenge_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        // the program construction accepts a zero out-length; the host's
        // challenge-cap rule rejects such a squeeze, so the mint does too
        let program = multi_transcript::Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: b"protocol".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"sponge-mode".to_vec(),
                },
                Instruction::Challenge {
                    label: SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: 0,
                },
            ],
        )
        .expect("the zero-length program builds");
        let container = publication_container(&program, &public, &record);
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("a zero out-length squeeze rejects");
        assert!(matches!(err, ProverBuilderError::ZeroChallengeOutLen));
    }

    #[test]
    fn a_sponge_mode_mismatch_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let program = context_prefix_program(other_mode());
        let container = publication_container(&program, &public, &record);
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("a mismatched context prefix rejects");
        assert!(
            matches!(
                err,
                ProverBuilderError::SpongeModeMismatch { claimed, active }
                    if claimed == other_mode().as_u8() && active == SpongeMode::ACTIVE.as_u8()
            ),
            "expected SpongeModeMismatch, got {err:?}"
        );
    }

    #[test]
    fn a_combined_check_rejects() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let program = multi_transcript::Program::new_with_public_inputs(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: public_input_id(0),
                },
                Instruction::Absorb {
                    data_id: public_input_id(1),
                },
                Instruction::Absorb {
                    data_id: public_input_id(2),
                },
                Instruction::Challenge {
                    label: SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: SIGN_MESSAGE_LEN,
                },
                Instruction::CheckCombinedSignature {
                    key_id: public_input_id(0),
                },
            ],
            vec![
                DOMAIN.to_vec(),
                Vec::from(Varuint(crate::transcript::PROTOCOL_VERSION)),
                Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
            ],
        )
        .expect("the combined-check program builds");
        let container = publication_container(&program, &public, &record);
        let err = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect_err("a combined check rejects");
        assert!(matches!(err, ProverBuilderError::CombinedSigning));
    }

    #[test]
    fn a_combined_check_over_a_pushed_commit_rides_the_trace() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        // the same program as the rejecting one, with the pushed identity
        // commit before the combined check
        let program = multi_transcript::Program::new_with_public_inputs(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: public_input_id(0),
                },
                Instruction::Absorb {
                    data_id: public_input_id(1),
                },
                Instruction::Absorb {
                    data_id: public_input_id(2),
                },
                Instruction::Challenge {
                    label: SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: SIGN_MESSAGE_LEN,
                },
                Instruction::PushVladSignature,
                Instruction::CheckCombinedSignature {
                    key_id: public_input_id(0),
                },
            ],
            vec![
                DOMAIN.to_vec(),
                Vec::from(Varuint(crate::transcript::PROTOCOL_VERSION)),
                Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
            ],
        )
        .expect("the combined-check program builds");
        let container = publication_container(&program, &public, &record);

        // the producing entry point traces past the combined check: the
        // push serves the check's material, which the producing side
        // never mints, and the squeeze survives for the detached signature
        let squeeze = producing_challenge(&container, &record, &SuppliedValues::new(), &public)
            .expect("the pushed commit covers the combined check's material");
        assert!(!squeeze.is_empty(), "the squeeze carries challenge bytes");

        // the mint follows the same ledger: with the push present the
        // build produces its detached statement instead of rejecting
        let created = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_signing_key(&secret)
            .build()
            .expect("the pushed commit covers the combined check's material");
        assert!(
            !created.proof.payload().is_empty(),
            "the prover statement carries its signature payload"
        );
    }

    // -- the byte-equality paths

    #[test]
    fn the_canonical_trace_matches_the_statement_path() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let container = publication_container(&default_program(), &public, &record);

        let reference = create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            record.published_path.as_bytes(),
            &record.position(),
        )
        .expect("the statement prover succeeds");

        let created = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_supplied(SuppliedValues::new())
            .with_signing_key(&secret)
            .build()
            .expect("the mint succeeds");

        // the minted statement and the statement-path statement carry one
        // statement: identical attributes
        assert_eq!(created.proof.attributes, reference.proof.attributes);
        // the minted signature verifies through the statement path's own
        // challenge derivation, so the traced history and the statement
        // history are byte-identical
        verify_key_publication_pop(&created.proof, &record.position(), None)
            .expect("the minted statement verifies for the canonical challenge");
        // a perturbed verification challenge rejects
        let mut guard = SignStateGuard::new();
        let wrong = [0xffu8; 32];
        assert!(verify_proof(&created.proof, &wrong, Some(&mut guard)).is_err());
    }

    #[test]
    fn the_canonical_authorization_trace_matches_too() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let container = authorization_container(&default_program(), "ml-dsa-65-v1");

        let reference = create_authorization_pop(&secret, "ml-dsa-65-v1", &record.position())
            .expect("the statement prover succeeds");
        let created = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_supplied(SuppliedValues::new())
            .with_signing_key(&secret)
            .build()
            .expect("the mint succeeds");

        assert_eq!(created.proof.attributes, reference.proof.attributes);
        verify_authorization_pop(&created.proof, &record.position(), None)
            .expect("the minted statement verifies for the canonical challenge");
    }

    #[test]
    fn a_custom_program_traces_the_supplied_values() {
        let (secret, public) = ml_dsa_65_keypair();
        let record = update(&public);
        let program = multi_transcript::Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"published-key".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"custom-claim".to_vec(),
                },
                Instruction::Challenge {
                    label: b"custom-squeeze".to_vec(),
                    out_len: SIGN_MESSAGE_LEN,
                },
            ],
        )
        .expect("the custom program builds");
        let container = publication_container(&program, &public, &record);
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"custom-claim".to_vec(), b"the supplied claim".to_vec());

        let created = ProverMultiproof::builder(&container)
            .with_prover_program(&push_program(&[
                b"seqno".as_slice(),
                b"published-key".as_slice(),
                b"custom-claim".as_slice(),
            ]))
            .with_context(&record)
            .with_supplied(supplied)
            .with_signing_key(&secret)
            .build()
            .expect("the mint succeeds");

        // the mirror trace: the position values and the supplied bytes in
        // program order, squeezed under the program's own label
        let mut mirror = Multisponge::new(DOMAIN);
        mirror.append_label(b"seqno", &Vec::from(Varuint(42u64)));
        mirror.append_label(b"published-key", &record.published_key);
        mirror.append_label(b"custom-claim", b"the supplied claim");
        let mut challenge = [0u8; SIGN_MESSAGE_LEN];
        mirror
            .challenge_bytes(b"custom-squeeze", &mut challenge)
            .expect("the mirror squeeze derives");
        verify_proof(&created.proof, &challenge, None)
            .expect("the minted signature verifies for the traced challenge");
        let perturbed = {
            let mut bytes = challenge;
            bytes[0] ^= 0x01;
            bytes
        };
        assert!(verify_proof(&created.proof, &perturbed, None).is_err());
    }

    // -- the stateful leaf accounting

    #[test]
    fn a_stateful_key_advances_one_leaf_per_mint() {
        let secret = MultikeyBuilder::new_from_random_bytes(
            Codec::LamportMerkleBlake3256Priv,
            &mut rand::rng(),
        )
        .expect("random keygen succeeds")
        .try_build()
        .expect("a random key builds");
        let leaf_index = |key: &Multikey| -> usize {
            MultikeyViewBuilder::new(key)
                .merkle_state()
                .build()
                .expect("a merkle key opens its state view")
                .next_index()
                .expect("a merkle private key reads its next leaf index")
        };
        assert_eq!(leaf_index(&secret), 0);

        let record = update(&public_of(&secret));
        let container = authorization_container(&default_program(), "lamport-merkle-blake3-256-v1");
        let created = ProverMultiproof::builder(&container)
            .with_prover_program(&canonical_push_program())
            .with_context(&record)
            .with_supplied(SuppliedValues::new())
            .with_signing_key(&secret)
            .build()
            .expect("the stateful mint succeeds");
        let advanced = created
            .advanced_key
            .as_ref()
            .expect("a stateful mint returns the advanced key");
        assert_eq!(leaf_index(advanced), 1);

        // the minted statement verifies under the one-time guard, which
        // records the consumed leaf against the key's material; a stateful
        // codec's unguarded verification fails closed
        let mut guard = SignStateGuard::new();
        verify_authorization_pop(&created.proof, &record.position(), Some(&mut guard))
            .expect("the guarded verification accepts the minted leaf");
    }

    // -- the zeroized challenge buffers

    #[test]
    fn the_challenge_buffers_zeroize() {
        let mut sponge = Multisponge::new(DOMAIN);
        sponge.append_label(b"protocol", DOMAIN);
        let mut buffer = Zeroizing::from(vec![0u8; SIGN_MESSAGE_LEN]);
        sponge
            .challenge_bytes(SIGN_MESSAGE_LABEL, &mut buffer)
            .expect("the squeeze derives");
        assert_eq!(buffer.len(), SIGN_MESSAGE_LEN);
        assert!(!buffer.iter().all(|octet| *octet == 0));
        buffer.zeroize();
        assert!(buffer.iter().all(|octet| *octet == 0));
    }
}
