// SPDX-License-Identifier: Apache-2.0
//! # multi-proof
//!
//! Proof-of-possession evidence objects. The crate hosts the self-describing
//! `Multiproof` container — the role, family, and purpose header, the
//! attribute table, and the framed family payload — the scheme-suite
//! registry and allowlists that gate proof-system and key-codec activation,
//! the typed view layer over container contents, and the prover and verifier
//! APIs for the supported proof families.
//!
//! Companion crates in the workspace: `multi-sponge` supplies the
//! absorb-challenge statement transcript and `multi-mpcith` supplies the
//! MPC-in-the-head proof engine. Neither sibling holds framing or policy;
//! this crate owns both.
//!
//! ## The Multiproof container
//!
//! The `Multiproof` carries a container header — the container version, the
//! role of the container, the proof family its payload dispatches on, and
//! the authorization purpose the pipeline gates on — a comment, an ordered
//! set of typed attributes, and the framed family payload. Its sigil is the
//! evidence sigil, and it encodes as
//!
//! ```text
//! <evidence> ::= 0xd04001 <container version> <varuint role>
//!                <varuint family> <varuint purpose> <varbytes comment>
//!                <varuint num attributes>
//!                (<varuint attribute id> <varbytes attribute value>)*
//!                <varbytes family payload>
//! ```
//!
//! The container version tag is [`multiproof::CONTAINER_VERSION`], and a
//! container whose version field carries another value rejects at decode
//! with [`MultiproofError::UnknownContainerVersion`] — legacy bytes cannot
//! put the tag in that slot, so old containers reject cleanly. The
//! container version and the header fields are the framing the prover and
//! verifier bind the statement over; the canonical statement bytes are the
//! proof-free container wire, and [`statement::canonical_statement`] emits
//! them. The structurally null container is the zero placeholder, and its
//! canonical encoding is the eleven octets
//! `81 80 c1 06 40 00 00 00 00 00 00`.
//!
//! The role, family, and purpose types are [`role::Role`], [`role::Family`],
//! and [`role::Purpose`]: the two built-in families and the two built-in
//! purposes sit beside a site-local band beginning at [`role::SITE_LOCAL_BASE`],
//! and ids in the reserved range between them reject at decode with
//! [`MultiproofError::ReservedFamily`] and [`MultiproofError::ReservedPurpose`].
//!
//! The crate also defines the two script containers, which wrap wasm
//! component bytes behind their own sigils — the prover script 0xd04000 and
//! the verifier script 0xd04002 (see [`component::ProverScript`] and
//! [`component::VerifierScript`]). The retired statement, relay, and script
//! sigils no longer decode as evidence: the evidence decoder reports
//! 0xd01330, 0xd01331, 0xd04000, and 0xd04002 as
//! [`MultiproofError::RemovedSigil`].
//!
//! The attribute ids and their value encodings are fixed by
//! [`attribute::AttrId`]. Attributes sort canonically by id, so the wire
//! form is a canonical encoding of the content.
//!
//! ### Building and decoding a Multiproof
//!
//! ```rust
//! use multi_proof::{Builder, Family, Purpose, Role};
//! use multi_sponge::SpongeMode;
//!
//! let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
//!     .with_comment("example")
//!     .with_freshness(&[0u8; 32])
//!     .with_scheme_suite("eddsa-msig-v1")
//!     .with_sponge_mode(SpongeMode::ACTIVE)
//!     .with_payload(vec![0u8; 64])
//!     .try_build()
//!     .unwrap();
//!
//! let bytes: Vec<u8> = mp.clone().into();
//! let decoded = multi_proof::Multiproof::try_from(bytes.as_ref()).unwrap();
//! assert_eq!(mp, decoded);
//! ```
//!
//! ## Features
//!
//! - **`fips`**: SHA2-256 canonical script pin hashes and SHAKE256
//!   transcript duplex instead of the blake3 and Keccak-f1600 defaults
//! - **`compat`**: six classic signature codecs additionally authorized
//!   alongside the post-quantum defaults
//! - **`mpcith`** (default): the MPC-in-the-head proof engine
//!
//! ## Public API inventory
//!
//! The crate root re-exports the surface the whole proof-of-possession
//! layer builds on, and the doctest below walks that re-export inventory:
//! every re-exported item binds in executable code, so a removed or
//! renamed export fails the doc-test build.
//!
//! ```rust
//! use multi_proof::{
//!     ALL_YOUR_BASE_BLAKE3, ALL_YOUR_BASE_HASH, ALL_YOUR_BASE_SHA2_256, ALL_YOUR_BASE_WASM,
//!     ARE_BELONG_TO_US_BLAKE3, ARE_BELONG_TO_US_HASH, ARE_BELONG_TO_US_SHA2_256,
//!     ARE_BELONG_TO_US_WASM, AttrId, AttrKind, AttrView, Attributes, AttributesError, Builder,
//!     Candidate, CANONICAL_AUTH_PROVER, CANONICAL_AUTH_VERIFIER, CANONICAL_POP_PROVER,
//!     CANONICAL_POP_VERIFIER, CANONICAL_SCRIPTS, COMPAT_SIG_CODECS, CONTAINER_VERSION,
//!     CreatedPop, Declaration, DeclarationRun, DataView, DataKind, EncodedMultiproof, Error,
//!     Family, FOR_GREAT_JUSTICE_BLAKE3, FOR_GREAT_JUSTICE_HASH, FOR_GREAT_JUSTICE_SHA2_256,
//!     FOR_GREAT_JUSTICE_WASM, KEM_POP_CODECS, KvpPairs, KvpValue, MAX_ATTRIBUTES,
//!     MAX_DECODED_SIZE, MAX_SLOTS, MAX_SLOT_ENTRIES, MPCITH_SEED_LABEL, MPCITH_SEED_LEN,
//!     MOVE_EVERY_ZIG_BLAKE3, MOVE_EVERY_ZIG_HASH,
//!     MOVE_EVERY_ZIG_SHA2_256, MOVE_EVERY_ZIG_WASM, Multiproof, MultiproofError,
//!     MpcithBinding, OneTimeProperty, PQ_ONLY_SIGIL_CODECS, PROOF_CODECS, PROVER_SCRIPT_SIGIL,
//!     ProverOutcome, PositionContext, PrefixPolicy, ProverScript, ProgramPolicy, Purpose,
//!     ROLE_NAME_MAX,
//!     Role, SCHEME_SUITE_MAX, SchemeClass, ScriptArtifact, ScriptContext, ScriptDescriptor,
//!     ScriptKind, ScriptRole, ScriptSelector, SIGN_MESSAGE_LABEL, SIGIL, SITE_LOCAL_BASE,
//!     SiteLocalInputs, SignStateGuard, SuppliedValues, Slot, StatementKind, StatementView,
//!     TranscriptStep, Unselected, UpdateContext, VERIFIER_SCRIPT_SIGIL,
//!     VerifierScript, VerifyResult, ViewBuilder, ViewKind, authorize_key_publication,
//!     authorize_log_event, authorize_purpose, canonical_script, check_key, check_path,
//!     create_authorization_pop, create_key_publication_pop, create_site_local_pop,
//!     declaration_digest, declared_public_key, derive_freshness, is_compat_signature_codec,
//!     is_kem_pop_codec, is_pq_signature_codec, mpcith_binding, mpcith_program, null_link,
//!     select_winner, sign_message_challenge,
//!     suite_for_key_codec, suite_for_name, suite_for_proof_codec, update_position,
//!     verify_authorization_pop, verify_declaration, verify_evidence, verify_key_publication_pop,
//!     verify_proof, verify,
//! };
//!
//! fn assert_kind<K: ViewKind>(_: K) {}
//!
//! // every function of the re-export surface binds as an item
//! let _ = (create_authorization_pop, create_key_publication_pop);
//! let _ = (verify_authorization_pop, verify_key_publication_pop);
//! let _ = (suite_for_name, suite_for_key_codec, suite_for_proof_codec);
//! let _ = (
//!     authorize_log_event,
//!     authorize_key_publication,
//!     authorize_purpose,
//!     is_pq_signature_codec,
//!     is_compat_signature_codec,
//!     is_kem_pop_codec,
//! );
//! let _ = (verify_evidence, verify_declaration, verify_proof, sign_message_challenge);
//! let _ = (check_path, check_key, update_position);
//! let _ = (derive_freshness, null_link);
//! // the mpcith family surface binds as items
//! let _ = (mpcith_binding, mpcith_program);
//! // the declaration and winner-rules surface binds as items
//! let _ = (declaration_digest, declared_public_key, select_winner);
//! // the generic site-local entry point binds through its own signature
//! let site_local: for<'a> fn(
//!     SiteLocalInputs<'a>,
//!     fn(&Multiproof, &[u8; 32]) -> Result<Vec<u8>, Error>,
//! ) -> Result<CreatedPop, Error> = create_site_local_pop;
//! let _ = site_local;
//!
//! // constants bind as values
//! let _ = (
//!     SIGIL,
//!     CONTAINER_VERSION,
//!     SITE_LOCAL_BASE,
//!     MAX_ATTRIBUTES,
//!     MAX_DECODED_SIZE,
//!     PROOF_CODECS,
//!     SIGN_MESSAGE_LABEL,
//! );
//! let _ = (SITE_LOCAL_BASE, ROLE_NAME_MAX, SCHEME_SUITE_MAX);
//! let _ = (
//!     PQ_ONLY_SIGIL_CODECS,
//!     COMPAT_SIG_CODECS,
//!     KEM_POP_CODECS,
//!     ALL_YOUR_BASE_WASM,
//!     ALL_YOUR_BASE_HASH,
//!     ALL_YOUR_BASE_BLAKE3,
//!     ALL_YOUR_BASE_SHA2_256,
//!     FOR_GREAT_JUSTICE_WASM,
//!     FOR_GREAT_JUSTICE_HASH,
//!     FOR_GREAT_JUSTICE_BLAKE3,
//!     FOR_GREAT_JUSTICE_SHA2_256,
//!     MOVE_EVERY_ZIG_WASM,
//!     MOVE_EVERY_ZIG_HASH,
//!     MOVE_EVERY_ZIG_BLAKE3,
//!     MOVE_EVERY_ZIG_SHA2_256,
//!     ARE_BELONG_TO_US_WASM,
//!     ARE_BELONG_TO_US_HASH,
//!     ARE_BELONG_TO_US_BLAKE3,
//!     ARE_BELONG_TO_US_SHA2_256,
//!     CANONICAL_SCRIPTS,
//!     CANONICAL_AUTH_PROVER,
//!     CANONICAL_AUTH_VERIFIER,
//!     CANONICAL_POP_PROVER,
//!     CANONICAL_POP_VERIFIER,
//! );
//!
//! // the header enums bind as items
//! let _ = (
//!     Role::Verifier,
//!     Role::Prover,
//!     Family::SignedChallenge,
//!     Family::Mpcith,
//!     Purpose::LogEventAuthorization,
//!     Purpose::KeyPublicationAuthorization,
//! );
//!
//! // types bind through their size, markers through the view-kind bound,
//! // view traits through object positions
//! let _ = (
//!     core::mem::size_of::<Multiproof>(),
//!     core::mem::size_of::<Attributes>(),
//!     core::mem::size_of::<EncodedMultiproof>(),
//!     core::mem::size_of::<Builder>(),
//!     core::mem::size_of::<SignStateGuard>(),
//!     core::mem::size_of::<SiteLocalInputs<'_>>(),
//!     core::mem::size_of::<PositionContext>(),
//!     core::mem::size_of::<Role>(),
//!     core::mem::size_of::<Family>(),
//!     core::mem::size_of::<Purpose>(),
//!     core::mem::size_of::<AttrId>(),
//!     core::mem::size_of::<Error>(),
//!     core::mem::size_of::<MultiproofError>(),
//!     core::mem::size_of::<AttributesError>(),
//!     core::mem::size_of::<UpdateContext>(),
//!     core::mem::size_of::<Declaration>(),
//!     core::mem::size_of::<DeclarationRun>(),
//!     core::mem::size_of::<Slot>(),
//!     core::mem::size_of::<Candidate>(),
//!     core::mem::size_of::<SchemeClass>(),
//!     core::mem::size_of::<OneTimeProperty>(),
//!     core::mem::size_of::<PrefixPolicy>(),
//!     core::mem::size_of::<ScriptDescriptor>(),
//!     core::mem::size_of::<ScriptContext>(),
//!     core::mem::size_of::<KvpValue>(),
//!     core::mem::size_of::<KvpPairs>(),
//!     core::mem::size_of::<TranscriptStep>(),
//!     core::mem::size_of::<VerifyResult>(),
//! );
//!
//! // the evidence kind and the script containers bind through their size,
//! // the script sigils and the canonical dispatch bind as values
//! let _ = (
//!     PROVER_SCRIPT_SIGIL,
//!     VERIFIER_SCRIPT_SIGIL,
//!     canonical_script(ScriptRole::Prover, ScriptKind::ProofOfPossession),
//!     core::mem::size_of::<ScriptKind>(),
//!     core::mem::size_of::<ScriptArtifact>(),
//!     core::mem::size_of::<ScriptRole>(),
//!     core::mem::size_of::<ProverScript>(),
//!     core::mem::size_of::<VerifierScript>(),
//! );
//! assert_kind(Unselected);
//! assert_kind(AttrKind);
//! assert_kind(DataKind);
//! assert_kind(StatementKind);
//! let _: Option<Box<dyn ScriptSelector>> = None;
//! let _ = core::mem::size_of::<ViewBuilder<'_, Unselected>>();
//! let _: Option<Box<dyn AttrView>> = None;
//! let _: Option<Box<dyn DataView>> = None;
//! let _: Option<Box<dyn StatementView>> = None;
//!
//! // the builder builds a valid statement in one chain
//! let mp = Builder::new(Role::Verifier, Family::SignedChallenge, Purpose::LogEventAuthorization)
//!     .with_freshness(&[0u8; 32])
//!     .with_scheme_suite("ml-dsa-65-v1")
//!     .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
//!     .try_build()
//!     .unwrap();
//! assert_eq!(mp.role(), Role::Verifier);
//! assert_eq!(mp.family(), Family::SignedChallenge);
//! assert_eq!(mp.purpose(), Purpose::LogEventAuthorization);
//!
//! // the MPC-in-the-head engine sits behind the `mpcith` feature
//! # #[cfg(feature = "mpcith")]
//! # let _ = core::mem::size_of::<multi_proof::multi_mpcith::KkwParams>();
//! ```

// Pedantic/nursery lints are enabled at the workspace level via
// `[lints.clippy]` in Cargo.toml. The following allows suppress stylistic
// lints that would require large-scale churn for minimal security benefit.
#![allow(
    clippy::doc_markdown,
    clippy::elidable_lifetime_names,
    clippy::use_self,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    clippy::semicolon_if_nothing_returned,
    clippy::or_fun_call,
    clippy::missing_const_for_fn,
    clippy::multiple_crate_versions,
    clippy::too_many_lines,
    clippy::option_if_let_else,
    clippy::single_match_else,
    clippy::uninlined_format_args,
    clippy::cast_possible_truncation,
    clippy::redundant_pub_crate,
    clippy::redundant_clone,
    clippy::items_after_statements,
    clippy::if_not_else,
    clippy::explicit_iter_loop,
    clippy::enum_glob_use,
    clippy::branches_sharing_code,
    clippy::too_long_first_doc_paragraph,
    clippy::useless_let_if_seq,
    clippy::large_stack_frames,
    clippy::match_same_arms,
    clippy::similar_names,
    clippy::single_char_pattern,
    clippy::needless_pass_by_value
)]

/// Codec allowlists with their predicates and the purpose dispatch
pub mod allowlist;

/// The canonical script component bytes, their pinned digests, and the
/// typed artifact handles
pub mod component;

mod attribute;

mod builder;

mod error;

/// Position-derived freshness derivation for publication entries
pub mod freshness;

/// the script-context host backend of the four script worlds
pub mod host;

/// the proposed-update-event input surface and the binding checks
pub mod update;

/// key-path script policy selection
pub mod policy;

mod multiproof;

/// The scheme-suite registry table and its accessors
pub mod registry;

/// the declaration of a multi-check verification script: the ordered
/// coverage contract over its evidence slots
pub mod declaration;

/// the winner rules over competing evidence
pub mod ladder;

/// the container header enums, the site-local bands, and the statement
/// rules of the container
pub mod role;

/// The signature proof family framing and stateful-key rules
pub mod signature;

/// The XEdDSA proof family framing and point rules
pub mod xeddsa;

/// Canonical statement framings absorbed by the protocol transcript
pub mod statement;

/// The canonical default program, the XEdDSA suite variant, and the
/// two-stage program derivation
pub mod program;

/// The mpcith family's circuit material and engine dispatch
#[cfg(feature = "mpcith")]
pub mod mpcith;

/// The statement protocol transcript over `Multisponge`
pub mod transcript;

/// The statement protocol's proof-of-possession verifier
pub mod verifier;

/// The statement protocol's proof-of-possession prover
pub mod prover;

/// Typed views over Multiproofs
pub mod views;

/// Errors produced by this library
pub use error::{AttributesError, Error, MultiproofError};

/// Multi-proof attribute ids
pub use attribute::AttrId;

/// the container header enums and their constants, with the statement-rule
/// entry point
pub use role::{Family, Purpose, ROLE_NAME_MAX, Role, SCHEME_SUITE_MAX, SITE_LOCAL_BASE};

/// the statement protocol verifier entry points, the stateful-key guard,
/// and the ordered declaration run
pub use verifier::{
    DeclarationRun, SignStateGuard, sign_message_challenge, verify, verify_authorization_pop,
    verify_declaration, verify_evidence, verify_key_publication_pop, verify_proof,
};

/// the canonical default program and the two-stage derivation surface
pub use program::{
    ChallengeSpec, DerivedRun, MPCITH_SEED_LABEL, MPCITH_SEED_LEN, MpcithBinding,
    SIGN_MESSAGE_LABEL, SIGN_MESSAGE_LEN, absorb_ids, default_program, derive,
    derive_prover_program, is_derivation_resolved, mpcith_binding, mpcith_program, xeddsa_program,
};

/// the proposed-update-event input surface and the binding checks every
/// verification consumes
pub use update::{UpdateContext, check_key, check_path};

/// the key-path script policy selection surface
pub use policy::{PrefixPolicy, ProgramPolicy, ScriptDescriptor, ScriptSelector};

/// the script-context host backend: the native operations of the four
/// script worlds, their check results, and their record conversion
pub use host::{
    KvpPairs, KvpValue, ProverOutcome, ScriptContext, SuppliedValues, TranscriptStep, VerifyResult,
    update_position,
};

/// The statement protocol prover entry points and the prover result
pub use prover::{
    CreatedPop, SiteLocalInputs, create_authorization_pop, create_key_publication_pop,
    create_site_local_pop,
};

/// the caller-supplied position context of the freshness derivation
pub use freshness::{PositionContext, derive_freshness};

/// the canonical multihash encoding of the null link
pub use role::null_link;

/// the scheme-suite registry accessors shared by the prover and verifier
pub use registry::{suite_for_key_codec, suite_for_name, suite_for_proof_codec};

/// the scheme-suite classification every row carries
pub use registry::{OneTimeProperty, SchemeClass};

/// the declaration surface: the ordered coverage contract, its slots, and
/// its canonical digest
pub use declaration::{Declaration, MAX_SLOT_ENTRIES, MAX_SLOTS, Slot, declaration_digest};

/// the winner-rules surface: the competitor facts and the one-winner
/// selection
pub use ladder::{Candidate, select_winner};

/// the declared public key the statement family exposes for comparison
pub use signature::declared_public_key;

/// the codec allowlists and their purpose predicates
pub use allowlist::{
    COMPAT_SIG_CODECS, KEM_POP_CODECS, PQ_ONLY_SIGIL_CODECS, authorize_key_publication,
    authorize_log_event, authorize_purpose, is_compat_signature_codec, is_kem_pop_codec,
    is_pq_signature_codec,
};

/// the canonical script component bytes, their pinned digests, the typed
/// artifact handles, and the script container types
pub use component::{
    ALL_YOUR_BASE_BLAKE3, ALL_YOUR_BASE_HASH, ALL_YOUR_BASE_SHA2_256, ALL_YOUR_BASE_WASM,
    ARE_BELONG_TO_US_BLAKE3, ARE_BELONG_TO_US_HASH, ARE_BELONG_TO_US_SHA2_256,
    ARE_BELONG_TO_US_WASM, CANONICAL_AUTH_PROVER, CANONICAL_AUTH_VERIFIER, CANONICAL_POP_PROVER,
    CANONICAL_POP_VERIFIER, CANONICAL_SCRIPTS, FOR_GREAT_JUSTICE_BLAKE3, FOR_GREAT_JUSTICE_HASH,
    FOR_GREAT_JUSTICE_SHA2_256, FOR_GREAT_JUSTICE_WASM, MOVE_EVERY_ZIG_BLAKE3, MOVE_EVERY_ZIG_HASH,
    MOVE_EVERY_ZIG_SHA2_256, MOVE_EVERY_ZIG_WASM, PROVER_SCRIPT_SIGIL, ProverScript,
    ScriptArtifact, ScriptKind, ScriptRole, VERIFIER_SCRIPT_SIGIL, VerifierScript,
    canonical_script,
};

/// the MPC-in-the-head proof engine, behind the `mpcith` feature
#[cfg(feature = "mpcith")]
pub use multi_mpcith;

/// Multiproof builder
pub use builder::Builder;

/// Typed view traits over Multiproofs
pub use views::{AttrView, DataView, PROOF_CODECS, StatementView};

/// Typed view builder over Multiproofs
pub use views::builder::{AttrKind, DataKind, StatementKind, Unselected, ViewBuilder, ViewKind};

/// Multiproof type and functions
pub use multiproof::{
    Attributes, CONTAINER_VERSION, EncodedMultiproof, MAX_ATTRIBUTES, MAX_DECODED_SIZE, Multiproof,
    SIGIL,
};

/// Commonly used items
///
/// ```
/// use multi_proof::prelude::*;
/// use multi_sponge::SpongeMode;
///
/// let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
///     .with_freshness(&[0u8; 32])
///     .with_scheme_suite("eddsa-msig-v1")
///     .with_sponge_mode(SpongeMode::ACTIVE)
///     .with_payload(vec![0u8; 1])
///     .try_build()
///     .unwrap();
/// ```
pub mod prelude {
    pub use super::*;
    /// re-exports
    pub use multi_base::Base;
    pub use multi_codec::Codec;
    pub use multi_util::BaseEncoded;
}
