// SPDX-License-Identifier: Apache-2.0
//! # multi-proof
//!
//! Proof-of-possession evidence objects. The crate hosts the self-describing
//! `Multiproof` container, its attribute table and roles, the scheme-suite
//! registry and allowlists that gate proof-system and key-codec activation,
//! the typed view layer over container contents, and the prover and verifier
//! APIs for the supported proof families.
//!
//! Companion crates in the workspace: `multi-transcript` supplies the
//! absorb-challenge statement transcript and `multi-mpcith` supplies the
//! MPC-in-the-head proof engine. Neither sibling holds framing or policy;
//! this crate owns both.
//!
//! ## The Multiproof container
//!
//! The `Multiproof` carries a proof-system codec, a comment, and an ordered
//! set of typed attributes. It encodes as
//!
//! ```text
//! <multiproof> ::= 0xd01330 <varuint proof-system codec> <varbytes comment>
//!                  <varuint num attributes> (<varuint attribute id> <varbytes attribute value>)+
//! ```
//!
//! The attribute ids and their value encodings are fixed by
//! [`attribute::AttrId`]. Attributes sort canonically by id, so the wire
//! form is a canonical encoding of the content.
//!
//! ### Building and decoding a Multiproof
//!
//! ```rust
//! use multi_proof::Builder;
//! use multi_codec::Codec;
//! use multi_transcript::TranscriptMode;
//!
//! let mp = Builder::new(Codec::EddsaMsig)
//!     .with_comment("example")
//!     .with_proof_data(&[0u8; 64])
//!     .with_proof_role(0)
//!     .with_freshness(&[0u8; 32])
//!     .with_scheme_suite("eddsa-msig-v1")
//!     .with_transcript_mode(TranscriptMode::ACTIVE)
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
//! - **`serde`** (default): serde serialization, human-readable via named
//!   fields and binary via the canonical wire bytes
//! - **`fips`**: SHA2-256 canonical relay pin hash and SHAKE256 transcript
//!   duplex instead of the blake3 and Keccak-f1600 defaults
//! - **`compat`**: six classic signature codecs additionally authorized
//!   alongside the post-quantum defaults
//! - **`mpcith`** (default): the MPC-in-the-head proof engine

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

/// Codec allowlists with their predicates and the authorization policy
pub mod allowlist;

/// The canonical relay component bytes and their pinned digests
pub mod component;

mod attribute;

mod builder;

mod error;

/// Position-derived freshness derivation for publication entries
pub mod freshness;

mod multiproof;

/// The scheme-suite registry table and its accessors
pub mod registry;

mod role;

/// The signature proof family framing and stateful-key rules
pub mod signature;

/// The XEdDSA proof family framing and point rules
pub mod xeddsa;

/// Canonical statement framings absorbed by the protocol transcript
pub mod statement;

/// The statement protocol transcript over `Multitranscript`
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

/// Multi-proof proof roles with their table constants
pub use role::{ProofRole, ROLE_NAME_MAX, ROLE_SITE_LOCAL_BASE, SCHEME_SUITE_MAX};

/// The statement protocol verifier entry points and the stateful-key guard
pub use verifier::{SignStateGuard, verify_authorization_pop, verify_key_publication_pop};

/// The statement protocol prover entry points and the prover result
pub use prover::{CreatedPop, create_authorization_pop, create_key_publication_pop};

/// Multiproof builder
pub use builder::Builder;

/// Typed view traits over Multiproofs
pub use views::{AttrView, DataView, PROOF_CODECS, StatementView};

/// Typed view builder over Multiproofs
pub use views::builder::{AttrKind, DataKind, StatementKind, Unselected, ViewBuilder, ViewKind};

/// Multiproof type and functions
pub use multiproof::{
    Attributes, EncodedMultiproof, MAX_ATTRIBUTES, MAX_DECODED_SIZE, Multiproof, SIGIL,
};

/// Serde serialization
#[cfg(feature = "serde")]
pub mod serde;

/// Commonly used items
///
/// ```
/// use multi_proof::prelude::*;
///
/// let mp = Builder::new(Codec::EddsaMsig)
///     .with_proof_data(&[0u8; 64])
///     .with_proof_role(0)
///     .with_freshness(&[0u8; 32])
///     .with_scheme_suite("eddsa-msig-v1")
///     .with_transcript_mode(multi_transcript::TranscriptMode::ACTIVE)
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
