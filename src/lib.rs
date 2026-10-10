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

mod attribute;
mod builder;
mod error;
mod multiproof;
mod role;

/// Errors produced by this library
pub use error::{AttributesError, Error, MultiproofError};

/// Multi-proof attribute ids
pub use attribute::AttrId;

/// Multi-proof proof roles with their table constants
pub use role::{ProofRole, ROLE_NAME_MAX, ROLE_SITE_LOCAL_BASE, SCHEME_SUITE_MAX};

/// Multiproof builder
pub use builder::Builder;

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
