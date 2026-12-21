// SPDX-License-Identifier: Apache-2.0

//! # multi-proof-wire
//!
//! The versioned BARE (VBARE) wire forms of the Multiproof transcript and
//! of the Multiproof container. The crate carries the schema sources under
//! `schemas`, and the build script compiles them into the [`generated`]
//! module of `OUT_DIR`.
//!
//! One sealed message is the schema version as a little-endian `u16` of two
//! bytes, and then the BARE body. The [`Versioned`] envelope of each
//! top-level schema type gives the framing: [`TranscriptVersioned`] for the
//! instruction list of one Multiproof, and [`MultiproofVersioned`] for the
//! container. The envelope rejects a truncated input, trailing bytes, a
//! varuint that is not in its shortest form, a varuint above 64 bits, and
//! an unsupported version, so one sealed byte string carries one value.
//!
//! ```
//! use multi_proof_wire::{transcript_v1, TranscriptVersioned, Versioned};
//!
//! let transcript = transcript_v1::Transcript {
//!     instructions: vec![transcript_v1::Instruction::Pop],
//! };
//! let sealed = TranscriptVersioned::seal_to_vec(&transcript, TranscriptVersioned::LATEST)
//!     .unwrap();
//! assert_eq!(&sealed[..2], &TranscriptVersioned::LATEST.to_le_bytes());
//! let opened =
//!     TranscriptVersioned::deserialize_with_embedded_version(&sealed).unwrap();
//! assert_eq!(opened, transcript);
//! ```

/// The schema modules the build script writes into `OUT_DIR`, one module
/// per schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents, it carries the `unsafe`
/// trait implementations of the wire markers, and clippy flags parts of it,
/// so the allow list is scoped to it.
#[allow(missing_docs, unsafe_code, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `transcript` folder: the Multiproof
/// transcript
pub use generated::transcript_v1;

/// The generated schema module of the `multiproof` folder: the Multiproof
/// container
pub use generated::multiproof_v1;

pub mod error;
pub use error::WireError;

/// The versioned envelopes, one per top-level schema type
pub mod versioned;
pub use versioned::{MultiproofVersioned, TranscriptVersioned};

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on the envelope enums come from it
pub use ::vbare::Versioned;
