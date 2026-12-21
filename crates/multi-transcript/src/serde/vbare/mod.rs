// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of the transcript: the versioned BARE
//! schema of the shared instruction table, one union member per
//! instruction.
//!
//! The schema source lives in the crate's `schemas/vbare/transcript`
//! directory, which the build script compiles into the [`generated`]
//! module of `OUT_DIR`. One sealed message is the schema version as a
//! little-endian `u16` of two bytes, and then the BARE body. The
//! [`Versioned`] envelope of [`TranscriptVersioned`] gives the framing,
//! so a consumer opens its own sealed inputs through that envelope, and
//! converts the body under its role. The envelope rejects a truncated
//! input, trailing bytes, a varuint that is not in its shortest form, a
//! varuint above 64 bits, and an unsupported version, so one sealed byte
//! string carries one value.
//!
//! [`Transcript::seal`](crate::Transcript::seal) writes the sealed bytes
//! of one transcript, and the module exposes the schema module and the
//! envelope, so a consumer opens its own sealed inputs. The VBARE form
//! carries no container sigil frame and no container version, so the
//! bytes of the two forms differ.

use ::vbare::Wire;

/// The schema modules the build script writes into `OUT_DIR`, one module
/// per schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents and clippy flags parts of it,
/// so the allow list is scoped to it.
#[allow(missing_docs, unsafe_code, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `transcript` folder: the Multiproof
/// transcript
pub use generated::transcript_v1;

/// The versioned envelopes, one per top-level schema type
pub mod versioned;
pub use versioned::TranscriptVersioned;

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on [`TranscriptVersioned`] come from it
pub use ::vbare::Versioned;

/// The schema version of the sealed form: the `v1.bare` schema of the
/// `transcript` folder
///
/// [`Transcript::seal`](crate::Transcript::seal) writes this version behind
/// the two-byte header.
pub const SCHEMA_VERSION: u16 = TranscriptVersioned::LATEST;

impl<S: crate::InstructionSet> crate::Transcript<S> {
    /// The sealed VBARE bytes of the transcript.
    ///
    /// The bytes are the schema version as a little-endian `u16` of two
    /// bytes, and then the BARE body of the `transcript` schema, exactly
    /// the bytes [`TranscriptVersioned::seal_to_vec`] writes at
    /// [`SCHEMA_VERSION`]. This is the form wire of the binary serde form
    /// with the `vbare` feature; the multiformats form carries its own
    /// bytes.
    #[must_use]
    pub fn seal(&self) -> Vec<u8> {
        let wire = super::transcript_v1::Transcript::from(self);
        let mut sealed = Vec::with_capacity(TranscriptVersioned::sealed_len(&wire));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        // The encoding of the body writes into the growing sink of the
        // runtime, and the newest schema version needs no conversion, so
        // the seal at the newest schema version cannot fail.
        <transcript_v1::TranscriptWire as ::vbare::Wire>::encode(&wire, &mut sealed);
        sealed
    }
}
