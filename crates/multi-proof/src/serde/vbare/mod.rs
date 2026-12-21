// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of the container: the versioned BARE
//! schema of the `multiproof_v1` module.
//!
//! The schema source lives in the crate's `schemas/vbare/multiproof`
//! directory, which the build script compiles into the [`generated`]
//! module of `OUT_DIR`. One sealed message is the schema version as a
//! little-endian `u16` of two bytes, and then the BARE body. The
//! [`Versioned`] envelope of [`MultiproofVersioned`] gives the framing,
//! and it rejects a truncated input, trailing bytes, a varuint that is
//! not in its shortest form, a varuint above 64 bits, and an unsupported
//! version, so one sealed byte string carries one value.
//!
//! The schema of the `multiproof` folder is self-contained: it carries
//! its own copy of the `Instruction` union and of the `Transcript` type
//! that the `multi-transcript` schemas define, because a schema file
//! holds no cross-crate copy. A test of the crate pins the equality of
//! the two union definitions.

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

/// The generated schema module of the `multiproof` folder: the Multiproof
/// container
pub use generated::multiproof_v1;

/// The versioned envelopes, one per top-level schema type
pub mod versioned;
pub use versioned::MultiproofVersioned;

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on [`MultiproofVersioned`] come from it
pub use ::vbare::Versioned;

/// The schema version of the sealed form: the `v1.bare` schema of the
/// `multiproof` folder
///
/// [`Multiproof::seal`](crate::Multiproof::seal) writes this version
/// behind the two-byte header, and
/// [`Multiproof::open`](crate::Multiproof::open) rejects every other
/// version.
pub const SCHEMA_VERSION: u16 = MultiproofVersioned::LATEST;
