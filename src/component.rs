// SPDX-License-Identifier: Apache-2.0

//! The canonical `all-your-base` relay component
//!
//! The relay is thin by construction: it carries no cryptography, it only
//! self-identifies a container header as a key-publication multiproof and
//! delegates to the host's verifier through the `pop` imports of
//! `wit/pop.wit`. The guest source lives in `components/all-your-base/`, a
//! Cargo project outside the workspace membership that builds for the
//! `wasm32-wasip2` target.
//!
//! The committed bytes at `components/all-your-base.wasm` are immutable
//! content: a byte change takes a crate release and a pass of `make check`,
//! which rebuilds the guest and byte-compares the rebuilt component against
//! the committed bytes. The bytes sit outside the guest package directory,
//! because cargo packages only the files of a parent package that live
//! outside sub-package directories.
//!
//! ## The pin hashes
//!
//! The build script computes the blake3-256 and SHA2-256 digests of the
//! committed bytes and pins them as constants here. A verifying
//! implementation computes the digest of the bytes it is about to
//! instantiate and compares against [`ALL_YOUR_BASE_HASH`] before
//! instantiation, so a component the verifier does not publish cannot enter
//! its verification path.
//!
//! The [`fips`](crate) feature switches the active pin hash: the default is
//! the blake3 value, and under `fips` it is the SHA2-256 value. The
//! companion constants [`ALL_YOUR_BASE_BLAKE3`] and [`ALL_YOUR_BASE_SHA2_256`]
//! stay available in every configuration, so a verifier can pin either form.

include!(concat!(env!("OUT_DIR"), "/component_hashes.rs"));

/// the committed `all-your-base` relay component bytes
///
/// The path is relative to this file, so the constant survives any build
/// directory layout; the bytes are the exact content `make check` guards.
pub const ALL_YOUR_BASE_WASM: &[u8] =
    include_bytes!("../components/all-your-base.wasm");

/// the active pin hash of the committed component bytes: blake3-256
#[cfg(not(feature = "fips"))]
pub const ALL_YOUR_BASE_HASH: [u8; 32] = ALL_YOUR_BASE_BLAKE3;

/// the active pin hash of the committed component bytes: SHA2-256 under the
/// `fips` feature
#[cfg(feature = "fips")]
pub const ALL_YOUR_BASE_HASH: [u8; 32] = ALL_YOUR_BASE_SHA2_256;
