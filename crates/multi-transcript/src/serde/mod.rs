// SPDX-License-Identifier: Apache-2.0

//! The wire forms and the serde traits of [`crate::Transcript`]
//!
//! Each wire form lives in its own module, behind its own feature:
//!
//! - `multiformats` (the `multiformats` feature): the canonical varuint
//!   wire of a `Transcript` (the instruction count, then one tagged
//!   instruction per entry, with the immediate operands), in the
//!   `serde::multiformats` module.
//! - `vbare` (the `vbare` feature): the sealed VBARE wire of a
//!   `Transcript`, with the versioned envelope and its conversions, in
//!   the `serde::vbare` module.
//!
//! A build with `multiformats` and `vbare` together carries both wire
//! forms, but it carries no `serde` form: the `Serialize` and
//! `Deserialize` impls (the `serde` feature) need exactly one wire form, so
//! a build with `serde` and neither or both of `multiformats` and `vbare`
//! does not compile.
//!
//! A human-readable serializer gets a struct of two named fields: the
//! role, as its display name, and the transcript, as the multibase string
//! of the active-form bytes of the transcript. A binary serializer gets
//! one byte string: the varuint role id followed by the active-form bytes.
//! The payload carries the role, because the wire of either form names no
//! role.

#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

/// The multiformats wire forms
#[cfg(feature = "multiformats")]
pub mod multiformats;

/// The sealed VBARE wire forms
#[cfg(feature = "vbare")]
pub mod vbare;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod de;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod ser;
