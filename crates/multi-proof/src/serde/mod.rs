// SPDX-License-Identifier: Apache-2.0

//! Serde (de)serialization for the Multiproof container.
//!
//! The `multiformats` feature gives the multiformats form, and the
//! `vbare` feature gives the sealed VBARE form. A build with no `serde`
//! feature carries both forms in their wire modules and no serde form.
//! The `serde` feature needs exactly one wire form: `serde` with
//! neither or both of `multiformats` and `vbare` does not compile.
//!
//! A human-readable serializer gets a struct of exactly five named
//! fields: the purpose and the family, each within the serde form of
//! its own type, whatever the wire form (under `multiformats` through
//! the blanket `MultiformatsValue` bound of the value, and under `vbare`
//! next to the `VbareValue` impl of the value); the full table
//! of public values, as externally tagged entries whose byte strings
//! are multibase-encoded under base58btc; the verifier transcript, as
//! the multibase string of the active-form bytes of the transcript; and
//! the prover transcript, as the same string form or `null` when the
//! container carries no prover transcript. Under `multiformats` the
//! active-form bytes of a transcript are the transcript wire, and under
//! `vbare` they are the sealed bytes of the transcript. The
//! public-value field carries the value-0 hash sigil of the container
//! as its first entry, so the field pins the whole table of the
//! container: the deserializer strips the sigil entry and names it
//! through the builder again.
//!
//! A binary serializer gets one byte string: the canonical container
//! bytes of the active form. Under `multiformats` those are the bytes
//! of [`Multiproof::encode`](crate::Multiproof::encode), and the binary
//! form carries the container rules of the strict form, so every serde
//! form accepts exactly the containers the wire accepts. Under `vbare`
//! those are the sealed bytes of
//! [`Multiproof::seal`](crate::Multiproof::seal), and the binary decode
//! runs through [`Multiproof::open`](crate::Multiproof::open).
//!
//! The readable form with an empty prover transcript carries `null`.
//! A readable format with no null, like toml, cannot carry it: such a
//! round trip covers the containers with proof data, and the binary
//! form carries the containers with an empty prover transcript.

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

#[cfg(feature = "serde")]
mod readable;

/// one readable public-value entry: the bytes as a multibase string or
/// the reference by name
///
/// The externally tagged form gives one entry shape per variant:
/// `{"bytes": <multibase>}` or `{"reference": <name>}`. A second key in
/// one entry rejects on the deserialization, and so does every key
/// outside the two.
#[cfg(feature = "serde")]
pub(crate) use readable::ReadableValue;
