// SPDX-License-Identifier: Apache-2.0

//! The readable entries of the table of public values.
//!
//! One readable entry of the public-value field carries its bytes as a
//! multibase string under base58btc, or the reference by its UTF-8 name,
//! in both wire forms of the container.

/// one readable public-value entry: the bytes as a multibase string or
/// the reference by name
///
/// The externally tagged form gives one entry shape per variant:
/// `{"bytes": <multibase>}` or `{"reference": <name>}`. A second key in
/// one entry rejects on the deserialization, and so does every key
/// outside the two.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ReadableValue {
    Bytes(String),
    Reference(String),
}
