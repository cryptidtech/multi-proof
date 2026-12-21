// SPDX-License-Identifier: Apache-2.0

//! The error of the sealed VBARE form.

use thiserror::Error;

/// An error of the sealed VBARE form.
///
/// A sealed input carries its rejection rules in the `vbare` runtime: a
/// truncated input, trailing bytes, a varuint that is not in its shortest
/// form, a varuint above 64 bits, an unknown union member, or a schema
/// version the reader does not support. A purpose or a family whose own
/// sealed framing rejects reports the same runtime error, with the detail
/// the consumer `open` names. The error carries the boxed runtime error,
/// so it derives only `Debug`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WireError {
    /// A sealed message does not decode.
    #[error("the sealed message does not decode: {0}")]
    Decode(#[from] ::vbare::DecodeError),

    /// A value does not encode: the output carries fewer octets than the
    /// value needs.
    #[error("the value does not encode: {0}")]
    Encode(#[from] ::vbare::EncodeError),
}
