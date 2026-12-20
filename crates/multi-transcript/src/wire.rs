// SPDX-License-Identifier: Apache-2.0

//! Shared varuint wire helpers of the transcript.
//!
//! Every varuint of the transcript wire is the unsigned-varint framing of
//! `multi-trait`, and the decode helpers additionally enforce the
//! canonical minimal-length form: the decoded value re-encodes to exactly
//! the octets it was decoded from, and any padding, any overlong form, and
//! any trailing continuation reject.

use crate::error::Error;
use multi_trait::{EncodeInto, TryDecodeFrom};

/// map a shared varuint decode failure to the transcript error: an input
/// that ends inside the varuint truncates, and every other failure — an
/// overlong non-minimal form or an overfull one — is a non-canonical
/// encoding
fn map_varint_error(error: multi_trait::Error) -> Error {
    match error {
        multi_trait::Error::UnsignedVarintDecode {
            source: unsigned_varint::decode::Error::Insufficient,
            ..
        } => Error::Truncated,
        _ => Error::NonCanonicalVarint,
    }
}

/// Decode one canonical minimal-length varuint; returns the value and the
/// slice after it.
///
/// # Errors
///
/// Returns [`Error::Truncated`] when the input ends inside the varuint, and
/// [`Error::NonCanonicalVarint`] when the encoding is not minimal-length.
pub(crate) fn decode_varu64(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let (value, rest) = u64::try_decode_from(bytes).map_err(map_varint_error)?;
    if value.encode_into() != bytes[..bytes.len() - rest.len()] {
        return Err(Error::NonCanonicalVarint);
    }
    Ok((value, rest))
}

/// Decode one canonical minimal-length varuint into a `usize`; returns the
/// value and the slice after it.
///
/// # Errors
///
/// Returns the errors of [`decode_varu64`], plus [`Error::Truncated`] when
/// the value does not fit the platform's `usize`.
pub(crate) fn decode_varusize(bytes: &[u8]) -> Result<(usize, &[u8]), Error> {
    let (value, rest) = decode_varu64(bytes)?;
    let value = usize::try_from(value).map_err(|_| Error::Truncated)?;
    Ok((value, rest))
}
