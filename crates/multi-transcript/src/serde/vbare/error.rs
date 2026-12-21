// SPDX-License-Identifier: Apache-2.0
//! The error of the sealed VBARE form.

/// The error of the sealed VBARE form.
///
/// The sealed form of the transcript rejects through two surfaces: the
/// framing rejections of the envelope ride the
/// [`DecodeError`](::vbare::DecodeError) of the `vbare` runtime — a
/// truncated input, trailing bytes, a varuint that is not in its
/// shortest form, a varuint above 64 bits, an unknown union tag, and an
/// unsupported schema version — and the conversions of the body reject
/// the role rules and the instruction-set rules through
/// [`Error`], from
/// [`ValueIndexTooLarge`](crate::Error::ValueIndexTooLarge) to
/// [`InvalidThreshold`](crate::Error::InvalidThreshold).
pub use crate::error::Error;
