// SPDX-License-Identifier: Apache-2.0
//! The error of the sealed VBARE form.

/// The error of the sealed VBARE form.
///
/// The sealed form of the container rejects through the
/// [`Error`] of the crate: the framing rejections of the
/// envelope ride the [`Wire`](crate::Error::Wire) variant, whose
/// payload is the `WireError` of multi-util, and the open validation
/// rejects the container rules through the crate variants the
/// multiformats decoder already carries, from
/// [`InvalidValue0`](crate::Error::InvalidValue0) to
/// [`InstructionNotInSchema`](crate::Error::InstructionNotInSchema).
pub use crate::error::Error;
