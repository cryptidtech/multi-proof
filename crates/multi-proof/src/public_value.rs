// SPDX-License-Identifier: Apache-2.0

//! The public values of a Multiproof: bytes or references.
//!
//! `push(i)` pushes the value at index `i` of the ordered public-value
//! list. A bytes value pushes its bytes unchanged, and a reference pushes
//! the bytes that the `Context` resolves for its name, or stops the run
//! with an error when the name does not resolve.

use crate::error::Error;

/// The maximum length of one reference name, in octets.
pub const MAX_REFERENCE_LEN: usize = 256;

/// A validated reference: a UTF-8 name of at most 256 octets.
///
/// This crate and the container wire give a reference no meaning. A
/// `Context` defines its own name space, and it documents how each name
/// resolves.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference(String);

impl Reference {
    /// Validate and build a reference from its name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReferenceTooLarge`] for a name above
    /// [`MAX_REFERENCE_LEN`] octets.
    pub fn new(name: String) -> Result<Self, Error> {
        if name.len() > MAX_REFERENCE_LEN {
            return Err(Error::ReferenceTooLarge {
                len: name.len(),
                max: MAX_REFERENCE_LEN,
            });
        }
        Ok(Self(name))
    }

    /// The reference name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for Reference {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::ops::Deref for Reference {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// One entry of the ordered public-value list of a Multiproof.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicValue {
    /// the bytes themselves: a `push` of this value pushes them unchanged
    Bytes(Vec<u8>),
    /// the name of the value that the `Context` resolves when a `push` of
    /// this value runs
    Reference(Reference),
}
