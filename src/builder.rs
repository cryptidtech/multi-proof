// SPDX-License-Identifier: Apache-2.0

//! The constructor of a [`Multiproof`].
//!
//! The fields of a Multiproof are private and [`Builder`] is the one
//! constructor: every container the builder produces carries a transcript
//! that fits its role, public values inside their caps, and a purpose and
//! a family the container user validates through their own types.

use crate::error::Error;
use crate::multiproof::{MAX_PUBLIC_VALUE_LEN, MAX_PUBLIC_VALUES, Multiproof};
use crate::public_value::{MAX_REFERENCE_LEN, PublicValue};
use crate::role::Role;
use multi_trait::EncodeInto;

/// The step-by-step constructor of one Multiproof container.
///
/// # Examples
///
/// ```
/// use multi_proof::{Builder, PublicValue, Role};
/// use multi_transcript::{Instruction, ValueIndex};
///
/// let multiproof = Builder::new(1u8, 0u8)
///     .role(Role::Prover)
///     .public_values(vec![
///         PublicValue::Bytes(b"sign-message".to_vec()),
///         PublicValue::Bytes(b"0x40".to_vec()),
///         PublicValue::Bytes(b"handle".to_vec()),
///     ])
///     .transcript(vec![
///         Instruction::Push(ValueIndex::new(0)),
///         Instruction::Push(ValueIndex::new(1)),
///         Instruction::Squeeze,
///         Instruction::Push(ValueIndex::new(2)),
///         Instruction::Sign,
///     ])
///     .try_build()
///     .unwrap();
/// assert_eq!(multiproof.role(), Role::Prover);
/// ```
#[derive(Debug, Clone)]
pub struct Builder<P, F> {
    role: Role,
    purpose: P,
    family: F,
    public_values: Vec<PublicValue>,
    instructions: Vec<multi_transcript::Instruction>,
}

impl<P, F> Builder<P, F>
where
    P: Clone + core::fmt::Debug + Eq + EncodeInto,
    F: Clone + core::fmt::Debug + Eq + EncodeInto,
{
    /// Start a builder with the purpose and family of the container.
    ///
    /// The role starts at [`Role::Verifier`] and changes with
    /// [`Builder::role`].
    #[must_use]
    pub fn new(purpose: P, family: F) -> Self {
        Self {
            role: Role::Verifier,
            purpose,
            family,
            public_values: Vec::new(),
            instructions: Vec::new(),
        }
    }

    /// Set the role of the container.
    #[must_use]
    pub fn role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }

    /// Set the ordered public values of the container.
    #[must_use]
    pub fn public_values(mut self, public_values: Vec<PublicValue>) -> Self {
        self.public_values = public_values;
        self
    }

    /// Set the instructions of the transcript; the role rules and the
    /// static stack-shape check run at build time.
    #[must_use]
    pub fn transcript(mut self, instructions: Vec<multi_transcript::Instruction>) -> Self {
        self.instructions = instructions;
        self
    }

    /// Build the Multiproof.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyPublicValues`] for a value count above the
    /// cap, [`Error::ValueTooLarge`] for a value above the value cap,
    /// [`Error::ReferenceTooLarge`] for a reference above the reference
    /// cap, and every transcript rejection of the role rules and the
    /// static stack-shape check through [`Error::Transcript`].
    pub fn try_build(self) -> Result<Multiproof<P, F>, Error> {
        if self.public_values.len() > MAX_PUBLIC_VALUES {
            return Err(Error::TooManyPublicValues {
                count: self.public_values.len(),
                max: MAX_PUBLIC_VALUES,
            });
        }
        for value in &self.public_values {
            match value {
                PublicValue::Bytes(bytes) if bytes.len() > MAX_PUBLIC_VALUE_LEN => {
                    return Err(Error::ValueTooLarge {
                        len: bytes.len(),
                        max: MAX_PUBLIC_VALUE_LEN,
                    });
                }
                PublicValue::Reference(name) if name.as_str().len() > MAX_REFERENCE_LEN => {
                    return Err(Error::ReferenceTooLarge {
                        len: name.as_str().len(),
                        max: MAX_REFERENCE_LEN,
                    });
                }
                _ => {}
            }
        }
        let transcript = multi_transcript::Transcript::new(self.role.into(), self.instructions)?;
        crate::multiproof::check_push_indexes(transcript.instructions(), self.public_values.len())?;
        Ok(Multiproof::from_parts(
            self.role,
            self.purpose,
            self.family,
            self.public_values,
            transcript,
        ))
    }
}
