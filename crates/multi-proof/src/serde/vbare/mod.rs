// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of the container: the versioned BARE
//! schema of the `multiproof_v1` module.
//!
//! Present only with the `vbare` feature. The schema source lives in the
//! crate's `schemas/vbare/multiproof` directory, which the build script
//! compiles into the `generated` module of `OUT_DIR`. One sealed
//! message is the schema version as a little-endian `u16` of two bytes,
//! and then the BARE body. The `Versioned` envelope of
//! `MultiproofVersioned` gives the
//! framing, and it rejects a truncated
//! input, trailing bytes, a varuint that is not in its shortest form, a
//! varuint above 64 bits, and an unsupported version, so one sealed byte
//! string carries one value.
//!
//! The conversion of the container runs through
//! [`Multiproof::seal`](crate::Multiproof::seal) and
//! [`Multiproof::open`](crate::Multiproof::open).
//!
//! The purpose and the family are the opaque consumer values of a
//! container. The `VbareValue` trait gives them their rules: a consumer
//! names its own type with the `P` or the `F` of a `Multiproof`, and
//! implements the trait on it, so its values seal to the sealed VBARE
//! bytes of the consumer's own schema, and its sealed inputs open at
//! exactly one value. Every open rejection surfaces as `Error::Wire`, so
//! the error type of the trait is the wire error.
//!
//! Public value 0 is a `Bytes` member whose content holds the BARE `uint`
//! bytes of the code of its hash function. These bytes equal the
//! canonical varuint bytes of the multiformats form, so both forms read
//! the same value table, and each form applies its own
//! shortest-encoding rule.
//!
//! The VBARE form carries no container sigil frame and no container
//! version, so the bytes of the two forms differ.
//!
//! The schema of the `multiproof` folder is self-contained: it carries
//! its own copy of the `Instruction` union and of the `Transcript` type
//! that the `multi-transcript` schemas define, because a schema file
//! holds no cross-crate copy. A test of the crate pins the equality of
//! the two union definitions.
//!
//! # Examples
//!
//! A container of a local purpose type, its sealed form, and the open
//! from the sealed form:
//!
//! ```
//! use ::vbare::{DecodeError, DecodeErrorKind};
//! use multi_proof::{Builder, Multiproof, PublicValue};
//! use multi_proof::serde::vbare::VbareValue;
//! use multi_util::serde::vbare::WireError;
//! use multi_transcript::{Instruction, ValueIndex};
//!
//! #[derive(Debug, Clone, PartialEq, Eq)]
//! #[cfg_attr(feature = "multiformats", derive(serde::Serialize, serde::Deserialize))]
//! struct Id(u8);
//!
//! impl VbareValue for Id {
//!     fn seal(&self) -> Result<Vec<u8>, WireError> {
//!         // the schema version `1` of the example as a little-endian
//!         // `u16` of two bytes, and one value octet
//!         Ok(vec![0x01, 0x00, self.0])
//!     }
//!
//!     fn open(bytes: &[u8]) -> Result<Self, WireError> {
//!         match bytes {
//!             [0x01, 0x00, value] => Ok(Id(*value)),
//!             _ => Err(WireError::Decode(DecodeError::with_detail(
//!                 DecodeErrorKind::UnsupportedVersion,
//!                 0,
//!                 "the value is not the sealed bytes of an Id",
//!             ))),
//!         }
//!     }
//! }
//!
//! // the multiformats impls of the purpose: the varint value and the
//! // serde forms that the multiformats builder and its serde module use
//! #[cfg(feature = "multiformats")]
//! impl multi_trait::EncodeInto for Id {
//!     fn encode_into(&self) -> Vec<u8> {
//!         self.0.encode_into()
//!     }
//! }
//!
//! #[cfg(feature = "multiformats")]
//! impl<'a> multi_trait::TryDecodeFrom<'a> for Id {
//!     type Error = multi_trait::Error;
//!
//!     fn try_decode_from(input: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
//!         let (value, rest) = u8::try_decode_from(input)?;
//!         Ok((Id(value), rest))
//!     }
//! }
//!
//! let multiproof = Builder::new(Id(1), Id(0))
//!     .public_values(vec![PublicValue::Bytes(vec![0x13])])
//!     .verifier(vec![
//!         Instruction::Push(ValueIndex::new(0)),
//!         Instruction::Push(ValueIndex::new(0)),
//!         Instruction::CheckEqVerify,
//!     ])
//!     .try_build()?;
//! let sealed = multiproof.seal()?;
//! let reopened: Multiproof<Id, Id> = Multiproof::open(&sealed)?;
//! assert_eq!(reopened.seal()?, sealed);
//! # Ok::<(), multi_proof::Error>(())
//! ```

use crate::PublicValue;
use crate::public_value::Reference;
use multi_transcript::{
    Instruction, InstructionSet, ThresholdMinimum, Transcript, TranscriptRole, ValueIndex,
};

/// The schema modules the build script writes into `OUT_DIR`, one module
/// per schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents, it carries the `unsafe`
/// trait implementations of the wire markers, and clippy flags parts of it,
/// so the allow list is scoped to it.
#[allow(missing_docs, unsafe_code, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `multiproof` folder: the Multiproof
/// container
pub use generated::multiproof_v1;

/// The versioned envelopes, one per top-level schema type
pub mod versioned;
pub use versioned::MultiproofVersioned;

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on `MultiproofVersioned` come from it
pub use ::vbare::Versioned;

/// The error of the sealed VBARE form
pub mod error;
pub use error::Error;

/// The sealed VBARE value of the purpose or of the family of a container.
///
/// The multi-util 3 trait of the consumer's own value types: a consumer
/// names its own type with the `P` or the `F` of a
/// [`Multiproof`](crate::Multiproof), and
/// implements the trait on it, so its values seal to the sealed VBARE
/// bytes of the consumer's own schema, and its sealed inputs open at
/// exactly one value.
pub use multi_util::serde::vbare::VbareValue;

/// The schema version of the sealed form: the `v1.bare` schema of the
/// `multiproof` folder
///
/// [`Multiproof::seal`](crate::Multiproof::seal) writes this version
/// behind the two-byte header, and
/// [`Multiproof::open`](crate::Multiproof::open) rejects every other
/// version.
pub const SCHEMA_VERSION: u16 = MultiproofVersioned::LATEST;

/// The wire instruction of one instruction of the full table.
///
/// # Errors
///
/// Returns [`Error::InstructionNotInSchema`] for an instruction that
/// the newest schema version of the sealed form carries no union
/// member of.
fn wire_instruction(instruction: Instruction) -> Result<multiproof_v1::Instruction, Error> {
    match instruction {
        Instruction::Push(index) => Ok(multiproof_v1::Instruction::Push(multiproof_v1::Push {
            index: u64::from(index.get()),
        })),
        Instruction::Pop => Ok(multiproof_v1::Instruction::Pop),
        Instruction::Dup => Ok(multiproof_v1::Instruction::Dup),
        Instruction::Over => Ok(multiproof_v1::Instruction::Over),
        Instruction::Swap => Ok(multiproof_v1::Instruction::Swap),
        Instruction::Absorb => Ok(multiproof_v1::Instruction::Absorb),
        Instruction::Squeeze => Ok(multiproof_v1::Instruction::Squeeze),
        Instruction::Hash => Ok(multiproof_v1::Instruction::Hash),
        Instruction::Sign => Ok(multiproof_v1::Instruction::Sign),
        Instruction::Encapsulate => Ok(multiproof_v1::Instruction::Encapsulate),
        Instruction::CheckDecapsulate => Ok(multiproof_v1::Instruction::CheckDecapsulate),
        Instruction::CheckDecapsulateVerify => {
            Ok(multiproof_v1::Instruction::CheckDecapsulateVerify)
        }
        Instruction::CheckCombinedSignature => {
            Ok(multiproof_v1::Instruction::CheckCombinedSignature)
        }
        Instruction::CheckCombinedSignatureVerify => {
            Ok(multiproof_v1::Instruction::CheckCombinedSignatureVerify)
        }
        Instruction::CheckDetachedSignature => {
            Ok(multiproof_v1::Instruction::CheckDetachedSignature)
        }
        Instruction::CheckDetachedSignatureVerify => {
            Ok(multiproof_v1::Instruction::CheckDetachedSignatureVerify)
        }
        Instruction::CheckPreimage => Ok(multiproof_v1::Instruction::CheckPreimage),
        Instruction::CheckPreimageVerify => Ok(multiproof_v1::Instruction::CheckPreimageVerify),
        Instruction::CheckMpcith => Ok(multiproof_v1::Instruction::CheckMpcith),
        Instruction::CheckMpcithVerify => Ok(multiproof_v1::Instruction::CheckMpcithVerify),
        Instruction::CheckEqVerify => Ok(multiproof_v1::Instruction::CheckEqVerify),
        Instruction::CheckNeVerify => Ok(multiproof_v1::Instruction::CheckNeVerify),
        Instruction::CheckRangeVerify => Ok(multiproof_v1::Instruction::CheckRangeVerify),
        Instruction::CheckPrefixVerify => Ok(multiproof_v1::Instruction::CheckPrefixVerify),
        Instruction::CheckInSetVerify => Ok(multiproof_v1::Instruction::CheckInSetVerify),
        Instruction::CheckMemberVerify => Ok(multiproof_v1::Instruction::CheckMemberVerify),
        Instruction::CheckThreshold(minimum, signers) => Ok(
            multiproof_v1::Instruction::CheckThreshold(multiproof_v1::CheckThreshold {
                minimum: u64::from(minimum.get()),
                signers: u64::from(signers.get()),
            }),
        ),
        Instruction::CheckThresholdVerify(minimum, signers) => Ok(
            multiproof_v1::Instruction::CheckThresholdVerify(multiproof_v1::CheckThresholdVerify {
                minimum: u64::from(minimum.get()),
                signers: u64::from(signers.get()),
            }),
        ),
        Instruction::CheckGroupThresholdVerify => {
            Ok(multiproof_v1::Instruction::CheckGroupThresholdVerify)
        }
        Instruction::ProvePossession => Ok(multiproof_v1::Instruction::ProvePossession),
        Instruction::CheckPossessionVerify => Ok(multiproof_v1::Instruction::CheckPossessionVerify),
        // the sealed form carries one union member per instruction of
        // the newest schema version of the container; an instruction
        // that a later release adds is inside no member until a schema
        // version carries it, so the conversion rejects
        _ => Err(Error::InstructionNotInSchema {
            tag: instruction.tag(),
        }),
    }
}

/// The instruction of the full table of one wire instruction.
///
/// # Errors
///
/// Returns [`multi_transcript::Error::ValueIndexTooLarge`] for a `push`
/// operand outside the index type, and
/// [`multi_transcript::Error::InvalidThreshold`] for an operand pair
/// outside the threshold operand rule. No other wire instruction
/// rejects.
fn table_instruction(
    wire: &multiproof_v1::Instruction,
) -> Result<Instruction, multi_transcript::Error> {
    match wire {
        multiproof_v1::Instruction::Push(push) => {
            let index = u32::try_from(push.index)
                .map_err(|_| multi_transcript::Error::ValueIndexTooLarge { index: push.index })?;
            Ok(Instruction::Push(ValueIndex::new(index)))
        }
        multiproof_v1::Instruction::Pop => Ok(Instruction::Pop),
        multiproof_v1::Instruction::Dup => Ok(Instruction::Dup),
        multiproof_v1::Instruction::Over => Ok(Instruction::Over),
        multiproof_v1::Instruction::Swap => Ok(Instruction::Swap),
        multiproof_v1::Instruction::Absorb => Ok(Instruction::Absorb),
        multiproof_v1::Instruction::Squeeze => Ok(Instruction::Squeeze),
        multiproof_v1::Instruction::Hash => Ok(Instruction::Hash),
        multiproof_v1::Instruction::Sign => Ok(Instruction::Sign),
        multiproof_v1::Instruction::Encapsulate => Ok(Instruction::Encapsulate),
        multiproof_v1::Instruction::CheckDecapsulate => Ok(Instruction::CheckDecapsulate),
        multiproof_v1::Instruction::CheckDecapsulateVerify => {
            Ok(Instruction::CheckDecapsulateVerify)
        }
        multiproof_v1::Instruction::CheckCombinedSignature => {
            Ok(Instruction::CheckCombinedSignature)
        }
        multiproof_v1::Instruction::CheckCombinedSignatureVerify => {
            Ok(Instruction::CheckCombinedSignatureVerify)
        }
        multiproof_v1::Instruction::CheckDetachedSignature => {
            Ok(Instruction::CheckDetachedSignature)
        }
        multiproof_v1::Instruction::CheckDetachedSignatureVerify => {
            Ok(Instruction::CheckDetachedSignatureVerify)
        }
        multiproof_v1::Instruction::CheckPreimage => Ok(Instruction::CheckPreimage),
        multiproof_v1::Instruction::CheckPreimageVerify => Ok(Instruction::CheckPreimageVerify),
        multiproof_v1::Instruction::CheckMpcith => Ok(Instruction::CheckMpcith),
        multiproof_v1::Instruction::CheckMpcithVerify => Ok(Instruction::CheckMpcithVerify),
        multiproof_v1::Instruction::CheckEqVerify => Ok(Instruction::CheckEqVerify),
        multiproof_v1::Instruction::CheckNeVerify => Ok(Instruction::CheckNeVerify),
        multiproof_v1::Instruction::CheckRangeVerify => Ok(Instruction::CheckRangeVerify),
        multiproof_v1::Instruction::CheckPrefixVerify => Ok(Instruction::CheckPrefixVerify),
        multiproof_v1::Instruction::CheckInSetVerify => Ok(Instruction::CheckInSetVerify),
        multiproof_v1::Instruction::CheckMemberVerify => Ok(Instruction::CheckMemberVerify),
        multiproof_v1::Instruction::CheckThreshold(pair) => {
            let (minimum, signers) = ThresholdMinimum::pair(pair.minimum, pair.signers)?;
            Ok(Instruction::CheckThreshold(minimum, signers))
        }
        multiproof_v1::Instruction::CheckThresholdVerify(pair) => {
            let (minimum, signers) = ThresholdMinimum::pair(pair.minimum, pair.signers)?;
            Ok(Instruction::CheckThresholdVerify(minimum, signers))
        }
        multiproof_v1::Instruction::CheckGroupThresholdVerify => {
            Ok(Instruction::CheckGroupThresholdVerify)
        }
        multiproof_v1::Instruction::ProvePossession => Ok(Instruction::ProvePossession),
        multiproof_v1::Instruction::CheckPossessionVerify => Ok(Instruction::CheckPossessionVerify),
    }
}

/// The wire public value of one public value of the container.
///
/// The bytes carry no change: the content of the first public value is
/// the canonical varuint bytes of the code of its hash function, in
/// either form.
pub(crate) fn wire_public_value(value: &PublicValue) -> multiproof_v1::PublicValue {
    match value {
        PublicValue::Bytes(bytes) => {
            multiproof_v1::PublicValue::Bytes(multiproof_v1::Bytes::from(bytes.clone()))
        }
        PublicValue::Reference(reference) => multiproof_v1::PublicValue::Reference(
            multiproof_v1::Reference::from(reference.as_str().to_owned()),
        ),
    }
}

/// The public value of one wire public value.
///
/// # Errors
///
/// Returns [`Error::ReferenceTooLarge`] for a reference name above
/// [`MAX_REFERENCE_LEN`](crate::MAX_REFERENCE_LEN) octets.
pub(crate) fn table_public_value(wire: &multiproof_v1::PublicValue) -> Result<PublicValue, Error> {
    match wire {
        multiproof_v1::PublicValue::Bytes(bytes) => Ok(PublicValue::Bytes(bytes.to_vec())),
        multiproof_v1::PublicValue::Reference(name) => {
            let reference = Reference::new(name.as_str().to_owned())?;
            Ok(PublicValue::Reference(reference))
        }
    }
}

/// The wire transcript of one transcript: each instruction through
/// [`InstructionSet::to_instruction`], and each full-table instruction
/// through its union member.
///
/// # Errors
///
/// Returns [`Error::InstructionNotInSchema`] for an instruction that
/// the newest schema version of the sealed form carries no union
/// member of.
pub(crate) fn wire_transcript<S: InstructionSet>(
    transcript: &Transcript<S>,
) -> Result<multiproof_v1::Transcript, Error> {
    let instructions = transcript
        .instructions()
        .iter()
        .map(|stored| stored.to_instruction())
        .map(wire_instruction)
        .collect::<Result<Vec<multiproof_v1::Instruction>, Error>>()?;
    Ok(multiproof_v1::Transcript { instructions })
}

/// The transcript of one wire transcript, under one role, with the
/// maximum final depth of a prover run.
///
/// # Errors
///
/// Returns every rejection of [`Transcript::from_table`] wrapped in
/// [`Error::Transcript`], and a
/// [`multi_transcript::Error::ValueIndexTooLarge`] or a
/// [`multi_transcript::Error::InvalidThreshold`] operand of the wire
/// instruction.
pub(crate) fn table_transcript<S: InstructionSet>(
    wire: &multiproof_v1::Transcript,
    role: TranscriptRole,
    max_proof_values: usize,
) -> Result<Transcript<S>, Error> {
    let table = wire
        .instructions
        .iter()
        .map(table_instruction)
        .collect::<Result<Vec<Instruction>, multi_transcript::Error>>()?;
    Transcript::<S>::from_table(role, table, max_proof_values).map_err(Error::from)
}
