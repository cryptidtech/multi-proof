// SPDX-License-Identifier: Apache-2.0

//! The VBARE form of the transcript: the versioned BARE schema of the
//! shared instruction table, one union member per instruction.
//!
//! Present only with the `vbare` feature. The schema source lives in the
//! `schemas/transcript` folder of the `multi-proof-wire` crate, whose build
//! script generates the [`transcript_v1`] this form converts against. One
//! sealed message is the schema version as a little-endian `u16` of two
//! bytes, and then the BARE body. The sealed framing lives on
//! [`multi_proof_wire::TranscriptVersioned`], so a consumer opens its own
//! sealed inputs through that envelope, and converts the body here.
//!
//! The conversion to the wire type is total: every instruction of the
//! full table names one union member. The conversion from the wire type
//! applies each rule of the multiformats decoder through
//! [`Transcript::from_table`]: the instruction cap, the operand rules of
//! `push` and the threshold instructions, the role rules and the static
//! stack-shape check, the proof-value limit, and the conversion through
//! the instruction set.
//!
//! The VBARE form carries no container sigil frame and no container
//! version, so the bytes of the two forms differ.

use crate::error::Error;
use crate::instruction::{Instruction, InstructionSet, ThresholdMinimum, ValueIndex};
use crate::role::TranscriptRole;
use crate::transcript::{MAX_INSTRUCTIONS, Transcript};
use multi_proof_wire::transcript_v1;

/// The wire instruction of one instruction of the full table.
fn wire_instruction(instruction: Instruction) -> transcript_v1::Instruction {
    match instruction {
        Instruction::Push(index) => transcript_v1::Instruction::Push(transcript_v1::Push {
            index: u64::from(index.get()),
        }),
        Instruction::Pop => transcript_v1::Instruction::Pop,
        Instruction::Dup => transcript_v1::Instruction::Dup,
        Instruction::Over => transcript_v1::Instruction::Over,
        Instruction::Swap => transcript_v1::Instruction::Swap,
        Instruction::Absorb => transcript_v1::Instruction::Absorb,
        Instruction::Squeeze => transcript_v1::Instruction::Squeeze,
        Instruction::Hash => transcript_v1::Instruction::Hash,
        Instruction::Sign => transcript_v1::Instruction::Sign,
        Instruction::Encapsulate => transcript_v1::Instruction::Encapsulate,
        Instruction::CheckDecapsulate => transcript_v1::Instruction::CheckDecapsulate,
        Instruction::CheckDecapsulateVerify => transcript_v1::Instruction::CheckDecapsulateVerify,
        Instruction::CheckCombinedSignature => transcript_v1::Instruction::CheckCombinedSignature,
        Instruction::CheckCombinedSignatureVerify => {
            transcript_v1::Instruction::CheckCombinedSignatureVerify
        }
        Instruction::CheckDetachedSignature => transcript_v1::Instruction::CheckDetachedSignature,
        Instruction::CheckDetachedSignatureVerify => {
            transcript_v1::Instruction::CheckDetachedSignatureVerify
        }
        Instruction::CheckPreimage => transcript_v1::Instruction::CheckPreimage,
        Instruction::CheckPreimageVerify => transcript_v1::Instruction::CheckPreimageVerify,
        Instruction::CheckMpcith => transcript_v1::Instruction::CheckMpcith,
        Instruction::CheckMpcithVerify => transcript_v1::Instruction::CheckMpcithVerify,
        Instruction::CheckEqVerify => transcript_v1::Instruction::CheckEqVerify,
        Instruction::CheckNeVerify => transcript_v1::Instruction::CheckNeVerify,
        Instruction::CheckRangeVerify => transcript_v1::Instruction::CheckRangeVerify,
        Instruction::CheckPrefixVerify => transcript_v1::Instruction::CheckPrefixVerify,
        Instruction::CheckInSetVerify => transcript_v1::Instruction::CheckInSetVerify,
        Instruction::CheckMemberVerify => transcript_v1::Instruction::CheckMemberVerify,
        Instruction::CheckThreshold(minimum, signers) => {
            transcript_v1::Instruction::CheckThreshold(transcript_v1::CheckThreshold {
                minimum: u64::from(minimum.get()),
                signers: u64::from(signers.get()),
            })
        }
        Instruction::CheckThresholdVerify(minimum, signers) => {
            transcript_v1::Instruction::CheckThresholdVerify(transcript_v1::CheckThresholdVerify {
                minimum: u64::from(minimum.get()),
                signers: u64::from(signers.get()),
            })
        }
        Instruction::CheckGroupThresholdVerify => {
            transcript_v1::Instruction::CheckGroupThresholdVerify
        }
        Instruction::ProvePossession => transcript_v1::Instruction::ProvePossession,
        Instruction::CheckPossessionVerify => transcript_v1::Instruction::CheckPossessionVerify,
    }
}

/// The instruction of the full table of one wire instruction.
///
/// # Errors
///
/// Returns [`Error::ValueIndexTooLarge`] for a `push` operand outside the
/// index type, and [`Error::InvalidThreshold`] for an operand pair
/// outside the threshold operand rule. No other wire instruction rejects.
fn table_instruction(wire: &transcript_v1::Instruction) -> Result<Instruction, Error> {
    match wire {
        transcript_v1::Instruction::Push(push) => {
            let index = u32::try_from(push.index)
                .map_err(|_| Error::ValueIndexTooLarge { index: push.index })?;
            Ok(Instruction::Push(ValueIndex::new(index)))
        }
        transcript_v1::Instruction::Pop => Ok(Instruction::Pop),
        transcript_v1::Instruction::Dup => Ok(Instruction::Dup),
        transcript_v1::Instruction::Over => Ok(Instruction::Over),
        transcript_v1::Instruction::Swap => Ok(Instruction::Swap),
        transcript_v1::Instruction::Absorb => Ok(Instruction::Absorb),
        transcript_v1::Instruction::Squeeze => Ok(Instruction::Squeeze),
        transcript_v1::Instruction::Hash => Ok(Instruction::Hash),
        transcript_v1::Instruction::Sign => Ok(Instruction::Sign),
        transcript_v1::Instruction::Encapsulate => Ok(Instruction::Encapsulate),
        transcript_v1::Instruction::CheckDecapsulate => Ok(Instruction::CheckDecapsulate),
        transcript_v1::Instruction::CheckDecapsulateVerify => {
            Ok(Instruction::CheckDecapsulateVerify)
        }
        transcript_v1::Instruction::CheckCombinedSignature => {
            Ok(Instruction::CheckCombinedSignature)
        }
        transcript_v1::Instruction::CheckCombinedSignatureVerify => {
            Ok(Instruction::CheckCombinedSignatureVerify)
        }
        transcript_v1::Instruction::CheckDetachedSignature => {
            Ok(Instruction::CheckDetachedSignature)
        }
        transcript_v1::Instruction::CheckDetachedSignatureVerify => {
            Ok(Instruction::CheckDetachedSignatureVerify)
        }
        transcript_v1::Instruction::CheckPreimage => Ok(Instruction::CheckPreimage),
        transcript_v1::Instruction::CheckPreimageVerify => Ok(Instruction::CheckPreimageVerify),
        transcript_v1::Instruction::CheckMpcith => Ok(Instruction::CheckMpcith),
        transcript_v1::Instruction::CheckMpcithVerify => Ok(Instruction::CheckMpcithVerify),
        transcript_v1::Instruction::CheckEqVerify => Ok(Instruction::CheckEqVerify),
        transcript_v1::Instruction::CheckNeVerify => Ok(Instruction::CheckNeVerify),
        transcript_v1::Instruction::CheckRangeVerify => Ok(Instruction::CheckRangeVerify),
        transcript_v1::Instruction::CheckPrefixVerify => Ok(Instruction::CheckPrefixVerify),
        transcript_v1::Instruction::CheckInSetVerify => Ok(Instruction::CheckInSetVerify),
        transcript_v1::Instruction::CheckMemberVerify => Ok(Instruction::CheckMemberVerify),
        transcript_v1::Instruction::CheckThreshold(pair) => {
            let (minimum, signers) = ThresholdMinimum::pair(pair.minimum, pair.signers)?;
            Ok(Instruction::CheckThreshold(minimum, signers))
        }
        transcript_v1::Instruction::CheckThresholdVerify(pair) => {
            let (minimum, signers) = ThresholdMinimum::pair(pair.minimum, pair.signers)?;
            Ok(Instruction::CheckThresholdVerify(minimum, signers))
        }
        transcript_v1::Instruction::CheckGroupThresholdVerify => {
            Ok(Instruction::CheckGroupThresholdVerify)
        }
        transcript_v1::Instruction::ProvePossession => Ok(Instruction::ProvePossession),
        transcript_v1::Instruction::CheckPossessionVerify => Ok(Instruction::CheckPossessionVerify),
    }
}

impl<S: InstructionSet> From<&Transcript<S>> for transcript_v1::Transcript {
    fn from(transcript: &Transcript<S>) -> Self {
        let instructions = transcript
            .instructions()
            .iter()
            .map(|stored| wire_instruction(stored.to_instruction()))
            .collect();
        transcript_v1::Transcript { instructions }
    }
}

impl<S: InstructionSet> TryFrom<(transcript_v1::Transcript, TranscriptRole)> for Transcript<S> {
    type Error = Error;

    fn try_from((wire, role): (transcript_v1::Transcript, TranscriptRole)) -> Result<Self, Error> {
        Self::try_from((wire, role, 1))
    }
}

impl<S: InstructionSet> TryFrom<(transcript_v1::Transcript, TranscriptRole, usize)>
    for Transcript<S>
{
    type Error = Error;

    /// Convert the wire instruction list of one VBARE message, under one
    /// role, with the maximum final depth of a prover run. The proof
    /// value limit is a property of the prover rule; for a verifier role
    /// transcript the limit changes nothing.
    ///
    /// The conversion applies the same rules as the multiformats decoder,
    /// through [`Transcript::from_table`].
    ///
    /// # Errors
    ///
    /// Returns the operand rejections of [`table_instruction`] and every
    /// rejection of [`Transcript::from_table`].
    fn try_from(
        (wire, role, max_proof_values): (transcript_v1::Transcript, TranscriptRole, usize),
    ) -> Result<Self, Error> {
        let count = wire.instructions.len();
        if count > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count,
                max: MAX_INSTRUCTIONS,
            });
        }
        let table = wire
            .instructions
            .iter()
            .map(table_instruction)
            .collect::<Result<Vec<Instruction>, Error>>()?;
        Self::from_table(role, table, max_proof_values)
    }
}
