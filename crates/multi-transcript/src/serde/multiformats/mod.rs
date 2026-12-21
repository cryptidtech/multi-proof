// SPDX-License-Identifier: Apache-2.0

//! The multiformats wire form of [`crate::Transcript`]
//!
//! Present only with the `multiformats` feature. The multiformats bytes
//! of a transcript are the instruction count as one canonical varuint,
//! then one tagged instruction per entry, with the immediate operand of a
//! `push` and the operand pair of the threshold instructions. The module
//! carries the wire and the shared varuint helpers: every varuint of the
//! transcript wire is the unsigned-varint framing of `multi-trait`, and
//! the decode helpers additionally enforce the canonical minimal-length
//! form: the decoded value re-encodes to exactly the octets it was
//! decoded from, and any padding, any overlong form, and any trailing
//! continuation reject.

use crate::error::Error;
use crate::instruction::{Instruction, InstructionSet, ThresholdMinimum, ValueIndex};
use crate::transcript::{MAX_INSTRUCTIONS, Transcript};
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

impl<S: InstructionSet> Transcript<S> {
    /// Encode the multiformats wire of the transcript: the instruction
    /// count and one tagged instruction, plus the immediate operands,
    /// per instruction.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.instructions().len() * 4);
        out.extend((self.instructions().len() as u64).encode_into());
        for stored in self.instructions() {
            let instruction = stored.to_instruction();
            out.extend(instruction.tag().encode_into());
            if let Instruction::Push(index) = instruction {
                out.extend(index.get().encode_into());
            }
            if let Instruction::CheckThreshold(minimum, signers)
            | Instruction::CheckThresholdVerify(minimum, signers) = instruction
            {
                out.extend(u64::from(minimum.get()).encode_into());
                out.extend(u64::from(signers.get()).encode_into());
            }
        }
        out
    }

    /// Decode the transcript wire under one role. Returns the transcript
    /// and the slice after it, so the enclosing Multiproof decoder checks
    /// its own trailing-octet rule. The proof-value limit is one.
    ///
    /// Each instruction decodes from the full table and converts through
    /// [`InstructionSet::from_instruction`], so an instruction outside the
    /// set rejects with [`Error::InstructionNotInSet`].
    ///
    /// # Errors
    ///
    /// Returns every rejection of the transcript wire, of
    /// [`Transcript::validate`], and of [`Error::InstructionNotInSet`].
    pub fn decode(bytes: &[u8], role: crate::role::TranscriptRole) -> Result<(Self, &[u8]), Error> {
        Self::decode_with_proof_values(bytes, role, 1)
    }

    /// Decode the transcript wire under one role with the maximum final
    /// depth of the prover run. The decoder of a container passes the
    /// maximum of its engine, so a prover transcript whose run ends with
    /// more values than the engine allows rejects at decode.
    ///
    /// Returns the transcript and the slice after it, so the enclosing
    /// Multiproof decoder checks its own trailing-octet rule. The limit
    /// is a property of the prover rule; for the verifier role the limit
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// Returns every rejection of [`Transcript::decode`], with the prover
    /// final depth checked against `max_proof_values` instead of one.
    pub fn decode_with_proof_values(
        bytes: &[u8],
        role: crate::role::TranscriptRole,
        max_proof_values: usize,
    ) -> Result<(Self, &[u8]), Error> {
        let (count, mut rest) = decode_varusize(bytes)?;
        if count > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count,
                max: MAX_INSTRUCTIONS,
            });
        }
        let mut instructions = Vec::with_capacity(count);
        for _ in 0..count {
            let (tag, after) = decode_varu64(rest)?;
            let (instruction, after) = match tag {
                0 => {
                    let (index, after) = decode_varu64(after)?;
                    let index =
                        u32::try_from(index).map_err(|_| Error::ValueIndexTooLarge { index })?;
                    (Instruction::Push(ValueIndex::new(index)), after)
                }
                1 => (Instruction::Pop, after),
                2 => (Instruction::Dup, after),
                3 => (Instruction::Over, after),
                4 => (Instruction::Swap, after),
                5 => (Instruction::Absorb, after),
                6 => (Instruction::Squeeze, after),
                7 => (Instruction::Hash, after),
                8 => (Instruction::Sign, after),
                9 => (Instruction::Encapsulate, after),
                10 => (Instruction::CheckDecapsulate, after),
                11 => (Instruction::CheckDecapsulateVerify, after),
                12 => (Instruction::CheckCombinedSignature, after),
                13 => (Instruction::CheckCombinedSignatureVerify, after),
                14 => (Instruction::CheckDetachedSignature, after),
                15 => (Instruction::CheckDetachedSignatureVerify, after),
                16 => (Instruction::CheckPreimage, after),
                17 => (Instruction::CheckPreimageVerify, after),
                18 => (Instruction::CheckMpcith, after),
                19 => (Instruction::CheckMpcithVerify, after),
                20 => (Instruction::CheckEqVerify, after),
                21 => (Instruction::CheckNeVerify, after),
                22 => (Instruction::CheckRangeVerify, after),
                23 => (Instruction::CheckPrefixVerify, after),
                24 => (Instruction::CheckInSetVerify, after),
                25 => (Instruction::CheckMemberVerify, after),
                26 | 27 => {
                    let (minimum, after) = decode_varu64(after)?;
                    let (signers, after) = decode_varu64(after)?;
                    let (minimum, signers) = ThresholdMinimum::pair(minimum, signers)?;
                    let instruction = if tag == 26 {
                        Instruction::CheckThreshold(minimum, signers)
                    } else {
                        Instruction::CheckThresholdVerify(minimum, signers)
                    };
                    (instruction, after)
                }
                28 => (Instruction::CheckGroupThresholdVerify, after),
                29 => (Instruction::ProvePossession, after),
                30 => (Instruction::CheckPossessionVerify, after),
                _ => return Err(Error::UnknownInstruction(tag)),
            };
            instructions.push(instruction);
            rest = after;
        }
        let transcript = Self::from_table(role, instructions, max_proof_values)?;
        Ok((transcript, rest))
    }
}
