// SPDX-License-Identifier: Apache-2.0

//! The two transcript roles: verifier and prover.
//!
//! The role comes from the enclosing Multiproof and names the instruction
//! set the transcript carries: a prover pushes operands and runs the
//! generation instructions, and a verifier pushes proof data through
//! references and runs the check instructions. An instruction outside the
//! instruction set of the role rejects at decode.

use crate::error::Error;
use crate::instruction::Instruction;

/// The role of a transcript: the side of the proof the Multiproof runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TranscriptRole {
    /// the checking side: its transcript pushes the proof data and the
    /// public keys through references and runs the check instructions
    Verifier,
    /// the generating side: its transcript runs at least one generation
    /// instruction and ends with its proof data on the stack
    Prover,
}

impl TranscriptRole {
    /// The wire id of the role: verifier is `0` and prover is `1`.
    #[must_use]
    pub const fn id(self) -> u64 {
        match self {
            Self::Verifier => 0,
            Self::Prover => 1,
        }
    }

    /// The role of a wire id.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReservedRole`] for an id other than `0` and `1`.
    pub fn from_id(id: u64) -> Result<Self, Error> {
        match id {
            0 => Ok(Self::Verifier),
            1 => Ok(Self::Prover),
            _ => Err(Error::ReservedRole(id)),
        }
    }

    /// Whether the role allows the instruction.
    #[must_use]
    pub const fn allows(self, instruction: Instruction) -> bool {
        match self {
            Self::Verifier => !matches!(
                instruction,
                Instruction::Sign | Instruction::Encapsulate | Instruction::ProvePossession
            ),
            Self::Prover => !instruction.is_check(),
        }
    }
}

impl core::fmt::Display for TranscriptRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Verifier => "verifier",
            Self::Prover => "prover",
        })
    }
}

impl core::str::FromStr for TranscriptRole {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "verifier" | "Verifier" => Ok(Self::Verifier),
            "prover" | "Prover" => Ok(Self::Prover),
            _ => Err(Error::UnknownRoleName),
        }
    }
}

impl TryFrom<u64> for TranscriptRole {
    type Error = Error;

    fn try_from(id: u64) -> Result<Self, Self::Error> {
        Self::from_id(id)
    }
}

#[cfg(test)]
mod tests {
    use super::TranscriptRole;
    use crate::error::Error;
    use crate::instruction::{Instruction, ValueIndex};

    #[test]
    fn test_role_ids() {
        assert_eq!(TranscriptRole::Verifier.id(), 0);
        assert_eq!(TranscriptRole::Prover.id(), 1);
    }

    #[test]
    fn test_role_round_trip() {
        for role in [TranscriptRole::Verifier, TranscriptRole::Prover] {
            assert_eq!(TranscriptRole::from_id(role.id()).unwrap(), role);
        }
    }

    #[test]
    fn test_role_reserved_id() {
        let err = TranscriptRole::from_id(2).unwrap_err();
        assert!(matches!(err, Error::ReservedRole(2)));
        assert_eq!(err.kind(), "ReservedRole");
    }

    #[test]
    fn test_role_display_round_trip() {
        for role in [TranscriptRole::Verifier, TranscriptRole::Prover] {
            assert_eq!(role.to_string().parse::<TranscriptRole>().unwrap(), role);
        }
    }

    #[test]
    fn test_role_instruction_sets() {
        let checks = [
            Instruction::CheckDecapsulate,
            Instruction::CheckDetachedSignatureVerify,
            Instruction::CheckMpcith,
            Instruction::CheckEqVerify,
            Instruction::CheckNeVerify,
            Instruction::CheckRangeVerify,
            Instruction::CheckPrefixVerify,
            Instruction::CheckInSetVerify,
            Instruction::CheckMemberVerify,
            Instruction::CheckGroupThresholdVerify,
            Instruction::CheckPossessionVerify,
        ];
        let generation = [
            Instruction::Sign,
            Instruction::Encapsulate,
            Instruction::ProvePossession,
        ];
        let common = [
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Pop,
            Instruction::Dup,
            Instruction::Over,
            Instruction::Swap,
            Instruction::Absorb,
            Instruction::Squeeze,
            Instruction::Hash,
        ];
        let (minimum, signers) = crate::instruction::ThresholdMinimum::pair(1, 2).unwrap();
        for instruction in checks {
            assert!(
                !TranscriptRole::Prover.allows(instruction),
                "prover rejects check tag {tag}",
                tag = instruction.tag()
            );
            let instruction = if instruction.is_verify_form() {
                instruction
            } else {
                Instruction::CheckThreshold(minimum, signers)
            };
            assert!(TranscriptRole::Verifier.allows(instruction));
            assert!(!TranscriptRole::Prover.allows(instruction));
        }
        for instruction in generation {
            assert!(!TranscriptRole::Verifier.allows(instruction));
            assert!(TranscriptRole::Prover.allows(instruction));
        }
        for instruction in common {
            assert!(TranscriptRole::Verifier.allows(instruction));
            assert!(TranscriptRole::Prover.allows(instruction));
        }
    }
}
