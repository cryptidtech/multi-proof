// SPDX-License-Identifier: Apache-2.0

//! The program container: the role enumeration, the sigils, the caps, and
//! the canonical encode and decode of the instruction list.
//!
//! A program is one sigil, one role, and one instruction list. The role and
//! the sigil are two spellings of one side of the two-stage run: the
//! prover-role container carries the prover sigil, the verifier-role
//! container carries the verifier sigil, and a container whose role
//! disagrees with its sigil rejects at decode.

use crate::error::Error;
use crate::instruction::Instruction;
use crate::wire;

/// The prover-program sigil, pending its multicodec table row.
pub const PROVER_PROGRAM_SIGIL: u64 = 0xd0_4010;

/// The verifier-program sigil, pending its multicodec table row.
pub const VERIFIER_PROGRAM_SIGIL: u64 = 0xd0_4011;

/// The maximum number of instructions one container carries.
pub const MAX_INSTRUCTIONS: usize = 256;

/// The maximum length of a data id, a seal id, a slot id, and a key id.
pub const MAX_ID_LEN: usize = 256;

/// The maximum length of an instruction label.
pub const MAX_LABEL_LEN: usize = 128;

/// The maximum out-length of one challenge squeeze.
pub const MAX_CHALLENGE_LEN: usize = 1024;

/// The maximum length of a value an instruction absorbs or pushes: one
/// mebibyte. The cap is a run-time property of the absorbed and pushed
/// values; the structural container caps are the other four constants.
pub const MAX_VALUE_LEN: usize = 1_048_576;

/// Value cap check for the values an instruction absorbs or pushes.
///
/// The 1 mebibyte cap binds the values of the run's own data ids; the
/// proof-free framings the canonical absorb list absorbs are bounded by
/// their container's own caps and escape this cap.
///
/// # Errors
///
/// Returns [`Error::ValueTooLarge`] for a length above the value cap.
pub fn check_value_len(len: usize) -> Result<(), Error> {
    if len > MAX_VALUE_LEN {
        return Err(Error::ValueTooLarge {
            len,
            max: MAX_VALUE_LEN,
        });
    }
    Ok(())
}

/// The side of the two-stage run a program form executes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProgramRole {
    /// The verifier side: opens the sealed run state, re-traces the absorb
    /// history, squeezes the challenges, and runs the checks.
    Verifier,
    /// The prover side: absorbs the absorb history, deposits pushed values,
    /// and seals the run state for handoff.
    Prover,
}

impl ProgramRole {
    /// The wire id of the role: verifier `0`, prover `1`.
    #[must_use]
    pub const fn id(self) -> u64 {
        match self {
            Self::Verifier => 0,
            Self::Prover => 1,
        }
    }

    /// The program sigil of the role.
    #[must_use]
    pub const fn sigil(self) -> u64 {
        match self {
            Self::Verifier => VERIFIER_PROGRAM_SIGIL,
            Self::Prover => PROVER_PROGRAM_SIGIL,
        }
    }

    /// The role of a wire id.
    #[must_use]
    pub const fn from_id(id: u64) -> Option<Self> {
        match id {
            0 => Some(Self::Verifier),
            1 => Some(Self::Prover),
            _ => None,
        }
    }
}

impl core::fmt::Display for ProgramRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Verifier => "verifier",
            Self::Prover => "prover",
        })
    }
}

/// A program container: one sigil, one role, and one instruction list.
///
/// construction validates the caps and the side rules, and [`Program::decode`]
/// enforces them again on the wire, so every `Program` value that leaves
/// this crate satisfies both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    role: ProgramRole,
    instructions: Vec<Instruction>,
}

impl Program {
    /// Build a program from its role and its instruction list.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyInstructions`] above the instruction cap,
    /// [`Error::SideMismatch`] for an instruction outside its side's set,
    /// and the cap errors of the instruction argument fields.
    pub fn new(role: ProgramRole, instructions: Vec<Instruction>) -> Result<Self, Error> {
        if instructions.len() > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count: instructions.len(),
                max: MAX_INSTRUCTIONS,
            });
        }
        for instruction in &instructions {
            if !instruction.allowed_on(role) {
                return Err(Error::SideMismatch {
                    role,
                    tag: instruction.tag(),
                });
            }
            instruction.check_caps()?;
        }
        Ok(Self { role, instructions })
    }

    /// The role of the program.
    #[must_use]
    pub const fn role(&self) -> ProgramRole {
        self.role
    }

    /// The instruction list of the program.
    #[must_use]
    pub fn instructions(&self) -> &[Instruction] {
        &self.instructions
    }

    /// Consume the program into its instruction list.
    #[must_use]
    pub fn into_instructions(self) -> Vec<Instruction> {
        self.instructions
    }

    /// The canonical wire bytes of the program.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        wire::encode_varuint_into(&mut out, self.role.sigil());
        wire::encode_varuint_into(&mut out, self.role.id());
        wire::encode_varuint_into(&mut out, self.instructions.len());
        for instruction in &self.instructions {
            wire::encode_varuint_into(&mut out, instruction.tag());
            wire::encode_varbytes_into(&mut out, &instruction.encode_args());
        }
        out
    }

    /// Canonical decode of a whole container input; trailing octets reject.
    ///
    /// # Errors
    ///
    /// Returns the error of every rule the canonical decoder enforces: the
    /// sigil, role, count, tag, side, cap, framing, and trailing-octet
    /// rules of the container.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (sigil, rest) = wire::decode_varu64(bytes)?;
        let role = match sigil {
            PROVER_PROGRAM_SIGIL => ProgramRole::Prover,
            VERIFIER_PROGRAM_SIGIL => ProgramRole::Verifier,
            _ => return Err(Error::UnknownSigil(sigil)),
        };
        let (role_id, rest) = wire::decode_varu64(rest)?;
        if role_id != role.id() {
            return Err(Error::SigilRoleMismatch {
                sigil: role.id(),
                role: role_id,
            });
        }
        let (count, mut rest) = wire::decode_varusize(rest)?;
        if count > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count,
                max: MAX_INSTRUCTIONS,
            });
        }
        let mut instructions = Vec::with_capacity(count);
        for _ in 0..count {
            let (tag, next) = wire::decode_varu64(rest)?;
            let (args, next) = wire::decode_varbytes(next)?;
            let instruction = Instruction::decode(tag, args)?;
            if !instruction.allowed_on(role) {
                return Err(Error::SideMismatch { role, tag });
            }
            instructions.push(instruction);
            rest = next;
        }
        if !rest.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(Self { role, instructions })
    }

    /// The digest over the canonical wire bytes: blake3-256 by default and
    /// SHA2-256 under the `fips` feature.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        crate::descriptor::program_digest(&self.encode())
    }
}
