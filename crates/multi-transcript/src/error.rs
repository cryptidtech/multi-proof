// SPDX-License-Identifier: Apache-2.0

/// Errors created by this library
///
/// Every rejection of the transcript rules fails closed: a decode that
/// returns an error consumed nothing, so a rejected transcript enters no
/// run and no execution surface. The error type follows the repository
/// error conventions: `#[non_exhaustive]` variants, structured payloads,
/// `thiserror` displays, and a stable `kind()` selector.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// a varuint is not the canonical minimal-length encoding
    #[error("varuint is not the canonical minimal-length encoding")]
    NonCanonicalVarint,
    /// the input ends inside the transcript framing
    #[error("transcript input ends inside the framing")]
    Truncated,
    /// the instruction count exceeds the transcript cap
    #[error("instruction count {count} exceeds maximum {max}")]
    TooManyInstructions {
        /// instruction count of the transcript
        count: usize,
        /// maximum instruction count of the cap
        max: usize,
    },
    /// the instruction tag is outside the defined tag set of this version
    #[error("unknown instruction tag: {0}")]
    UnknownInstruction(u64),
    /// the instruction is outside the instruction set of the transcript
    #[error("instruction tag {tag} is not in the instruction set of the transcript")]
    InstructionNotInSet {
        /// the rejected instruction tag
        tag: u64,
    },
    /// the threshold operand pair violates the threshold operand rule
    #[error(
        "threshold operands {minimum} and {signers} violate the rule 1 <= minimum <= signers <= 32"
    )]
    InvalidThreshold {
        /// the rejected minimum signer count
        minimum: u64,
        /// the rejected signer count
        signers: u64,
    },
    /// the role varuint names no defined role
    #[error("reserved role id: {0}")]
    ReservedRole(u64),
    /// the instruction is outside the instruction set of the transcript role
    #[error("instruction tag {instruction} is not allowed on the {role} role")]
    RoleMismatch {
        /// the transcript role the instruction appeared under
        role: crate::role::TranscriptRole,
        /// the rejected instruction tag
        instruction: u64,
    },
    /// a prover transcript carries no generation instruction
    #[error("a prover transcript carries at least one generation instruction")]
    ProverWithoutGeneration,
    /// a verifier transcript carries no check instruction
    #[error("a verifier transcript carries at least one check instruction")]
    VerifierWithoutCheck,
    /// an instruction pops more values than the stack holds
    #[error("instruction tag {instruction} pops from an underflowed stack")]
    StackUnderflow {
        /// the wire tag of the instruction whose operands underflowed
        instruction: u64,
    },
    /// the stack depth exceeds the stack cap
    #[error("stack depth {depth} exceeds maximum {max}")]
    StackDepthCap {
        /// the rejected stack depth
        depth: usize,
        /// maximum stack depth of the cap
        max: usize,
    },
    /// a prover transcript ends with a stack depth outside the allowed
    /// range of one to the maximum proof-value count
    #[error("a prover transcript ends with {depth} values, outside the range 1..={max}")]
    ProverEndDepth {
        /// the final stack depth of the rejected prover transcript
        depth: usize,
        /// the maximum proof-value count the validation used
        max: usize,
    },
    /// a `push` value index does not fit the index type
    #[error("push value index {index} does not fit the index type")]
    ValueIndexTooLarge {
        /// the rejected index value
        index: u64,
    },
    /// a role name other than the display names of the two roles
    #[error("unknown role name")]
    UnknownRoleName,
    /// an absorbed or pushed value exceeds the value cap the run enforces
    #[error("absorbed or pushed value of {len} octets exceeds maximum {max}")]
    ValueTooLarge {
        /// length of the rejected value
        len: usize,
        /// maximum value length of the cap
        max: usize,
    },
}

impl Error {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::NonCanonicalVarint => "NonCanonicalVarint",
            Self::Truncated => "Truncated",
            Self::TooManyInstructions { .. } => "TooManyInstructions",
            Self::UnknownInstruction(_) => "UnknownInstruction",
            Self::InstructionNotInSet { .. } => "InstructionNotInSet",
            Self::InvalidThreshold { .. } => "InvalidThreshold",
            Self::ReservedRole(_) => "ReservedRole",
            Self::RoleMismatch { .. } => "RoleMismatch",
            Self::ProverWithoutGeneration => "ProverWithoutGeneration",
            Self::VerifierWithoutCheck => "VerifierWithoutCheck",
            Self::StackUnderflow { .. } => "StackUnderflow",
            Self::StackDepthCap { .. } => "StackDepthCap",
            Self::ProverEndDepth { .. } => "ProverEndDepth",
            Self::ValueIndexTooLarge { .. } => "ValueIndexTooLarge",
            Self::UnknownRoleName => "UnknownRoleName",
            Self::ValueTooLarge { .. } => "ValueTooLarge",
        }
    }
}
