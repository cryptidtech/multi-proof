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
    /// the command count exceeds the transcript cap
    #[error("command count {count} exceeds maximum {max}")]
    TooManyCommands {
        /// command count of the transcript
        count: usize,
        /// maximum command count of the cap
        max: usize,
    },
    /// the command tag is outside the defined tag set of this version
    #[error("unknown command tag: {0}")]
    UnknownCommand(u64),
    /// the role varuint names no defined role
    #[error("reserved role id: {0}")]
    ReservedRole(u64),
    /// the command is outside the command set of the transcript role
    #[error("command tag {command} is not allowed on the {role} role")]
    RoleMismatch {
        /// the transcript role the command appeared under
        role: crate::role::TranscriptRole,
        /// the rejected command tag
        command: u64,
    },
    /// a prover transcript carries no generation command
    #[error("a prover transcript carries at least one generation command")]
    ProverWithoutGeneration,
    /// a verifier transcript carries no check command
    #[error("a verifier transcript carries at least one check command")]
    VerifierWithoutCheck,
    /// a command pops more values than the stack holds
    #[error("command tag {command} pops from an underflowed stack")]
    StackUnderflow {
        /// the wire tag of the command whose operands underflowed
        command: u64,
    },
    /// the stack depth exceeds the stack cap
    #[error("stack depth {depth} exceeds maximum {max}")]
    StackDepthCap {
        /// the rejected stack depth
        depth: usize,
        /// maximum stack depth of the cap
        max: usize,
    },
    /// a prover transcript ends with a stack depth other than one
    #[error("a prover transcript ends with {depth} values, not the one proof data value")]
    ProverEndDepth {
        /// the final stack depth of the rejected prover transcript
        depth: usize,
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
            Self::TooManyCommands { .. } => "TooManyCommands",
            Self::UnknownCommand(_) => "UnknownCommand",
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
