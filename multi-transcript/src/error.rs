// SPDX-License-Identifier: Apache-2.0

/// Errors created by this library
///
/// Every rejection of the container rules fails closed: a decode or a pin
/// check that returns an error consumed nothing, so a rejected program
/// enters no run and no execution surface. The error type follows Rust
/// error handling best practices: `#[non_exhaustive]` variants, structured
/// payloads, `thiserror` displays, and a stable `kind()` selector.
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// the leading varuint is neither program sigil
    #[error("unknown program sigil: {0}")]
    UnknownSigil(u64),
    /// the role varuint disagrees with the role its sigil names
    #[error("program role {role} disagrees with the role {sigil} of its sigil")]
    SigilRoleMismatch {
        /// wire id of the role the sigil names
        sigil: u64,
        /// wire id of the role the container carries
        role: u64,
    },
    /// a varuint is not the canonical minimal-length encoding
    #[error("varuint is not the canonical minimal-length encoding")]
    NonCanonicalVarint,
    /// the instruction count exceeds the container cap
    #[error("instruction count {count} exceeds maximum {max}")]
    TooManyInstructions {
        /// instruction count of the container
        count: usize,
        /// maximum instruction count of the cap
        max: usize,
    },
    /// the instruction tag is outside the defined tag set of this version
    #[error("unknown instruction tag: {0}")]
    UnknownInstruction(u64),
    /// the instruction is outside the instruction set of its program side
    #[error("instruction tag {tag} is not allowed on the {role} side")]
    SideMismatch {
        /// the program side the instruction appeared on
        role: crate::ProgramRole,
        /// the rejected instruction tag
        tag: u64,
    },
    /// the input ends inside the container framing
    #[error("program container input ends inside the framing")]
    Truncated,
    /// octets follow the last instruction the count names
    #[error("trailing octets follow the last instruction")]
    TrailingBytes,
    /// an argument blob does not carry the fields the instruction table
    /// states, or carries octets beyond them
    #[error("argument framing of instruction tag {tag} does not match the instruction table")]
    MalformedArguments {
        /// the instruction tag whose arguments failed the framing
        tag: u64,
    },
    /// an identifier field exceeds the identifier cap
    #[error("identifier of {len} octets exceeds maximum {max}")]
    IdTooLarge {
        /// length of the rejected identifier
        len: usize,
        /// maximum identifier length of the cap
        max: usize,
    },
    /// a label field exceeds the label cap
    #[error("label of {len} octets exceeds maximum {max}")]
    LabelTooLarge {
        /// length of the rejected label
        len: usize,
        /// maximum label length of the cap
        max: usize,
    },
    /// a challenge out-length exceeds the squeeze cap
    #[error("challenge out-length of {len} octets exceeds maximum {max}")]
    ChallengeTooLarge {
        /// the rejected out-length
        len: usize,
        /// maximum out-length of the cap
        max: usize,
    },
    /// an absorbed or pushed value exceeds the value cap the run enforces
    #[error("absorbed or pushed value of {len} octets exceeds maximum {max}")]
    ValueTooLarge {
        /// length of the rejected value
        len: usize,
        /// maximum value length of the cap
        max: usize,
    },
    /// the pin check recomputed a digest that differs from the descriptor
    #[error("program digest does not match the descriptor digest")]
    DigestMismatch,
    /// a program carries more public-input values than the cap
    #[error("public-input count {count} exceeds maximum {max}")]
    TooManyPublicInputs {
        /// count of the rejected public-input block
        count: usize,
        /// maximum count of the cap
        max: usize,
    },
    /// a prover program carries a public-input block
    #[error("prover programs carry no public-input block")]
    PublicInputsOnProver,
    /// an instruction references a public-input id and the container
    /// carries no public-input block
    #[error("instruction tag {tag} references a public-input id without a public-input block")]
    PublicInputWithoutBlock {
        /// the instruction tag that references the id
        tag: u64,
    },
    /// an instruction references a public-input id at or above the value
    /// count of the container's public-input block
    #[error(
        "instruction tag {tag} references public input {position} beyond the block count {count}"
    )]
    PublicInputOutOfRange {
        /// the instruction tag that references the id
        tag: u64,
        /// the referenced zero-based position
        position: u64,
        /// the value count of the container's public-input block
        count: usize,
    },
    /// a zoo signature check's key operand is not a public-input id
    #[error("instruction tag {tag} key operand is not a public-input id")]
    KeyOperandNotPublicInput {
        /// the instruction tag whose key operand rejected
        tag: u64,
    },
    /// a verifier program's absorb list does not start with the three
    /// context values
    #[error("verifier absorb list does not start with the three context values")]
    AbsorbPrefixMismatch,
    /// an `and` verdict references a step that is not a preceding check
    #[error("and verdict reference {reference} of tag {tag} is not a preceding check")]
    InvalidAndReference {
        /// the and instruction's tag
        tag: u64,
        /// the rejected step reference
        reference: u64,
    },
    /// a verifier program carries `open` and another instruction precedes
    /// it
    #[error("open is not the first instruction: position {position}")]
    OpenNotFirst {
        /// the zero-based position of the misplaced open
        position: usize,
    },
}

impl Error {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::UnknownSigil(_) => "UnknownSigil",
            Self::SigilRoleMismatch { .. } => "SigilRoleMismatch",
            Self::NonCanonicalVarint => "NonCanonicalVarint",
            Self::TooManyInstructions { .. } => "TooManyInstructions",
            Self::UnknownInstruction(_) => "UnknownInstruction",
            Self::SideMismatch { .. } => "SideMismatch",
            Self::Truncated => "Truncated",
            Self::TrailingBytes => "TrailingBytes",
            Self::MalformedArguments { .. } => "MalformedArguments",
            Self::IdTooLarge { .. } => "IdTooLarge",
            Self::LabelTooLarge { .. } => "LabelTooLarge",
            Self::ChallengeTooLarge { .. } => "ChallengeTooLarge",
            Self::ValueTooLarge { .. } => "ValueTooLarge",
            Self::DigestMismatch => "DigestMismatch",
            Self::TooManyPublicInputs { .. } => "TooManyPublicInputs",
            Self::PublicInputsOnProver => "PublicInputsOnProver",
            Self::PublicInputWithoutBlock { .. } => "PublicInputWithoutBlock",
            Self::PublicInputOutOfRange { .. } => "PublicInputOutOfRange",
            Self::KeyOperandNotPublicInput { .. } => "KeyOperandNotPublicInput",
            Self::AbsorbPrefixMismatch => "AbsorbPrefixMismatch",
            Self::InvalidAndReference { .. } => "InvalidAndReference",
            Self::OpenNotFirst { .. } => "OpenNotFirst",
        }
    }

    /// reframe a truncation inside an argument blob as the framing error of
    /// the owning instruction; every other error passes through unchanged
    pub(crate) const fn malformed(self, tag: u64) -> Self {
        match self {
            Self::Truncated => Self::MalformedArguments { tag },
            other => other,
        }
    }
}
