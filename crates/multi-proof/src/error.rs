// SPDX-License-Identifier: Apache-2.0

//! Errors created by this library
//!
//! Every rejection of the container rules fails closed: a decode that
//! returns an error consumed nothing, so a rejected Multiproof enters no
//! run and no execution surface. The error type follows the repository
//! error conventions: `#[non_exhaustive]` variants, structured payloads,
//! `thiserror` displays, and a stable `kind()` selector. The `Wire`
//! variant carries the boxed runtime error of the sealed VBARE form,
//! whose source is untyped, so the error type derives no `Clone`,
//! `PartialEq`, or `Eq`.

#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// the input ends inside the container framing
    #[error("input ends inside the framing")]
    Truncated,
    /// a varuint is not the canonical minimal-length encoding
    #[error("varuint is not the canonical minimal-length encoding")]
    NonCanonicalVarint,
    /// the leading varuint is not the Multiproof evidence sigil
    #[error("the input does not open with the multiproof evidence sigil")]
    MissingSigil,
    /// the leading sigil is a removed sigil value
    #[error("removed sigil: {0}")]
    RemovedSigil(u64),
    /// the container version is not the version of this release
    #[error("container version {0} does not exist in this release")]
    UnknownContainerVersion(u64),
    /// public value 0 is not the sigil of a hash function of the
    /// multicodec table
    #[error("public value 0 is not a multihash function sigil")]
    InvalidValue0,
    /// the number of public values exceeds the public-value cap
    #[error("public value count {count} exceeds maximum {max}")]
    TooManyPublicValues {
        /// public value count of the container
        count: usize,
        /// maximum public value count of the cap
        max: usize,
    },
    /// a public value tag is outside the defined tag set
    #[error("unknown public value tag: {0}")]
    UnknownValueTag(u64),
    /// a public value exceeds the value cap
    #[error("public value of {len} octets exceeds maximum {max}")]
    ValueTooLarge {
        /// length of the rejected value
        len: usize,
        /// maximum value length of the cap
        max: usize,
    },
    /// a reference is not a valid UTF-8 string
    #[error("a reference is not a valid UTF-8 name")]
    InvalidReference(#[from] std::string::FromUtf8Error),
    /// a `push` index does not name a public value of the container
    #[error("push index {index} exceeds public value count {count}")]
    ValueIndexOutOfRange {
        /// the rejected index value
        index: u32,
        /// public value count of the container
        count: usize,
    },
    /// a reference exceeds the reference cap
    #[error("reference of {len} octets exceeds maximum {max}")]
    ReferenceTooLarge {
        /// length of the rejected reference
        len: usize,
        /// maximum reference length of the cap
        max: usize,
    },
    /// octets follow the end of the transcript inside the container
    #[error("{0} trailing octets follow the container")]
    TrailingBytes(usize),
    /// the decoded container exceeds the decoded-size cap
    #[error("decoded input of {claimed} octets exceeds maximum {max}")]
    InputTooLarge {
        /// consumed length of the rejected input
        claimed: usize,
        /// maximum decoded size of the cap
        max: usize,
    },
    /// an instruction of the full table is inside no union member of the
    /// newest schema version of the sealed VBARE form
    #[cfg(feature = "vbare")]
    #[error("instruction tag {tag} is inside no union member of the newest sealed schema")]
    InstructionNotInSchema {
        /// the tag of the instruction of the full table
        tag: u64,
    },
    /// a transcript rejection of the multi-transcript crate
    #[error(transparent)]
    Transcript(#[from] multi_transcript::Error),
    /// an error of the sealed VBARE form of the container
    #[cfg(feature = "vbare")]
    #[error(transparent)]
    Wire(#[from] multi_util::serde::vbare::WireError),
}

impl Error {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Truncated => "Truncated",
            Self::NonCanonicalVarint => "NonCanonicalVarint",
            Self::MissingSigil => "MissingSigil",
            Self::RemovedSigil(_) => "RemovedSigil",
            Self::UnknownContainerVersion(_) => "UnknownContainerVersion",
            Self::InvalidValue0 => "InvalidValue0",
            Self::ValueIndexOutOfRange { .. } => "ValueIndexOutOfRange",
            Self::TooManyPublicValues { .. } => "TooManyPublicValues",
            Self::UnknownValueTag(_) => "UnknownValueTag",
            Self::ValueTooLarge { .. } => "ValueTooLarge",
            Self::InvalidReference(_) => "InvalidReference",
            Self::ReferenceTooLarge { .. } => "ReferenceTooLarge",
            Self::TrailingBytes(_) => "TrailingBytes",
            Self::InputTooLarge { .. } => "InputTooLarge",
            #[cfg(feature = "vbare")]
            Self::InstructionNotInSchema { .. } => "InstructionNotInSchema",
            Self::Transcript(_) => "Transcript",
            #[cfg(feature = "vbare")]
            Self::Wire(_) => "Wire",
        }
    }
}
