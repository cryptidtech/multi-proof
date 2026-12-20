// SPDX-License-Identifier: Apache-2.0

//! The two container roles: verifier and prover.
//!
//! The role names the side of the proof the container is for, and the
//! container role must equal the role of its transcript: a prover
//! container carries a prover transcript, and a verifier container
//! carries a verifier transcript. A container whose role disagrees with
//! its transcript rejects at decode.

use crate::error::Error;

/// The role of a Multiproof: the side of the proof the container is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// the checking side: the transcript pushes the proof data and the
    /// public keys through references and runs the check instructions
    Verifier,
    /// the generating side: the transcript runs at least one generation
    /// instruction and ends with exactly one value on the stack, the proof
    /// data
    Prover,
}

impl Role {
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
}

impl core::fmt::Display for Role {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Verifier => "verifier",
            Self::Prover => "prover",
        })
    }
}

impl core::str::FromStr for Role {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "verifier" | "Verifier" => Ok(Self::Verifier),
            "prover" | "Prover" => Ok(Self::Prover),
            _ => Err(Error::UnknownRoleName),
        }
    }
}

impl From<Role> for multi_transcript::TranscriptRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Verifier => Self::Verifier,
            Role::Prover => Self::Prover,
        }
    }
}

impl TryFrom<multi_transcript::TranscriptRole> for Role {
    type Error = Error;

    fn try_from(role: multi_transcript::TranscriptRole) -> Result<Self, Self::Error> {
        match role {
            multi_transcript::TranscriptRole::Verifier => Ok(Self::Verifier),
            multi_transcript::TranscriptRole::Prover => Ok(Self::Prover),
        }
    }
}
