// SPDX-License-Identifier: Apache-2.0

//! Error tree of the KKW18 MPC-in-the-head engine.
//!
//! Every rejection path carries a named variant with a static detail
//! string, so a failed verification states what failed without leaking
//! protocol state. The engine fails closed: a malformed, truncated,
//! tampered, or binding-mismatched proof rejects with one of these
//! variants, never with partial success.

/// errors created by this library
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// engine parameters fail validation or the soundness gate
    #[error("invalid engine parameters: {0}")]
    InvalidParams(&'static str),
    /// the provided circuit fails the engine contract
    #[error("invalid circuit: {0}")]
    InvalidCircuit(&'static str),
    /// the witness is malformed for the engine's circuit or does not
    /// satisfy the claimed statement
    #[error("invalid witness: {0}")]
    InvalidWitness(&'static str),
    /// the claimed statement bit count does not match the circuit
    #[error("invalid statement: {0}")]
    InvalidStatement(&'static str),
    /// proof bytes exceed the engine proof size cap
    #[error("proof of {requested} bytes exceeds maximum {max}")]
    ProofTooLarge {
        /// number of proof bytes presented
        requested: usize,
        /// configured maximum proof size
        max: usize,
    },
    /// proof bytes fail the exact framing contract
    #[error("malformed proof: {0}")]
    MalformedProof(&'static str),
    /// a seed tree opening does not equal the deterministic structure the
    /// challenge requires
    #[error("seed tree opening mismatch: {0}")]
    OpeningMismatch(&'static str),
    /// the recomputed Fiat-Shamir digest does not match the digest in the
    /// proof, which covers altered binding inputs, altered commitments,
    /// and replay across statements
    #[error("Fiat-Shamir challenge mismatch: {0}")]
    ChallengeMismatch(&'static str),
    /// commitment material cannot be rebuilt from the re-derived seeds
    #[error("commitment mismatch: {0}")]
    CommitmentMismatch(&'static str),
    /// a checked repetition simulated to an output that does not match the
    /// statement
    #[error("output mismatch: {0}")]
    OutputMismatch(&'static str),
    /// multihash builder error
    #[error(transparent)]
    Multihash(#[from] multi_hash::Error),
}

impl Error {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::InvalidParams(_) => "InvalidParams",
            Self::InvalidCircuit(_) => "InvalidCircuit",
            Self::InvalidWitness(_) => "InvalidWitness",
            Self::InvalidStatement(_) => "InvalidStatement",
            Self::ProofTooLarge { .. } => "ProofTooLarge",
            Self::MalformedProof(_) => "MalformedProof",
            Self::OpeningMismatch(_) => "OpeningMismatch",
            Self::ChallengeMismatch(_) => "ChallengeMismatch",
            Self::CommitmentMismatch(_) => "CommitmentMismatch",
            Self::OutputMismatch(_) => "OutputMismatch",
            Self::Multihash(_) => "Multihash",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use multi_codec::Codec;

    #[test]
    fn test_error_kind() {
        let err = Error::InvalidParams("x");
        assert_eq!(err.kind(), "InvalidParams");
        let err = Error::InvalidCircuit("x");
        assert_eq!(err.kind(), "InvalidCircuit");
        let err = Error::InvalidWitness("x");
        assert_eq!(err.kind(), "InvalidWitness");
        let err = Error::InvalidStatement("x");
        assert_eq!(err.kind(), "InvalidStatement");
        let err = Error::ProofTooLarge {
            requested: 1,
            max: 0,
        };
        assert_eq!(err.kind(), "ProofTooLarge");
        let err = Error::MalformedProof("x");
        assert_eq!(err.kind(), "MalformedProof");
        let err = Error::OpeningMismatch("x");
        assert_eq!(err.kind(), "OpeningMismatch");
        let err = Error::ChallengeMismatch("x");
        assert_eq!(err.kind(), "ChallengeMismatch");
        let err = Error::CommitmentMismatch("x");
        assert_eq!(err.kind(), "CommitmentMismatch");
        let err = Error::OutputMismatch("x");
        assert_eq!(err.kind(), "OutputMismatch");
        let err = Error::from(
            multi_hash::Builder::new(Codec::Identity).expect_err("Identity is not a hash codec"),
        );
        assert_eq!(err.kind(), "Multihash");
    }

    #[test]
    fn test_error_display() {
        let err = Error::ProofTooLarge {
            requested: 2,
            max: 1,
        };
        assert_eq!(err.to_string(), "proof of 2 bytes exceeds maximum 1");
        let err = Error::MalformedProof("bad header");
        assert_eq!(err.to_string(), "malformed proof: bad header");
    }

    #[test]
    fn test_error_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
    }
}
