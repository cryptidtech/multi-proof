// SPDX-License-Identifier: Apache-2.0

//! The program digest rules and the policy descriptor pin.
//!
//! The digest over a program's canonical wire bytes is blake3-256 by
//! default and SHA2-256 under the `fips` feature. A policy descriptor
//! carries the program bytes and their digest; the pin check recomputes
//! the digest over the bytes it is about to execute and rejects a
//! mismatch, so a program the deployment does not publish cannot enter
//! its verification path.

use crate::error::Error;
use crate::program::Program;

/// The digest over the program bytes: blake3-256 by default and SHA2-256
/// under the `fips` feature. A descriptor pinned in one configuration
/// rejects in the other.
#[must_use]
pub fn program_digest(bytes: &[u8]) -> [u8; 32] {
    #[cfg(feature = "fips")]
    {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(bytes).into()
    }
    #[cfg(not(feature = "fips"))]
    {
        *blake3::hash(bytes).as_bytes()
    }
}

/// The policy record that pins a program's canonical bytes and their
/// digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramDescriptor {
    /// the pinned program
    pub program: Program,
    /// the digest over the pinned program's canonical bytes
    pub digest: [u8; 32],
}

impl ProgramDescriptor {
    /// Build a descriptor over a program, computing its digest.
    #[must_use]
    pub fn new(program: Program) -> Self {
        let digest = program.digest();
        Self { program, digest }
    }

    /// The pin check: recompute the digest over the descriptor's program
    /// bytes and compare it against the descriptor's digest.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DigestMismatch`] when the recomputed digest
    /// differs from the descriptor's digest.
    pub fn check(&self) -> Result<(), Error> {
        if program_digest(&self.program.encode()) == self.digest {
            Ok(())
        } else {
            Err(Error::DigestMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instruction::Instruction;
    use crate::program::ProgramRole;

    /// a small fixed program for the digest and pin tests
    fn test_program() -> Program {
        Program::new(
            ProgramRole::Prover,
            vec![
                Instruction::Absorb {
                    data_id: b"statement".to_vec(),
                },
                Instruction::Seal,
            ],
        )
        .expect("test program satisfies the caps and side rules")
    }

    #[test]
    fn digest_matches_the_primary_hash() {
        let bytes = b"multi-transcript program container";
        #[cfg(feature = "fips")]
        {
            use sha2::{Digest as _, Sha256};
            let expected: [u8; 32] = Sha256::digest(bytes).into();
            assert_eq!(program_digest(bytes), expected);
        }
        #[cfg(not(feature = "fips"))]
        {
            let expected = *blake3::hash(bytes).as_bytes();
            assert_eq!(program_digest(bytes), expected);
        }
        assert_eq!(program_digest(bytes), program_digest(bytes));
        assert_ne!(program_digest(bytes), program_digest(b"another program"));
    }

    #[test]
    fn program_digest_tracks_the_wire_bytes() {
        let program = test_program();
        assert_eq!(program.digest(), program_digest(&program.encode()));
        let other = Program::new(
            ProgramRole::Prover,
            vec![
                Instruction::Absorb {
                    data_id: b"other".to_vec(),
                },
                Instruction::Seal,
            ],
        )
        .expect("test program satisfies the caps and side rules");
        assert_ne!(program.digest(), other.digest());
    }

    #[test]
    fn descriptor_pin_check_accepts_and_rejects() {
        let descriptor = ProgramDescriptor::new(test_program());
        assert!(descriptor.check().is_ok());
        let tampered = ProgramDescriptor {
            digest: [0u8; 32],
            program: descriptor.program.clone(),
        };
        let error = tampered.check().expect_err("a tampered digest rejects");
        assert_eq!(error.kind(), "DigestMismatch");
    }
}

#[test]
fn digest_known_answer_vector() {
    // the canonical wire of the minimal verifier program
    // `[Instruction::CheckFreshness]` — the eight octets
    // `91 80 c1 06 00 01 04 00`
    let bytes = [0x91, 0x80, 0xc1, 0x06, 0x00, 0x01, 0x04, 0x00];
    #[cfg(feature = "fips")]
    {
        let expected = [
            0xbc, 0xca, 0x21, 0xbe, 0xf9, 0x00, 0x39, 0x41, 0x62, 0x57, 0x82, 0x44, 0xed, 0xa6,
            0xfc, 0x02, 0x67, 0xf1, 0x7d, 0xa9, 0x7e, 0xda, 0xba, 0x06, 0xc8, 0x8c, 0x09, 0x5a,
            0x39, 0x2d, 0xfb, 0x26,
        ];
        assert_eq!(program_digest(&bytes), expected);
    }
    #[cfg(not(feature = "fips"))]
    {
        let expected = [
            0x32, 0xf2, 0x2d, 0xbb, 0x54, 0x84, 0xdb, 0x42, 0xec, 0x0d, 0x37, 0x25, 0x75, 0xbd,
            0x15, 0xeb, 0x4c, 0xec, 0xbf, 0xc0, 0x10, 0x48, 0xfa, 0x75, 0x4f, 0x13, 0xf6, 0x27,
            0x5e, 0xa4, 0xc0, 0x51,
        ];
        assert_eq!(program_digest(&bytes), expected);
    }
}
