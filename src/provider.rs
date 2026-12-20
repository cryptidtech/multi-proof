// SPDX-License-Identifier: Apache-2.0

//! The crypto supplier of the abstract evaluation model.
//!
//! [`CryptoProvider` supplies the
//! hash, the sign, the encapsulate, and the check operations of one run,
//! and [`Verdict` carries the pass or fail
//! property of one check result.
//!
//! Every method takes byte slices, and a method with more than three
//! inputs takes one input struct,
//! [`MpcithInputs`. The provider resolves
//! a key handle to the secret key that it holds, and no secret enters the
//! stack, the container, a log line, or an error message. The container
//! user owns the provider, so this crate gives the operations no meaning
//! beyond their shapes.
//!
//! A check method returns one check result of type `Check`, and its
//! [`Verdict::passed` tells the
//! context whether the check passed. The
//! two generation methods `sign` and `encapsulate` return the byte
//! string that the run pushes on the stack. The check method names mirror
//! the check instructions of the multi-transcript table 1:1, and the
//! `_verify` forms of the transcript call the same provider method and
//! discard nothing but the stack placement, because the verify form
//! pushes no result.
//!
//! Every method takes `&self`. An implementor whose sign or encapsulate
//! advances stateful key material holds that state through interior
//! mutability, so the provider stays shareable across one run.
//!
//! # Examples
//!
//! ```
//! use multi_proof::provider::{CryptoProvider, MpcithInputs, Verdict};
//!
//! /// the canned check result of the example provider
//! struct Canned(bool);
//!
//! impl Verdict for Canned {
//!     fn passed(&self) -> bool {
//!         self.0
//!     }
//! }
//!
//! /// a canned provider: the generation methods return their input, and
//! /// every check result carries one bool
//! struct MockProvider {
//!     passes: bool,
//! }
//!
//! impl CryptoProvider for MockProvider {
//!     type Check = Canned;
//!     type Error = std::io::Error;
//!
//!     fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
//!         let mut out = codec.to_vec();
//!         out.extend_from_slice(data);
//!         Ok(out)
//!     }
//!
//!     fn sign(&self, challenge: &[u8], key_handle: &[u8]) -> Result<Vec<u8>, Self::Error> {
//!         let mut out = key_handle.to_vec();
//!         out.extend_from_slice(challenge);
//!         Ok(out)
//!     }
//!
//!     fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
//!         let mut out = public_key.to_vec();
//!         out.extend_from_slice(plaintext);
//!         Ok(out)
//!     }
//!
//!     fn check_decapsulate(
//!         &self,
//!         _sealed: &[u8],
//!         _expected: &[u8],
//!         _key_handle: &[u8],
//!     ) -> Result<Self::Check, Self::Error> {
//!         Ok(Canned(self.passes))
//!     }
//!
//!     fn check_combined_signature(
//!         &self,
//!         _signature: &[u8],
//!         _expected_msg: &[u8],
//!         _public_key: &[u8],
//!     ) -> Result<Self::Check, Self::Error> {
//!         Ok(Canned(self.passes))
//!     }
//!
//!     fn check_detached_signature(
//!         &self,
//!         _signature: &[u8],
//!         _msg: &[u8],
//!         _public_key: &[u8],
//!     ) -> Result<Self::Check, Self::Error> {
//!         Ok(Canned(self.passes))
//!     }
//!
//!     fn check_preimage(&self, _preimage: &[u8], _digest: &[u8]) -> Result<Self::Check, Self::Error> {
//!         Ok(Canned(self.passes))
//!     }
//!
//!     fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
//!         Ok(Canned(self.passes))
//!     }
//! }
//!
//! let run = MockProvider { passes: true };
//! assert_eq!(run.hash(b"data", b"\x13")?, b"\x13data");
//! assert_eq!(run.sign(b"challenge", b"handle")?, b"handlechallenge");
//! assert!(run.check_preimage(b"preimage", b"digest")?.passed());
//! let inputs = MpcithInputs {
//!     proof: b"proof",
//!     seed: b"seed",
//!     public_key: b"key",
//!     circuit_steps: b"steps",
//! };
//! assert!(run.check_mpcith(&inputs)?.passed());
//! # Ok::<(), std::io::Error>(())
//! ```

/// The pass or fail property of one check result.
pub trait Verdict {
    /// Whether the check passed.
    #[must_use]
    fn passed(&self) -> bool;
}

/// The input values of [`CryptoProvider::check_mpcith`].
///
/// The container user builds the struct, and the four byte slices are the
/// operands of the `check_mpcith` instruction of the transcript: the proof,
/// its Fiat-Shamir seed, the public key, and the steps that describe the
/// circuit relation the proof checks.
#[derive(Debug, Clone, Copy)]
pub struct MpcithInputs<'a> {
    /// the MPC-in-the-head proof to check
    pub proof: &'a [u8],
    /// the Fiat-Shamir seed of the proof
    pub seed: &'a [u8],
    /// the public key the proof commits to
    pub public_key: &'a [u8],
    /// the steps that describe the circuit relation of the proof
    pub circuit_steps: &'a [u8],
}

/// The supplier of the cryptographic operations of one run.
///
/// The module documents the shapes: byte slices in, one byte string or
/// one check result of type `Check` out, and no secret in any output.
pub trait CryptoProvider {
    /// The check result one check method returns.
    type Check: Verdict;
    /// The error of a rejected method call.
    type Error: std::error::Error + 'static;

    /// Hash `data` under the hash codec that `codec` names.
    ///
    /// `codec` is the canonical varuint bytes that name the codec,
    /// exactly as the `hash` instruction pops it.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the codec names no hash
    /// that the provider supports, or when the hashing fails.
    fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Sign the challenge over the key that `key_handle` names.
    ///
    /// The returned signature is the proof data a prover run leaves on
    /// the stack.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the handle names no key
    /// that the provider holds, or when the signing fails.
    fn sign(&self, challenge: &[u8], key_handle: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Seal `plaintext` to `public_key`.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the encapsulation fails.
    fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Open `sealed` with the key that `key_handle` names and compare the
    /// plaintext with `expected`.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_decapsulate(
        &self,
        sealed: &[u8],
        expected: &[u8],
        key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error>;

    /// Check a combined `signature` under `public_key`, where the
    /// embedded message must equal `expected_msg` byte for byte.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_combined_signature(
        &self,
        signature: &[u8],
        expected_msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error>;

    /// Check a detached `signature` over `msg` under `public_key`.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_detached_signature(
        &self,
        signature: &[u8],
        msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error>;

    /// Hash `preimage` with the hash codec of `digest` and compare the
    /// result with `digest`.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_preimage(&self, preimage: &[u8], digest: &[u8]) -> Result<Self::Check, Self::Error>;

    /// Check an MPC-in-the-head proof of the circuit relation that
    /// [`MpcithInputs::circuit_steps`] describes, for
    /// [`MpcithInputs::public_key`], with [`MpcithInputs::seed`] as its
    /// Fiat-Shamir seed.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_mpcith(&self, inputs: &MpcithInputs) -> Result<Self::Check, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::{CryptoProvider, MpcithInputs, Verdict};

    /// the canned check result of the mock provider
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Check(bool);

    impl Verdict for Check {
        fn passed(&self) -> bool {
            self.0
        }
    }

    /// a canned provider: the generation methods return their input, and
    /// every check result carries one bool
    struct MockProvider {
        passing: bool,
    }

    impl CryptoProvider for MockProvider {
        type Check = Check;
        type Error = std::io::Error;

        fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            let mut out = codec.to_vec();
            out.extend_from_slice(data);
            Ok(out)
        }

        fn sign(&self, challenge: &[u8], key_handle: &[u8]) -> Result<Vec<u8>, Self::Error> {
            let mut out = key_handle.to_vec();
            out.extend_from_slice(challenge);
            Ok(out)
        }

        fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
            let mut out = public_key.to_vec();
            out.extend_from_slice(plaintext);
            Ok(out)
        }

        fn check_decapsulate(
            &self,
            _sealed: &[u8],
            _expected: &[u8],
            _key_handle: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(Check(self.passing))
        }

        fn check_combined_signature(
            &self,
            _signature: &[u8],
            _expected_msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(Check(self.passing))
        }

        fn check_detached_signature(
            &self,
            _signature: &[u8],
            _msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(Check(self.passing))
        }

        fn check_preimage(
            &self,
            _preimage: &[u8],
            _digest: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(Check(self.passing))
        }

        fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
            Ok(Check(self.passing))
        }
    }

    /// the generation methods return the byte string the run pushes
    #[test]
    fn test_generation_methods() {
        let run = MockProvider { passing: true };
        assert_eq!(run.hash(b"data", b"\x13").unwrap(), b"\x13data");
        assert_eq!(
            run.sign(b"challenge", b"handle").unwrap(),
            b"handlechallenge"
        );
        assert_eq!(
            run.encapsulate(b"plaintext", b"key").unwrap(),
            b"keyplaintext"
        );
    }

    /// every check method reports its verdict through the Verdict trait
    #[test]
    fn test_check_methods() {
        let inputs = MpcithInputs {
            proof: b"proof",
            seed: b"seed",
            public_key: b"key",
            circuit_steps: b"steps",
        };
        let passing = MockProvider { passing: true };
        for verdict in [
            passing
                .check_decapsulate(b"sealed", b"expected", b"handle")
                .unwrap(),
            passing
                .check_combined_signature(b"signature", b"msg", b"key")
                .unwrap(),
            passing
                .check_detached_signature(b"signature", b"msg", b"key")
                .unwrap(),
            passing.check_preimage(b"preimage", b"digest").unwrap(),
            passing.check_mpcith(&inputs).unwrap(),
        ] {
            assert!(verdict.passed());
        }
        let failing = MockProvider { passing: false };
        for verdict in [
            failing
                .check_decapsulate(b"sealed", b"expected", b"handle")
                .unwrap(),
            failing
                .check_combined_signature(b"signature", b"msg", b"key")
                .unwrap(),
            failing
                .check_detached_signature(b"signature", b"msg", b"key")
                .unwrap(),
            failing.check_preimage(b"preimage", b"digest").unwrap(),
            failing.check_mpcith(&inputs).unwrap(),
        ] {
            assert!(!verdict.passed());
        }
    }
}
