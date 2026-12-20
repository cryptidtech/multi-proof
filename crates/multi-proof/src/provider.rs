// SPDX-License-Identifier: Apache-2.0

//! The crypto supplier of the abstract evaluation model.
//!
//! [`CryptoProvider` supplies the
//! hash, the sign, the encapsulate, the check, and the possession
//! operations of one run, and [`Verdict` carries the pass or fail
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
//! three generation methods `sign`, `encapsulate`, and `prove_possession`
//! return the byte string that the run pushes on the stack, and
//! `prove_possession` returns a proof that starts with the sigil of its
//! generator. The check method names mirror the check instructions of
//! the multi-transcript table 1:1, and the `_verify` forms of the
//! transcript call the same provider method and discard nothing but the
//! stack placement, because the verify form pushes no result.
//!
//! # The context parameter
//!
//! Four calls carry one `context` parameter: `check_detached_signature`,
//! `sign`, `prove_possession`, and `check_possession`. The parameter is
//! an opaque byte string of 0 to 255 octets that the engine selects, and
//! the calls pass it to the key material that they touch. The
//! provenance-log engine passes an empty context and keeps its behavior.
//! An implementor rejects a context of more than 255 octets with one
//! typed error, and
//! [`PossessionError::ContextTooLarge`]
//! is the type the possession calls carry through
//! [`PossessionGenerator`].
//!
//! # The inline threshold and the group threshold
//!
//! `check_detached_signature` serves the slot checks of the three
//! signature threshold instructions, and the rules around it:
//!
//! - The immediate operands of `CheckThreshold(k, n)` are `k` and `n`,
//!   with `1 <= k <= n <= 32`, the
//!   [`multi_transcript::MAX_THRESHOLD_SIGNERS`]
//!   cap. An empty signature is an absent signature, the instruction
//!   checks each slot that has a signature, and two equal keys among the
//!   `n` keys stop the run with an error. A provider error in one slot
//!   stops the run.
//! - The context of the four calls above is the context parameter the
//!   engine selects: the engine passes the same context to one
//!   `check_detached_signature` call of each slot, so its rules about the
//!   context reach every slot check.
//! - For the group threshold, the engine supplies a membership source.
//!   For a `group` and a `member`, the source states if the member is in
//!   the group. For a `member` and a key-name, the source gives the keys
//!   of that member that the key-name names, one key or more, or no key.
//!   The engine defines how many keys of one member the check needs: the
//!   number is 1 or more, and it is not more than the count of the keys
//!   that the source gives.
//! - `signatures` of a `CheckGroupThresholdVerify` run is a canonical
//!   list of pairs: a varuint count, and then a member and a canonical
//!   list of one Multisig for each key of that member, as varbytes. The
//!   Multisig at a position of a pair verifies against the key at the
//!   same position of the key set of that member. The pairs are in
//!   ascending byte order of the member, no member occurs two times, the
//!   count is at most 32, and `minimum` is a canonical varuint of 1 or
//!   more.
//! - A pair is valid when its member is in the group, the source gives
//!   the keys, the count of its Multisigs meets the number that the
//!   engine requires, and each Multisig verifies over the message with
//!   its key. A subject sends only valid signatures: one pair that is
//!   not valid fails the check. A source that cannot answer stops the
//!   run with an error, and the engine states the error.
//!
//! # The possession calls
//!
//! `prove_possession` makes a proof of possession of the key that
//! `key_handle` names, and `check_possession` checks one against
//! `public_key`. The proof starts with the varuint sigil of its
//! generator, and the bytes behind the sigil are the proof of that
//! generator: for a signature generator, one Multisig of the new key
//! over the message, whose sigil is the generator sigil, so the proof
//! carries no second prefix. The generators a provider accepts are
//! [`crate::possession::Generators`] items, one generator
//! per sigil, and the provider selects the generator of a proof from
//! the algorithm of the key.
//!
//! The check rules of one proof:
//!
//! - `prove_possession` accepts only a challenge that `squeeze` made in
//!   the same run; the engine holds that rule.
//! - `check_possession` reads the sigil of the proof and checks it with
//!   that generator. A generator the provider does not accept fails the
//!   check: one check result with a failing verdict. A proof that does
//!   not decode stops the run with an error, and the implementor states
//!   the error.
//!
//! Every method takes `&self`. An implementor whose sign or encapsulate
//! advances stateful key material holds that state through interior
//! mutability, so the provider stays shareable across one run.
//!
//! # Examples
//!
//! ```
//! use multi_proof::possession::{Generators, PossessionError};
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
//!     generators: Generators,
//! }
//!
//! impl CryptoProvider for MockProvider {
//!     type Check = Canned;
//!     type Error = PossessionError;
//!
//!     fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
//!         let mut out = codec.to_vec();
//!         out.extend_from_slice(data);
//!         Ok(out)
//!     }
//!
//!     fn sign(
//!         &self,
//!         _context: &[u8],
//!         challenge: &[u8],
//!         key_handle: &[u8],
//!     ) -> Result<Vec<u8>, Self::Error> {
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
//!         _context: &[u8],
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
//!
//!     fn prove_possession(
//!         &self,
//!         _context: &[u8],
//!         _challenge: &[u8],
//!         _key_handle: &[u8],
//!     ) -> Result<Vec<u8>, Self::Error> {
//!         // the implementor selects the generator for the key and
//!         // prefixes the proof with the sigil of that generator; the
//!         // mock proof of the example stays empty
//!         Ok(Vec::new())
//!     }
//!
//!     fn check_possession(
//!         &self,
//!         _context: &[u8],
//!         _proof: &[u8],
//!         _message: &[u8],
//!         _public_key: &[u8],
//!     ) -> Result<Self::Check, Self::Error> {
//!         Ok(Canned(self.passes))
//!     }
//! }
//!
//! let run = MockProvider {
//!     passes: true,
//!     generators: Generators::new(),
//! };
//! assert_eq!(run.hash(b"data", b"\x13")?, b"\x13data");
//! assert_eq!(run.sign(b"", b"challenge", b"handle")?, b"handlechallenge");
//! assert!(run.check_preimage(b"preimage", b"digest")?.passed());
//! let inputs = MpcithInputs {
//!     proof: b"proof",
//!     seed: b"seed",
//!     public_key: b"key",
//!     circuit_steps: b"steps",
//! };
//! assert!(run.check_mpcith(&inputs)?.passed());
//! # Ok::<(), PossessionError>(())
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
/// The shapes are byte slices in, one byte string or one check result of
/// type `Check` out, and no secret in any output. The implementor
/// carries the generators the provider accepts as
/// [`crate::possession::Generators`], and the two possession
/// calls select from them.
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
    /// `context` is the `context` parameter of the run, an opaque byte
    /// string of 0 to 255 octets that the engine selects.
    ///
    /// The returned signature is the proof data a prover run leaves on
    /// the stack.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the handle names no key
    /// that the provider holds, or when the signing fails.
    fn sign(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error>;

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
    /// `context` is the `context` parameter of the run, an opaque byte
    /// string of 0 to 255 octets that the engine selects. The inline and
    /// group threshold instructions slot their Multisig checks through
    /// this one call.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_detached_signature(
        &self,
        context: &[u8],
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

    /// Make a proof of possession of the key that `key_handle` names.
    ///
    /// `context` is the `context` parameter of the run, an opaque byte
    /// string of 0 to 255 octets that the engine selects. The
    /// implementor selects the generator of the proof from the algorithm
    /// of the key, and the returned proof starts with the varuint sigil
    /// of that generator, exactly as
    /// [the generator proof](crate::possession::PossessionGenerator::prove)
    /// leaves it behind its sigil.
    ///
    /// The run accepts only a challenge that `squeeze` made in the same
    /// run; the engine holds that rule.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the handle names no key
    /// that the provider holds, when no served generator fits the
    /// algorithm of the key, or when the proof fails.
    fn prove_possession(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error>;

    /// Check a proof of possession over `message` for `public_key`.
    ///
    /// `context` is the `context` parameter of the run, an opaque byte
    /// string of 0 to 255 octets that the engine selects. The proof
    /// starts with the varuint sigil of its generator, and the
    /// implementor checks it with that generator.
    ///
    /// A generator the provider does not accept fails the check: one
    /// check result with a failing verdict. A proof that does not decode
    /// stops the run with an error, and the implementor states it.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor when the method cannot run the
    /// check, and one check result otherwise.
    fn check_possession(
        &self,
        context: &[u8],
        proof: &[u8],
        message: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::{CryptoProvider, MpcithInputs, Verdict};
    use crate::possession::{Generators, PossessionError};

    /// the canned check result of the mock provider
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Check(bool);

    impl Verdict for Check {
        fn passed(&self) -> bool {
            self.0
        }
    }

    /// a canned provider: the generation methods return their inputs,
    /// and every check result carries one bool
    struct MockProvider {
        passing: bool,
    }

    impl CryptoProvider for MockProvider {
        type Check = Check;
        type Error = PossessionError;

        fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            let mut out = codec.to_vec();
            out.extend_from_slice(data);
            Ok(out)
        }

        fn sign(
            &self,
            _context: &[u8],
            challenge: &[u8],
            key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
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
            _context: &[u8],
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

        fn prove_possession(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(Vec::new())
        }

        fn check_possession(
            &self,
            _context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(Check(self.passing))
        }
    }

    /// the generation methods return the byte string the run pushes
    #[test]
    fn test_generation_methods() {
        let run = MockProvider { passing: true };
        assert_eq!(run.hash(b"data", b"\x13").unwrap(), b"\x13data");
        assert_eq!(
            run.sign(b"", b"challenge", b"handle").unwrap(),
            b"handlechallenge"
        );
        assert_eq!(
            run.encapsulate(b"plaintext", b"key").unwrap(),
            b"keyplaintext"
        );
        let proof = run.prove_possession(b"", b"challenge", b"handle").unwrap();
        assert!(proof.is_empty(), "the mock proof stays empty");
    }

    /// the five check methods of the run report their verdicts through
    /// the Verdict trait
    #[test]
    fn test_check_methods() {
        let inputs = MpcithInputs {
            proof: b"proof",
            seed: b"seed",
            public_key: b"key",
            circuit_steps: b"steps",
        };
        let provider = MockProvider { passing: true };
        let passing = [
            provider
                .check_decapsulate(b"sealed", b"expected", b"handle")
                .unwrap(),
            provider
                .check_combined_signature(b"signature", b"msg", b"key")
                .unwrap(),
            provider
                .check_detached_signature(b"", b"signature", b"msg", b"key")
                .unwrap(),
            provider.check_preimage(b"preimage", b"digest").unwrap(),
            provider.check_mpcith(&inputs).unwrap(),
            provider
                .check_possession(b"", b"proof", b"message", b"key")
                .unwrap(),
        ];
        for verdict in &passing {
            assert!(verdict.passed());
        }
        let provider = MockProvider { passing: false };
        let failing = [
            provider.check_preimage(b"preimage", b"digest").unwrap(),
            provider
                .check_possession(b"", b"proof", b"message", b"key")
                .unwrap(),
        ];
        for verdict in &failing {
            assert!(!verdict.passed());
        }
    }

    /// the empty generator set stays empty, as the possession calls of
    /// the implementor select from it
    #[test]
    fn test_generators_state() {
        let generators = Generators::new();
        assert!(generators.is_empty());
    }
}
