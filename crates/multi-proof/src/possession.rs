// SPDX-License-Identifier: Apache-2.0

//! The generators of a proof of possession.
//!
//! A run of the `prove_possession` instruction makes a proof of
//! possession of one key, and a run of the `check_possession_verify`
//! instruction checks one against a public key.
//! [`PossessionGenerator`] is the maker of one kind of proof, and
//! [`Generators`] holds the generators a provider accepts.
//!
//! A proof of possession carries the sigil of its generator as its
//! leading canonical varuint — the varuint of the code of the sigil, as
//! [`u64::from`] of the [`Codec`](multi_codec::Codec) gives it — and the bytes behind the
//! varuint are the proof of the generator: a proof of a signature
//! generator is one Multisig of the new key over the message, and the
//! sigil of that Multisig is the generator sigil, so the proof carries
//! no second prefix. [`PossessionGenerator::prove`] returns the bytes
//! behind the sigil, and [`PossessionGenerator::verify`] receives them
//! the same way; the provider of the run writes and reads the sigil.
//!
//! The two calls of the trait carry the `context` parameter of the
//! provider, an opaque byte string of 0 to [`MAX_CONTEXT_LEN`] octets
//! that the engine selects, and the generator uses it for each Multisig
//! that it makes and each one that it checks.

use std::collections::BTreeMap;

use multi_codec::Codec;

// MP-05: the mock generator proves nothing, so a build that carries it
// in a release binary accepts a mock proof as a proof of possession. A
// release build rejects the feature.
#[cfg(all(feature = "mock-possession", not(debug_assertions)))]
compile_error!(
    "the mock-possession feature is for development builds only; a release build must not carry it"
);

/// The maximum length of the `context` parameter of a provider call: 255
/// octets, per the provider rules of the run semantics.
pub const MAX_CONTEXT_LEN: usize = 255;

/// The errors of a proof of possession.
///
/// The type follows the repository error conventions: `#[non_exhaustive]`
/// variants, structured payloads, `thiserror` displays, and a stable
/// `kind()` selector.
#[must_use]
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PossessionError {
    /// the `context` parameter of the call is longer than
    /// [`MAX_CONTEXT_LEN`]
    #[error("provider context of {len} octets exceeds the maximum of 255")]
    ContextTooLarge {
        /// length of the rejected context
        len: usize,
    },
    /// the proof names a generator that the provider does not accept
    #[error("generator {0} is not an accepted generator")]
    UnacceptedGenerator(Codec),
    /// a generator with the same sigil is already in the provider
    #[error("generator {0} is already a generator of the provider")]
    DuplicateSigil(Codec),
    /// no generator of the provider serves the algorithm of the key
    #[error("no generator serves the key codec {0}")]
    UnsupportedKey(Codec),
    /// the failure of the generator behind a call to `prove` or `verify`
    ///
    /// The message is free form, and a generator keeps every secret out
    /// of it.
    #[error("the generator failed: {0}")]
    Generator(String),
}

impl PossessionError {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ContextTooLarge { .. } => "ContextTooLarge",
            Self::UnacceptedGenerator(_) => "UnacceptedGenerator",
            Self::DuplicateSigil(_) => "DuplicateSigil",
            Self::UnsupportedKey(_) => "UnsupportedKey",
            Self::Generator(_) => "Generator",
        }
    }
}

/// The maker of one kind of proof of possession.
///
/// The sigil of the generator is the multi-codec codec of its proof
/// algorithm, as the codec the leading varuint of each proof carries,
/// and every sigil is a codec of the multi-codec table. The generator
/// of the `mock-possession` feature, for example, names the
/// `mock-kem-pop` codec.
///
/// `key_codecs` carries the codecs of the public key algorithms that
/// the generator serves: a provider selects its generator for a proof
/// from the algorithm of the key, and a caller of `check_possession`
/// reads the sigil from the proof.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_proof::possession::{Generators, PossessionGenerator, PossessionError};
///
/// /// a generator of the example: its proofs are empty and always verify
/// struct Empty;
///
/// impl PossessionGenerator for Empty {
///     fn sigil(&self) -> Codec {
///         Codec::MlDsa87Pop
///     }
///
///     fn key_codecs(&self) -> &[Codec] {
///         &[]
///     }
///
///     fn prove(
///         &self,
///         _context: &[u8],
///         _message: &[u8],
///         _key_handle: &[u8],
///     ) -> Result<Vec<u8>, PossessionError> {
///         Ok(Vec::new())
///     }
///
///     fn verify(
///         &self,
///         _context: &[u8],
///         _proof: &[u8],
///         _message: &[u8],
///         _public_key: &[u8],
///     ) -> Result<bool, PossessionError> {
///         Ok(true)
///     }
/// }
///
/// let mut generators = Generators::new();
/// generators.insert(Empty).unwrap();
/// let duplicate = generators.insert(Empty).unwrap_err();
/// assert_eq!(duplicate, PossessionError::DuplicateSigil(Codec::MlDsa87Pop));
/// assert!(generators.get(Codec::MlDsa87Pop).is_some());
/// ```
pub trait PossessionGenerator {
    /// The multi-codec codec of the generator, as the sigil the leading
    /// varuint of each proof it makes carries.
    fn sigil(&self) -> Codec;

    /// The multi-codec codecs of the public key algorithms this
    /// generator serves.
    fn key_codecs(&self) -> &[Codec];

    /// Make the proof of possession of the key that `key_handle` names.
    ///
    /// The context is the `context` parameter of the provider call, and
    /// the generator uses it for each Multisig that it makes. The
    /// returned bytes are the proof behind the sigil of the generator.
    ///
    /// # Errors
    ///
    /// Returns [`PossessionError::ContextTooLarge`] when the context is
    /// longer than [`MAX_CONTEXT_LEN`], and one error of the generator
    /// when the proof fails.
    fn prove(
        &self,
        context: &[u8],
        message: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, PossessionError>;

    /// Check the proof of possession over `message` for `public_key`.
    ///
    /// The context is the `context` parameter of the provider call, and
    /// the generator uses it for each Multisig that it checks.
    ///
    /// # Errors
    ///
    /// Returns [`PossessionError::ContextTooLarge`] when the context is
    /// longer than [`MAX_CONTEXT_LEN`], and one error of the generator
    /// when the check cannot run.
    fn verify(
        &self,
        context: &[u8],
        proof: &[u8],
        message: &[u8],
        public_key: &[u8],
    ) -> Result<bool, PossessionError>;
}

/// The generators of a proof of possession that a provider accepts.
///
/// A provider gives the generators to each of its two possession calls.
/// `Generators` holds one generator per sigil, and a second generator
/// with a sigil in the map rejects.
#[derive(Default)]
pub struct Generators {
    /// the accepted generators in the codec order of the multi-codec
    /// table, the order the `Ord` of the `Codec` type gives
    generators: BTreeMap<Codec, Box<dyn PossessionGenerator>>,
}

impl core::fmt::Debug for Generators {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Generators")
            .field(&self.sigils().collect::<Vec<Codec>>())
            .finish()
    }
}

impl Generators {
    /// The empty set of generators.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept a generator.
    ///
    /// # Errors
    ///
    /// Returns [`PossessionError::DuplicateSigil`] when a generator with
    /// the sigil of the generator is in the map.
    pub fn insert(
        &mut self,
        generator: impl PossessionGenerator + 'static,
    ) -> Result<(), PossessionError> {
        let sigil = generator.sigil();
        if self.generators.contains_key(&sigil) {
            return Err(PossessionError::DuplicateSigil(sigil));
        }
        self.generators.insert(sigil, Box::new(generator));
        Ok(())
    }

    /// The generator of a sigil, or `None` when the provider does not
    /// accept it.
    #[must_use]
    pub fn get(&self, sigil: Codec) -> Option<&dyn PossessionGenerator> {
        self.generators.get(&sigil).map(AsRef::as_ref)
    }

    /// The count of the accepted generators.
    #[must_use]
    pub fn len(&self) -> usize {
        self.generators.len()
    }

    /// Whether the set holds no generator.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.generators.is_empty()
    }

    /// The sigils of the accepted generators, in the codec order of the
    /// multi-codec table.
    pub fn sigils(&self) -> impl Iterator<Item = Codec> + '_ {
        self.generators.keys().copied()
    }
}

#[cfg(feature = "mock-possession")]
pub use self::mock::MockGenerator;

/// The mock generator of a proof of possession, behind the
/// `mock-possession` feature.
///
/// A build without the feature carries nothing of the module, and a
/// network that uses the generator gives no possession security: the
/// generator serves the mock key codec of its sigil only, its proof is
/// empty, and it always verifies. A consumer with a `fips` or `cnsa2`
/// build rejects the generator also when the feature is on, and a
/// production entry carries no proof of the generator.
#[cfg(feature = "mock-possession")]
mod mock {
    use super::{Codec, MAX_CONTEXT_LEN, PossessionError, PossessionGenerator};

    /// The mock generator of a proof of possession.
    #[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
    pub struct MockGenerator;

    impl PossessionGenerator for MockGenerator {
        fn sigil(&self) -> Codec {
            Codec::MockKemPop
        }

        fn key_codecs(&self) -> &[Codec] {
            // MP-05: the mock generator binds to the mock key codec of
            // its sigil only. A proof of the generator serves no real
            // key, so a verifier that reads the key codecs of the
            // generator never treats a mock proof as a proof of a real
            // ML-KEM key.
            const MOCK_KEY_CODECS: [Codec; 1] = [Codec::MockKemPop];
            &MOCK_KEY_CODECS
        }

        fn prove(
            &self,
            context: &[u8],
            _message: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, PossessionError> {
            check_context(context)?;
            Ok(Vec::new())
        }

        fn verify(
            &self,
            context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<bool, PossessionError> {
            check_context(context).map(|()| true)
        }
    }

    /// the context rule of the provider: 0 to 255 octets
    fn check_context(context: &[u8]) -> Result<(), PossessionError> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(PossessionError::ContextTooLarge { len: context.len() });
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::{Codec, MAX_CONTEXT_LEN, MockGenerator, PossessionError, PossessionGenerator};

        /// the mock proof is empty, and it always verifies with its sigil
        #[test]
        fn test_mock_round_trip() {
            let mock = MockGenerator;
            let proof = mock.prove(b"", b"message", b"handle").unwrap();
            assert!(proof.is_empty(), "empty proof");
            let verify = mock.verify(b"", &proof, b"message", b"public-key");
            assert!(verify.unwrap(), "always verifies");
            assert_eq!(mock.sigil(), Codec::MockKemPop);
            assert_eq!(u64::from(mock.sigil()), 0xd0_4018, "mock-kem-pop code");
            let codecs = mock.key_codecs();
            assert_eq!(
                codecs,
                &[Codec::MockKemPop],
                "the mock serves the mock key codec only"
            );
        }

        /// a context above 255 octets rejects with the typed error
        #[test]
        fn test_mock_context_cap() {
            let mock = MockGenerator;
            let context = vec![0u8; MAX_CONTEXT_LEN + 1];
            let prove = mock.prove(&context, b"message", b"handle");
            assert!(matches!(
                prove,
                Err(PossessionError::ContextTooLarge { len })
                if len == MAX_CONTEXT_LEN + 1
            ));
            let verify = mock.verify(&context, &[], b"message", b"public-key");
            assert!(matches!(
                verify,
                Err(PossessionError::ContextTooLarge { len })
                if len == MAX_CONTEXT_LEN + 1
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Codec, Generators, MAX_CONTEXT_LEN, PossessionError, PossessionGenerator};

    /// the sigils of the test generators, in codec order
    const TEST_SIGIL_A: Codec = Codec::MlDsa87Pop;
    /// the sigil of the second test generator
    const TEST_SIGIL_B: Codec = Codec::MockKemPop;
    /// the sigil no test generator carries
    const TEST_SIGIL_OTHER: Codec = Codec::Ed25519Pub;

    /// a test generator of one sigil, with empty proofs that always
    /// verify, and the ML-DSA-87 public key codec it serves
    struct TestGenerator(Codec);

    impl PossessionGenerator for TestGenerator {
        fn sigil(&self) -> Codec {
            self.0
        }

        fn key_codecs(&self) -> &[Codec] {
            const KEY_CODECS: [Codec; 1] = [Codec::MlDsa87Pub];
            &KEY_CODECS
        }

        fn prove(
            &self,
            context: &[u8],
            _message: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, PossessionError> {
            check_context(context)?;
            Ok(Vec::new())
        }

        fn verify(
            &self,
            context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<bool, PossessionError> {
            check_context(context).map(|()| true)
        }
    }

    /// the context rule of the provider: 0 to 255 octets
    fn check_context(context: &[u8]) -> Result<(), PossessionError> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(PossessionError::ContextTooLarge { len: context.len() });
        }
        Ok(())
    }

    /// the set holds one generator per sigil, in codec order, and a
    /// second generator with a sigil in the map rejects
    #[test]
    fn test_generators_hold_one_generator_per_sigil() {
        let mut generators = Generators::new();
        assert!(generators.is_empty());
        generators.insert(TestGenerator(TEST_SIGIL_A)).unwrap();
        generators.insert(TestGenerator(TEST_SIGIL_B)).unwrap();
        assert_eq!(generators.len(), 2);
        assert!(!generators.is_empty());
        let sigils = generators.sigils().collect::<Vec<Codec>>();
        assert_eq!(sigils, vec![TEST_SIGIL_A, TEST_SIGIL_B]);
        assert!(generators.get(TEST_SIGIL_A).is_some());
        assert!(generators.get(TEST_SIGIL_B).is_some());
        assert!(generators.get(TEST_SIGIL_OTHER).is_none());
        let error = generators.insert(TestGenerator(TEST_SIGIL_A)).unwrap_err();
        assert_eq!(
            error,
            PossessionError::DuplicateSigil(TEST_SIGIL_A),
            "duplicate sigil"
        );
        assert_eq!(error.kind(), "DuplicateSigil");
        assert_eq!(generators.len(), 2, "the rejected insert adds nothing");
    }

    /// the prove and verify calls of the set carry the context rule
    #[test]
    fn test_generators_carry_the_context_rule() {
        let mut generators = Generators::new();
        generators.insert(TestGenerator(TEST_SIGIL_A)).unwrap();
        let generator = generators.get(TEST_SIGIL_A).unwrap();
        let long = vec![0u8; MAX_CONTEXT_LEN + 1];
        let prove = generator.prove(&long, b"message", b"handle");
        assert!(matches!(
            prove,
            Err(PossessionError::ContextTooLarge { len })
            if len == MAX_CONTEXT_LEN + 1
        ));
        let verify = generator.verify(&long, &[], b"message", b"public-key");
        assert!(matches!(
            verify,
            Err(PossessionError::ContextTooLarge { len })
            if len == MAX_CONTEXT_LEN + 1
        ));
        let verify = generator.verify(b"", &[], b"message", b"public-key");
        assert!(verify.unwrap());
    }
}
