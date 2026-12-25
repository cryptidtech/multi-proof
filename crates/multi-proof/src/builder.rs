// SPDX-License-Identifier: Apache-2.0

//! The constructor of a [`Multiproof`].
//!
//! The fields of a Multiproof are private and [`Builder`] is the one
//! constructor: every container the builder produces carries a verifier
//! transcript that obeys the verifier rules, a prover transcript that is
//! empty or obeys the prover rules, public values inside their caps, and
//! the sigil of a hash function at public value 0.

use crate::engine::Engine;
use crate::error::Error;
use crate::multiproof::{DEFAULT_HASH_SIGIL, MAX_PUBLIC_VALUES, Multiproof};
use crate::public_value::PublicValue;
use multi_codec::Codec;
use multi_transcript::{Transcript, TranscriptRole};

/// The step-by-step constructor of one Multiproof container.
///
/// The builder is generic over its engine `E`; [`Builder::new`] is the
/// constructor of the default [`FullSet`](crate::FullSet) engine, and a
/// container user names its own engine with
/// [`Builder::engine`](Builder::engine). Every instruction of the two
/// transcripts is one of the full table, and the builder converts each
/// one through the instruction set of `E`, so an instruction outside the
/// set rejects at build.
///
/// # Examples
///
/// ```
/// use multi_proof::{Builder, PublicValue, Reference};
/// use multi_transcript::{Instruction, ValueIndex};
/// use multi_util::Varbytes;
///
/// let multiproof = Builder::new(Varbytes::try_new(vec![1]).unwrap(), Varbytes::try_new(vec![0]).unwrap())
///     .public_values(vec![
///         PublicValue::Bytes(b"sign-message".to_vec()),
///         PublicValue::Bytes(b"handle".to_vec()),
///     ])
///     .verifier(vec![
///         Instruction::Push(ValueIndex::new(2)),
///         Instruction::Push(ValueIndex::new(1)),
///         Instruction::Squeeze,
///         Instruction::Push(ValueIndex::new(2)),
///         Instruction::CheckDetachedSignature,
///     ])
///     .prover(vec![
///         Instruction::Push(ValueIndex::new(1)),
///         Instruction::Squeeze,
///         Instruction::Push(ValueIndex::new(2)),
///         Instruction::Sign,
///     ])
///     .try_build()
///     .unwrap();
/// assert!(multiproof.prover_transcript().is_some());
/// ```
pub struct Builder<P, F, E: Engine = crate::engine::FullSet> {
    purpose: P,
    family: F,
    hash_sigil: Codec,
    public_values: Vec<PublicValue>,
    verifier_instructions: Vec<E::Instructions>,
    prover_instructions: Vec<E::Instructions>,
    engine: core::marker::PhantomData<fn() -> E>,
}

impl<P, F, E: Engine> Clone for Builder<P, F, E>
where
    P: Clone,
    F: Clone,
{
    fn clone(&self) -> Self {
        Builder {
            purpose: self.purpose.clone(),
            family: self.family.clone(),
            hash_sigil: self.hash_sigil,
            public_values: self.public_values.clone(),
            verifier_instructions: self.verifier_instructions.clone(),
            prover_instructions: self.prover_instructions.clone(),
            engine: core::marker::PhantomData,
        }
    }
}

impl<P, F, E: Engine> core::fmt::Debug for Builder<P, F, E>
where
    P: core::fmt::Debug,
    F: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Builder")
            .field("purpose", &self.purpose)
            .field("family", &self.family)
            .field("hash_sigil", &self.hash_sigil)
            .field("public_values", &self.public_values)
            .field("verifier_instructions", &self.verifier_instructions)
            .field("prover_instructions", &self.prover_instructions)
            .finish()
    }
}

impl<P, F> Builder<P, F, crate::engine::FullSet> {
    /// Start a builder of the default engine with the purpose and family
    /// of the container.
    #[must_use]
    pub fn new(purpose: P, family: F) -> Self {
        Builder {
            purpose,
            family,
            hash_sigil: DEFAULT_HASH_SIGIL,
            public_values: Vec::new(),
            verifier_instructions: Vec::new(),
            prover_instructions: Vec::new(),
            engine: core::marker::PhantomData,
        }
    }
}

impl<P, F, E: Engine> Builder<P, F, E> {
    /// Start a builder of the engine `E` with the purpose and family of
    /// the container.
    ///
    /// The method exists beside [`Builder::new`] because the engine of
    /// [`Builder::new`] is the default [`FullSet`](crate::FullSet).
    #[must_use]
    pub fn engine(purpose: P, family: F) -> Self {
        Builder {
            purpose,
            family,
            hash_sigil: DEFAULT_HASH_SIGIL,
            public_values: Vec::new(),
            verifier_instructions: Vec::new(),
            prover_instructions: Vec::new(),
            engine: core::marker::PhantomData,
        }
    }

    /// Set the ordered public values behind public value 0.
    ///
    /// Public value 0 is the hash sigil of the container and the builder
    /// owns it; the caller values take the positions
    /// `1..=<n values>` of the shared table, and each `push` immediate
    /// names one position of the table. The set replaces the caller
    /// values of an earlier call.
    #[must_use]
    pub fn public_values(mut self, public_values: Vec<PublicValue>) -> Self {
        self.public_values = public_values;
        self
    }

    /// Set the codec of the hash function at public value 0.
    ///
    /// The default is SHA2-512, [`Codec::Sha2512`]. The rule of public
    /// value 0 validates the codec at build time: it must be a codec of
    /// a multihash function, and no other value 0 exists.
    #[must_use]
    pub fn hash(mut self, sigil: Codec) -> Self {
        self.hash_sigil = sigil;
        self
    }

    /// Set the instructions of the verifier transcript; the builder
    /// applies the verifier rules and the static stack-shape check at
    /// build time. The set replaces the instructions of an earlier call.
    ///
    /// The instructions carry the instruction type of the engine, and
    /// every member of the type is inside the engine set by construction.
    #[must_use]
    pub fn verifier(mut self, instructions: Vec<E::Instructions>) -> Self {
        self.verifier_instructions = instructions;
        self
    }

    /// Set the instructions of the prover transcript. The instructions
    /// are empty by default, and the prover transcript of the container
    /// is empty when no instruction arrives or when the set is empty.
    ///
    /// The instructions carry the instruction type of the engine, and
    /// every member of the type is inside the engine set by construction.
    /// The builder applies the prover rules, the static stack-shape
    /// check, and the maximum final depth of the engine at build time.
    /// The set replaces the instructions of an earlier call.
    #[must_use]
    pub fn prover(mut self, instructions: Vec<E::Instructions>) -> Self {
        self.prover_instructions = instructions;
        self
    }

    /// Build the Multiproof.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidValue0`] when the hash sigil of
    /// [`Builder::hash`] is not a codec of a multihash function, [`Error::TooManyPublicValues`] for a value
    /// count above the cap, [`Error::ValueTooLarge`] for a value above
    /// the value cap, [`Error::ReferenceTooLarge`] for a reference above
    /// the reference cap, every transcript rejection of the role rules,
    /// of the static stack-shape check, and of an instruction outside
    /// the instruction set of the engine through [`Error::Transcript`],
    /// [`Error::ValueIndexOutOfRange`] for a `push` immediate outside
    /// the shared table, and [`Error::InputTooLarge`] when the wire of
    /// the container exceeds [`MAX_DECODED_SIZE`](crate::MAX_DECODED_SIZE).
    #[cfg(feature = "multiformats")]
    pub fn try_build(self) -> Result<Multiproof<P, F, E>, Error>
    where
        P: crate::serde::multiformats::MultiformatsValue,
        F: crate::serde::multiformats::MultiformatsValue,
    {
        let multiproof = self.assemble()?;
        let wire = multiproof.encode();
        if wire.len() > crate::multiproof::MAX_DECODED_SIZE {
            return Err(Error::InputTooLarge {
                claimed: wire.len(),
                max: crate::multiproof::MAX_DECODED_SIZE,
            });
        }
        Ok(multiproof)
    }

    /// Build the Multiproof without the multiformats wire form.
    ///
    /// Under the `vbare` feature the build seals the container and
    /// rejects a sealed wire above
    /// [`MAX_DECODED_SIZE`](crate::MAX_DECODED_SIZE), as the multiformats
    /// build rejects its wire. The value traits carry the sealed form of
    /// the purpose and the family: the consumer's own
    /// [`VbareValue`](multi_util::serde::vbare::VbareValue) contract, and
    /// the build itself stores the values as they are.
    ///
    /// # Errors
    ///
    /// The errors of `Builder::assemble`, and
    /// [`Error::InputTooLarge`] when the sealed wire exceeds
    /// [`MAX_DECODED_SIZE`](crate::MAX_DECODED_SIZE).
    #[cfg(all(not(feature = "multiformats"), feature = "vbare"))]
    pub fn try_build(self) -> Result<Multiproof<P, F, E>, Error>
    where
        P: crate::serde::vbare::VbareValue,
        F: crate::serde::vbare::VbareValue,
    {
        let multiproof = self.assemble()?;
        let sealed = multiproof.seal()?;
        if sealed.len() > crate::multiproof::MAX_DECODED_SIZE {
            return Err(Error::InputTooLarge {
                claimed: sealed.len(),
                max: crate::multiproof::MAX_DECODED_SIZE,
            });
        }
        Ok(multiproof)
    }

    /// Build the Multiproof without a wire form.
    ///
    /// The build runs the same rules of `Builder::assemble`, and no
    /// container-size check runs, because no form is compiled.
    ///
    /// # Errors
    ///
    /// The errors of `Builder::assemble`.
    #[cfg(all(not(feature = "multiformats"), not(feature = "vbare")))]
    pub fn try_build(self) -> Result<Multiproof<P, F, E>, Error> {
        self.assemble()
    }

    /// Assemble the container from the parts of the builder.
    ///
    /// The caps of the value table, the rule of public value 0, and the
    /// push indexes are the shared rules of
    /// [`validate_container_parts`](crate::multiproof), which both
    /// decoders call.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidValue0`], [`Error::TooManyPublicValues`],
    /// [`Error::ValueTooLarge`], [`Error::ReferenceTooLarge`], every
    /// transcript rejection of the role rules, of the static stack-shape
    /// check, and of an instruction outside the instruction set of the
    /// engine through [`Error::Transcript`], and
    /// [`Error::ValueIndexOutOfRange`].
    fn assemble(self) -> Result<Multiproof<P, F, E>, Error> {
        // the cap of the value table runs before the builder copies the
        // values into the wire table, so an input beyond the cap
        // allocates no further
        if self.public_values.len() > MAX_PUBLIC_VALUES {
            return Err(Error::TooManyPublicValues {
                count: self.public_values.len(),
                max: MAX_PUBLIC_VALUES,
            });
        }
        let sigil_bytes = crate::multiproof::hash_sigil_bytes(self.hash_sigil)?;
        let mut table = Vec::with_capacity(self.public_values.len() + 1);
        table.push(PublicValue::Bytes(sigil_bytes));
        table.extend(self.public_values);
        let verifier = Transcript::with_proof_values(
            TranscriptRole::Verifier,
            self.verifier_instructions,
            E::MAX_PROOF_VALUES,
        )?;
        let prover = if self.prover_instructions.is_empty() {
            None
        } else {
            Some(Transcript::with_proof_values(
                TranscriptRole::Prover,
                self.prover_instructions,
                E::MAX_PROOF_VALUES,
            )?)
        };
        crate::multiproof::validate_container_parts::<E>(&table, &verifier, prover.as_ref())?;
        Ok(Multiproof::from_parts(
            self.purpose,
            self.family,
            table,
            verifier,
            prover,
        ))
    }
}
