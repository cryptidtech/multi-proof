// SPDX-License-Identifier: Apache-2.0

//! The engine of one Multiproof.
//!
//! An engine selects the instructions its containers carry, the maximum
//! final depth of its prover runs, and the output and error types of its
//! [`Context`]. The bytes of an instruction are the same
//! for each engine: the engine parameter is a property of the type, and
//! it is not on the wire. Two containers with the same bytes and
//! different engines encode to the same bytes and carry the same content
//! address.
//!
//! The engine names no hash function. A run reads public value 0 of the
//! container and selects the hash function of each transcript from it.
//!
//! The decoder of a container rejects an instruction outside the set of
//! its engine, and a prover transcript that ends with more values than
//! `MAX_PROOF_VALUES`, so a container of engine `E` cannot hold what the
//! run of `E` rejects.
//!
//! # The group-threshold rules of an engine
//!
//! A `CheckGroupThresholdVerify` instruction of a run consumes two
//! engine-defined inputs: the membership source of the group, and the key
//! sets at a key-name. The rules the run applies:
//!
//! - For a `group` and a `member`, the membership source of the engine
//!   states whether the member is in the group.
//! - For a `member` and a key-name, the source gives the keys of that
//!   member that the key-name names, one key or more, or no key. The
//!   Multisig at a position of a pair verifies against the key at the
//!   same position of the key set of that member.
//! - The engine defines how many keys of one member the check needs. The
//!   number is one or more, and it is not more than the count of the
//!   keys that the source gives.
//!
//! A proof of possession consumes the generators a provider accepts, as
//! [`crate::possession`] states.

use multi_transcript::{Instruction, InstructionSet};

/// The engine of one Multiproof: the instruction set, the proof-value
/// cap, and the run types.
///
/// The default engine is [`FullSet`]. A container user that runs one
/// instruction set defines its own engine for the compile-time
/// instruction match of its [`Context`](crate::Context).
///
/// The trait names no hash function and no provider operation beyond
/// those of [`crate::CryptoProvider`].
pub trait Engine {
    /// The instructions the engine supports, as an
    /// [`InstructionSet`] of the full
    /// table.
    type Instructions: InstructionSet;

    /// The output of one run of the engine.
    type Output;

    /// The error of a rejected instruction in one run of the engine.
    type Error;

    /// The maximum number of values that a prover run can leave on the
    /// stack.
    ///
    /// A prover transcript of engine `E` ends with
    /// `1..=E::MAX_PROOF_VALUES` values. The decoder and the builder
    /// enforce the cap.
    const MAX_PROOF_VALUES: usize;
}

/// The full instruction set: the engine of a tool that reads, writes,
/// and moves containers.
///
/// The set is the full instruction
/// [`table`](multi_transcript::Instruction), and the proof-value cap is
/// 16. The engine carries no interpreter: its output is the unit type,
/// and its error is [`core::convert::Infallible`], so no run of the
/// engine exists. A proof producer and its verifier define their own
/// engines around the instruction subset they run.
///
/// # Examples
///
/// A tool that only round-trips containers uses the default engine:
///
/// ```
/// use multi_proof::{Builder, FullSet, Multiproof, PublicValue};
/// use multi_transcript::{Instruction, ValueIndex};
/// use multi_util::Varbytes;
///
/// // the builder of the default engine: `Multiproof<Varbytes, Varbytes>`
/// // means `Multiproof<Varbytes, Varbytes, FullSet>`
/// let multiproof = Builder::<Varbytes, Varbytes>::new(
///     Varbytes::try_new(vec![1]).unwrap(),
///     Varbytes::try_new(vec![0]).unwrap(),
/// )
///     .public_values(vec![
///         PublicValue::Bytes(b"sign-message".to_vec()),
///         PublicValue::Bytes(b"digest-source".to_vec()),
///     ])
///     .verifier(vec![
///         Instruction::Push(ValueIndex::new(1)),
///         Instruction::Squeeze,
///         Instruction::Push(ValueIndex::new(2)),
///         Instruction::CheckPreimage,
///     ])
///     .try_build()
///     .unwrap();
/// # #[cfg(feature = "multiformats")] {
/// let other: Multiproof<Varbytes, Varbytes, FullSet> =
///     Multiproof::<Varbytes, Varbytes, FullSet>::try_from(multiproof.encode().as_slice()).unwrap();
/// assert_eq!(other, multiproof);
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullSet;

impl Engine for FullSet {
    type Instructions = Instruction;

    type Output = ();

    type Error = core::convert::Infallible;

    const MAX_PROOF_VALUES: usize = 16;
}
