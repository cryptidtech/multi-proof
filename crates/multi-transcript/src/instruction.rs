// SPDX-License-Identifier: Apache-2.0

//! The instruction set of a transcript.
//!
//! One table of instructions exists for every engine. One instruction is
//! one tag and, for `push` and the two threshold instructions, one
//! immediate operand. This version defines the tags 0 through 30. Every
//! defined tag encodes in one octet as a varuint and every other tag
//! rejects at decode. Each check exists in a plain form that pushes its
//! result, and a verify form that pushes nothing on success and stops the
//! run with an error on failure.
//!
//! An engine selects the instructions that it supports as one type that
//! implements [`InstructionSet`]. A tag of the full table keeps one
//! meaning and one encoding in each engine.

use crate::error::Error;

/// The zero-based index of a public value of the enclosing Multiproof.
///
/// The immediate operand of a `push` instruction. The enclosing Multiproof
/// decoder checks the index against its public-value count, because the
/// transcript wire alone carries no value list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueIndex(u32);

impl ValueIndex {
    /// the largest value index the wire type carries
    pub const MAX: u32 = u32::MAX;

    /// A value index from its integer form.
    #[must_use]
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    /// The integer form of the index.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The maximum signer count of the threshold instructions.
pub const MAX_THRESHOLD_SIGNERS: u8 = 32;

/// The minimum signer count `k` of a threshold instruction operand pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ThresholdMinimum(u8);

impl ThresholdMinimum {
    /// The threshold operand pair from its wire integers.
    ///
    /// The one constructor of the operand pair: it validates
    /// `1 <= minimum <= signers <= [MAX_THRESHOLD_SIGNERS]` and returns
    /// the two operands. It is defined on the minimum because the rule
    /// binds the two operands together.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidThreshold`] when the pair violates the
    /// rule above.
    pub fn pair(minimum: u64, signers: u64) -> Result<(Self, ThresholdSigners), Error> {
        if minimum == 0
            || signers == 0
            || minimum > signers
            || signers > u64::from(MAX_THRESHOLD_SIGNERS)
        {
            return Err(Error::InvalidThreshold { minimum, signers });
        }
        Ok((Self(minimum as u8), ThresholdSigners(signers as u8)))
    }

    /// The integer form of the minimum.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The signer count `n` of a threshold instruction operand pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ThresholdSigners(u8);

impl ThresholdSigners {
    /// The integer form of the signer count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A selection of instructions of the full table.
///
/// One table of instructions exists, and the bytes of one instruction are
/// the same for each engine. An engine selects the instructions that it
/// supports as one type: a transcript is generic over the selection, and
/// its decoder converts each instruction of the full table through
/// [`InstructionSet::from_instruction`], so a transcript of one set cannot
/// hold an instruction outside the set.
pub trait InstructionSet: Copy + core::fmt::Debug + Eq + Sized {
    /// Converts an instruction of the full table. Returns `None` for an
    /// instruction outside this set.
    fn from_instruction(instruction: Instruction) -> Option<Self>;
    /// Returns the instruction of the full table.
    fn to_instruction(self) -> Instruction;
}

impl InstructionSet for Instruction {
    #[inline]
    fn from_instruction(instruction: Instruction) -> Option<Self> {
        Some(instruction)
    }

    #[inline]
    fn to_instruction(self) -> Instruction {
        self
    }
}

/// One instruction of a transcript: a tag and, for `push` and the two
/// threshold instructions, immediate operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Instruction {
    /// `push(i)`: push public value `i`. The only instruction with a
    /// value-index immediate.
    Push(ValueIndex),
    /// `pop`: remove the top value. `v --`
    Pop,
    /// `dup`: copy the top value. `v -- v v`
    Dup,
    /// `over`: copy the second value to the top. `a b -- a b a`
    Over,
    /// `swap`: exchange the top two values. `a b -- b a`
    Swap,
    /// `absorb`: absorb `data` under `label` into the transcript state of the run.
    /// `label data --`
    Absorb,
    /// `squeeze`: squeeze 64 challenge octets under `label`. The stack
    /// effect is `label -- challenge`
    Squeeze,
    /// `hash`: multihash `data` with the hash codec of `codec`.
    /// `data codec -- digest`
    Hash,
    /// `sign`: sign the challenge over the key that the handle names. The
    /// operand under the key handle must be a challenge value that
    /// `squeeze` produced in the same run. `challenge key-handle --
    /// signature`
    Sign,
    /// `encapsulate`: seal `plaintext` to `public-key`. `plaintext
    /// public-key -- sealed`
    Encapsulate,
    /// `check_decapsulate`: open `sealed` with the key that `key-handle`
    /// names and compare the plaintext with `expected`. `sealed expected
    /// key-handle -- result`
    CheckDecapsulate,
    /// the verify form of [`Instruction::CheckDecapsulate`]
    CheckDecapsulateVerify,
    /// `check_combined_signature`: check a combined signature under
    /// `public-key`, where the embedded message must equal `expected-msg`
    /// byte for byte. `signature expected-msg public-key -- result`
    CheckCombinedSignature,
    /// the verify form of [`Instruction::CheckCombinedSignature`]
    CheckCombinedSignatureVerify,
    /// `check_detached_signature`: check a detached signature over `msg`
    /// under `public-key`. `signature msg public-key -- result`
    CheckDetachedSignature,
    /// the verify form of [`Instruction::CheckDetachedSignature`]
    CheckDetachedSignatureVerify,
    /// `check_preimage`: hash `preimage` with the hash codec of `digest`
    /// and compare the result with `digest`. `preimage digest -- result`
    CheckPreimage,
    /// the verify form of [`Instruction::CheckPreimage`]
    CheckPreimageVerify,
    /// `check_mpcith`: check an MPC-in-the-head `proof` of the circuit
    /// relation that `circuit-steps` describes, for `public-key`, with
    /// `seed` as its Fiat-Shamir seed. `proof seed public-key circuit-steps
    /// -- result`
    CheckMpcith,
    /// the verify form of [`Instruction::CheckMpcith`]
    CheckMpcithVerify,
    /// `check_eq_verify`: the two byte values are equal. `a b --`
    CheckEqVerify,
    /// `check_ne_verify`: the two byte values differ. `a b --`
    CheckNeVerify,
    /// `check_range_verify`: the three operands are canonical varuints and
    /// `low <= value <= high`. `value low high --`
    CheckRangeVerify,
    /// `check_prefix_verify`: each item of the canonical list `prefix`
    /// equals the item of the canonical list `list` at its position.
    /// `list prefix --`
    CheckPrefixVerify,
    /// `check_in_set_verify`: the canonically ordered set `set` holds
    /// `value`. `value set --`
    CheckInSetVerify,
    /// `check_member_verify`: the membership source of the engine states
    /// that `member` is in `group`. `member group --`
    CheckMemberVerify,
    /// `check_threshold(k, n)`: a minimum of `k` of the `n` detached
    /// signatures verify over the message. `message sig_1 key_1 ... sig_n
    /// key_n -- result`. The only plain check below tag 20.
    CheckThreshold(ThresholdMinimum, ThresholdSigners),
    /// the verify form of [`Instruction::CheckThreshold`]
    CheckThresholdVerify(ThresholdMinimum, ThresholdSigners),
    /// `check_group_threshold_verify`: a minimum of the members of
    /// `group` signed `message`. `signatures message group key-name
    /// minimum --`
    CheckGroupThresholdVerify,
    /// `prove_possession`: a proof of possession of the key that the
    /// handle names. The challenge operand must be a challenge value that
    /// `squeeze` produced in the same run. `challenge key-handle -- proof`
    ProvePossession,
    /// `check_possession_verify`: the proof of possession of `public-key`
    /// verifies over `message`. `message proof public-key --`
    CheckPossessionVerify,
}

impl Instruction {
    /// The wire tag of the instruction.
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Push(_) => 0,
            Self::Pop => 1,
            Self::Dup => 2,
            Self::Over => 3,
            Self::Swap => 4,
            Self::Absorb => 5,
            Self::Squeeze => 6,
            Self::Hash => 7,
            Self::Sign => 8,
            Self::Encapsulate => 9,
            Self::CheckDecapsulate => 10,
            Self::CheckDecapsulateVerify => 11,
            Self::CheckCombinedSignature => 12,
            Self::CheckCombinedSignatureVerify => 13,
            Self::CheckDetachedSignature => 14,
            Self::CheckDetachedSignatureVerify => 15,
            Self::CheckPreimage => 16,
            Self::CheckPreimageVerify => 17,
            Self::CheckMpcith => 18,
            Self::CheckMpcithVerify => 19,
            Self::CheckEqVerify => 20,
            Self::CheckNeVerify => 21,
            Self::CheckRangeVerify => 22,
            Self::CheckPrefixVerify => 23,
            Self::CheckInSetVerify => 24,
            Self::CheckMemberVerify => 25,
            Self::CheckThreshold(_, _) => 26,
            Self::CheckThresholdVerify(_, _) => 27,
            Self::CheckGroupThresholdVerify => 28,
            Self::ProvePossession => 29,
            Self::CheckPossessionVerify => 30,
        }
    }

    /// Whether the instruction checks proof data and gives a check result.
    #[must_use]
    pub const fn is_check(self) -> bool {
        matches!(
            self,
            Self::CheckDecapsulate
                | Self::CheckDecapsulateVerify
                | Self::CheckCombinedSignature
                | Self::CheckCombinedSignatureVerify
                | Self::CheckDetachedSignature
                | Self::CheckDetachedSignatureVerify
                | Self::CheckPreimage
                | Self::CheckPreimageVerify
                | Self::CheckMpcith
                | Self::CheckMpcithVerify
                | Self::CheckEqVerify
                | Self::CheckNeVerify
                | Self::CheckRangeVerify
                | Self::CheckPrefixVerify
                | Self::CheckInSetVerify
                | Self::CheckMemberVerify
                | Self::CheckThreshold(_, _)
                | Self::CheckThresholdVerify(_, _)
                | Self::CheckGroupThresholdVerify
                | Self::CheckPossessionVerify
        )
    }

    /// Whether the instruction generates proof data.
    #[must_use]
    pub const fn is_generation(self) -> bool {
        matches!(self, Self::Sign | Self::Encapsulate | Self::ProvePossession)
    }

    /// Whether the instruction is the verify form of a check: it pushes
    /// nothing on success and its failure is an evaluation error.
    #[must_use]
    pub const fn is_verify_form(self) -> bool {
        matches!(
            self,
            Self::CheckDecapsulateVerify
                | Self::CheckCombinedSignatureVerify
                | Self::CheckDetachedSignatureVerify
                | Self::CheckPreimageVerify
                | Self::CheckMpcithVerify
                | Self::CheckEqVerify
                | Self::CheckNeVerify
                | Self::CheckRangeVerify
                | Self::CheckPrefixVerify
                | Self::CheckInSetVerify
                | Self::CheckMemberVerify
                | Self::CheckThresholdVerify(_, _)
                | Self::CheckGroupThresholdVerify
                | Self::CheckPossessionVerify
        )
    }

    /// The values the instruction pops and pushes in one run, as a `(pops,
    /// pushes)` pair. The static stack-shape check uses the effect. The
    /// effect of the two threshold instructions computes from the signer
    /// count `n`: the message and the `n` signature and key pairs, so
    /// `1 + 2n` values.
    pub(crate) const fn effect(self) -> (usize, usize) {
        match self {
            Self::Push(_) => (0, 1),
            Self::Pop => (1, 0),
            Self::Dup => (1, 2),
            Self::Over => (2, 3),
            Self::Swap => (2, 2),
            Self::Absorb => (2, 0),
            Self::Squeeze => (1, 1),
            Self::Hash | Self::Sign | Self::Encapsulate | Self::CheckPreimage => (2, 1),
            Self::CheckDecapsulate
            | Self::CheckCombinedSignature
            | Self::CheckDetachedSignature => (3, 1),
            Self::CheckPreimageVerify => (2, 0),
            Self::CheckDecapsulateVerify
            | Self::CheckCombinedSignatureVerify
            | Self::CheckDetachedSignatureVerify => (3, 0),
            Self::CheckMpcith => (4, 1),
            Self::CheckMpcithVerify => (4, 0),
            Self::CheckEqVerify | Self::CheckNeVerify => (2, 0),
            Self::CheckRangeVerify => (3, 0),
            Self::CheckPrefixVerify | Self::CheckInSetVerify | Self::CheckMemberVerify => (2, 0),
            Self::CheckThreshold(_, signers) => (1 + 2 * signers.get() as usize, 1),
            Self::CheckThresholdVerify(_, signers) => (1 + 2 * signers.get() as usize, 0),
            Self::CheckGroupThresholdVerify => (5, 0),
            Self::ProvePossession => (2, 1),
            Self::CheckPossessionVerify => (3, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Instruction, MAX_THRESHOLD_SIGNERS, ThresholdMinimum, ValueIndex};

    /// Builds the one threshold pair that every effect test uses.
    fn threshold(minimum: u8, signers: u8) -> (ThresholdMinimum, super::ThresholdSigners) {
        ThresholdMinimum::pair(u64::from(minimum), u64::from(signers)).unwrap()
    }

    /// every defined tag is unique and inside the tag table
    #[test]
    fn test_tags_unique() {
        let instructions = [
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Pop,
            Instruction::Dup,
            Instruction::Over,
            Instruction::Swap,
            Instruction::Absorb,
            Instruction::Squeeze,
            Instruction::Hash,
            Instruction::Sign,
            Instruction::Encapsulate,
            Instruction::CheckDecapsulate,
            Instruction::CheckDecapsulateVerify,
            Instruction::CheckCombinedSignature,
            Instruction::CheckCombinedSignatureVerify,
            Instruction::CheckDetachedSignature,
            Instruction::CheckDetachedSignatureVerify,
            Instruction::CheckPreimage,
            Instruction::CheckPreimageVerify,
            Instruction::CheckMpcith,
            Instruction::CheckMpcithVerify,
            Instruction::CheckEqVerify,
            Instruction::CheckNeVerify,
            Instruction::CheckRangeVerify,
            Instruction::CheckPrefixVerify,
            Instruction::CheckInSetVerify,
            Instruction::CheckMemberVerify,
            Instruction::CheckThreshold(threshold(1, 1).0, threshold(1, 1).1),
            Instruction::CheckThresholdVerify(threshold(2, 3).0, threshold(2, 3).1),
            Instruction::CheckGroupThresholdVerify,
            Instruction::ProvePossession,
            Instruction::CheckPossessionVerify,
        ];
        for (wanted, instruction) in instructions.iter().enumerate() {
            assert_eq!(instruction.tag(), wanted as u64);
        }
        for (at, left) in instructions.iter().enumerate() {
            for right in instructions.iter().skip(at + 1) {
                assert_ne!(left.tag(), right.tag());
            }
        }
    }

    #[test]
    fn test_value_index() {
        let index = ValueIndex::new(7);
        assert_eq!(index.get(), 7);
    }

    /// the threshold operand pair constructor enforces
    /// `1 <= minimum <= signers <= MAX_THRESHOLD_SIGNERS`
    #[test]
    fn test_threshold_pair_rule() {
        assert_eq!(MAX_THRESHOLD_SIGNERS, 32);
        let (minimum, signers) = ThresholdMinimum::pair(1, 32).unwrap();
        assert_eq!(minimum.get(), 1);
        assert_eq!(signers.get(), 32);
        for (minimum, signers) in [(0u64, 3), (3, 0), (3, 2), (33, 33), (1, 64)] {
            let err = ThresholdMinimum::pair(minimum, signers).unwrap_err();
            assert!(
                matches!(err, crate::Error::InvalidThreshold { .. }),
                "pair ({minimum}, {signers}) must reject"
            );
            assert_eq!(err.kind(), "InvalidThreshold");
        }
    }

    /// each verify form pairs with its plain form
    #[test]
    fn test_verify_form_pairs() {
        let pairs = [
            (
                Instruction::CheckDecapsulate,
                Instruction::CheckDecapsulateVerify,
            ),
            (
                Instruction::CheckCombinedSignature,
                Instruction::CheckCombinedSignatureVerify,
            ),
            (
                Instruction::CheckDetachedSignature,
                Instruction::CheckDetachedSignatureVerify,
            ),
            (Instruction::CheckPreimage, Instruction::CheckPreimageVerify),
            (Instruction::CheckMpcith, Instruction::CheckMpcithVerify),
            (
                Instruction::CheckThreshold(threshold(1, 2).0, threshold(1, 2).1),
                Instruction::CheckThresholdVerify(threshold(1, 2).0, threshold(1, 2).1),
            ),
        ];
        for (plain, verify) in pairs {
            assert!(plain.is_check());
            assert!(verify.is_check());
            assert!(!plain.is_verify_form());
            assert!(verify.is_verify_form());
        }
        // the tags 20 to 25 and 28 and 30 exist solely as verify forms
        for verify in [
            Instruction::CheckEqVerify,
            Instruction::CheckNeVerify,
            Instruction::CheckRangeVerify,
            Instruction::CheckPrefixVerify,
            Instruction::CheckInSetVerify,
            Instruction::CheckMemberVerify,
            Instruction::CheckGroupThresholdVerify,
            Instruction::CheckPossessionVerify,
        ] {
            assert!(verify.is_check());
            assert!(verify.is_verify_form());
        }
        assert!(!Instruction::Sign.is_check());
        assert!(Instruction::Sign.is_generation());
        assert!(Instruction::Encapsulate.is_generation());
        assert!(Instruction::ProvePossession.is_generation());
        assert!(!Instruction::ProvePossession.is_check());
        assert!(!Instruction::Push(ValueIndex::new(0)).is_check());
    }

    /// the stack effect of each instruction matches the instruction table
    #[test]
    fn test_effects() {
        let zero = ValueIndex::new(0);
        let ones = threshold(1, 1);
        let threes = threshold(2, 3);
        let table = [
            (Instruction::Push(zero), (0usize, 1usize)),
            (Instruction::Pop, (1, 0)),
            (Instruction::Dup, (1, 2)),
            (Instruction::Over, (2, 3)),
            (Instruction::Swap, (2, 2)),
            (Instruction::Absorb, (2, 0)),
            (Instruction::Squeeze, (1, 1)),
            (Instruction::Hash, (2, 1)),
            (Instruction::Sign, (2, 1)),
            (Instruction::Encapsulate, (2, 1)),
            (Instruction::CheckDecapsulate, (3, 1)),
            (Instruction::CheckDecapsulateVerify, (3, 0)),
            (Instruction::CheckCombinedSignature, (3, 1)),
            (Instruction::CheckCombinedSignatureVerify, (3, 0)),
            (Instruction::CheckDetachedSignature, (3, 1)),
            (Instruction::CheckDetachedSignatureVerify, (3, 0)),
            (Instruction::CheckPreimage, (2, 1)),
            (Instruction::CheckPreimageVerify, (2, 0)),
            (Instruction::CheckMpcith, (4, 1)),
            (Instruction::CheckMpcithVerify, (4, 0)),
            (Instruction::CheckEqVerify, (2, 0)),
            (Instruction::CheckNeVerify, (2, 0)),
            (Instruction::CheckRangeVerify, (3, 0)),
            (Instruction::CheckPrefixVerify, (2, 0)),
            (Instruction::CheckInSetVerify, (2, 0)),
            (Instruction::CheckMemberVerify, (2, 0)),
            (Instruction::CheckThreshold(ones.0, ones.1), (3, 1)),
            (Instruction::CheckThreshold(threes.0, threes.1), (7, 1)),
            (
                Instruction::CheckThresholdVerify(threes.0, threes.1),
                (7, 0),
            ),
            (Instruction::CheckGroupThresholdVerify, (5, 0)),
            (Instruction::ProvePossession, (2, 1)),
            (Instruction::CheckPossessionVerify, (3, 0)),
        ];
        for (instruction, effect) in table {
            assert_eq!(instruction.effect(), effect);
        }
    }
}
