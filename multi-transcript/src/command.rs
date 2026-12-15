// SPDX-License-Identifier: Apache-2.0

//! The command set of a transcript.
//!
//! One command is one tag and, for `push` only, one immediate value index.
//! This version defines the tags 0 through 19. Every defined tag encodes
//! in one octet as a varuint and every other tag rejects at decode. Each
//! check exists in a plain form that pushes its result, and a verify form
//! that pushes nothing on success and stops the run with an error on
//! failure.

/// The zero-based index of a public value of the enclosing Multiproof.
///
/// The immediate operand of a `push` command. The enclosing Multiproof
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

/// One command of a transcript: a tag and, for `push` only, one immediate
/// operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Command {
    /// `push(i)`: push public value `i`. The only command with an
    /// immediate operand.
    Push(ValueIndex),
    /// `pop`: remove the top value. `v --`
    Pop,
    /// `dup`: copy the top value. `v -- v v`
    Dup,
    /// `over`: copy the second value to the top. `a b -- a b a`
    Over,
    /// `swap`: exchange the top two values. `a b -- b a`
    Swap,
    /// `absorb`: absorb `data` under `label` into the sponge of the run.
    /// `label data --`
    Absorb,
    /// `squeeze`: squeeze `len` octets under `label` as a challenge value.
    /// `label len -- challenge`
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
    /// the verify form of [`Command::CheckDecapsulate`]
    CheckDecapsulateVerify,
    /// `check_combined_signature`: check a combined signature under
    /// `public-key`, where the embedded message must equal `expected-msg`
    /// byte for byte. `signature expected-msg public-key -- result`
    CheckCombinedSignature,
    /// the verify form of [`Command::CheckCombinedSignature`]
    CheckCombinedSignatureVerify,
    /// `check_detached_signature`: check a detached signature over `msg`
    /// under `public-key`. `signature msg public-key -- result`
    CheckDetachedSignature,
    /// the verify form of [`Command::CheckDetachedSignature`]
    CheckDetachedSignatureVerify,
    /// `check_preimage`: hash `preimage` with the hash codec of `digest`
    /// and compare the result with `digest`. `preimage digest -- result`
    CheckPreimage,
    /// the verify form of [`Command::CheckPreimage`]
    CheckPreimageVerify,
    /// `check_mpcith`: check an MPC-in-the-head `proof` of the circuit
    /// relation that `circuit-steps` describes, for `public-key`, with
    /// `seed` as its Fiat-Shamir seed. `proof seed public-key circuit-steps
    /// -- result`
    CheckMpcith,
    /// the verify form of [`Command::CheckMpcith`]
    CheckMpcithVerify,
}

impl Command {
    /// The wire tag of the command.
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
        }
    }

    /// Whether the command checks proof data and gives a check result.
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
        )
    }

    /// Whether the command generates proof data.
    #[must_use]
    pub const fn is_generation(self) -> bool {
        matches!(self, Self::Sign | Self::Encapsulate)
    }

    /// Whether the command is the verify form of a check: it pushes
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
        )
    }

    /// The values the command pops and pushes in one run, as a `(pops,
    /// pushes)` pair. The static stack-shape check uses the effect.
    pub(crate) const fn effect(self) -> (usize, usize) {
        match self {
            Self::Push(_) => (0, 1),
            Self::Pop => (1, 0),
            Self::Dup => (1, 2),
            Self::Over => (2, 3),
            Self::Swap => (2, 2),
            Self::Absorb => (2, 0),
            Self::Squeeze | Self::Hash | Self::Sign | Self::Encapsulate | Self::CheckPreimage => {
                (2, 1)
            }
            Self::CheckDecapsulate
            | Self::CheckCombinedSignature
            | Self::CheckDetachedSignature => (3, 1),
            Self::CheckPreimageVerify => (2, 0),
            Self::CheckDecapsulateVerify
            | Self::CheckCombinedSignatureVerify
            | Self::CheckDetachedSignatureVerify => (3, 0),
            Self::CheckMpcith => (4, 1),
            Self::CheckMpcithVerify => (4, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, ValueIndex};

    /// every defined tag is unique and inside the tag table
    #[test]
    fn test_tags_unique() {
        let commands = [
            Command::Push(ValueIndex::new(0)),
            Command::Pop,
            Command::Dup,
            Command::Over,
            Command::Swap,
            Command::Absorb,
            Command::Squeeze,
            Command::Hash,
            Command::Sign,
            Command::Encapsulate,
            Command::CheckDecapsulate,
            Command::CheckDecapsulateVerify,
            Command::CheckCombinedSignature,
            Command::CheckCombinedSignatureVerify,
            Command::CheckDetachedSignature,
            Command::CheckDetachedSignatureVerify,
            Command::CheckPreimage,
            Command::CheckPreimageVerify,
            Command::CheckMpcith,
            Command::CheckMpcithVerify,
        ];
        for (wanted, command) in commands.iter().enumerate() {
            assert_eq!(command.tag(), wanted as u64);
        }
        for (at, left) in commands.iter().enumerate() {
            for right in commands.iter().skip(at + 1) {
                assert_ne!(left.tag(), right.tag());
            }
        }
    }

    #[test]
    fn test_value_index() {
        let index = ValueIndex::new(7);
        assert_eq!(index.get(), 7);
    }

    /// each verify form pairs with its plain form
    #[test]
    fn test_verify_form_pairs() {
        let pairs = [
            (Command::CheckDecapsulate, Command::CheckDecapsulateVerify),
            (
                Command::CheckCombinedSignature,
                Command::CheckCombinedSignatureVerify,
            ),
            (
                Command::CheckDetachedSignature,
                Command::CheckDetachedSignatureVerify,
            ),
            (Command::CheckPreimage, Command::CheckPreimageVerify),
            (Command::CheckMpcith, Command::CheckMpcithVerify),
        ];
        for (plain, verify) in pairs {
            assert!(plain.is_check());
            assert!(verify.is_check());
            assert!(!plain.is_verify_form());
            assert!(verify.is_verify_form());
        }
        assert!(!Command::Sign.is_check());
        assert!(Command::Sign.is_generation());
        assert!(Command::Encapsulate.is_generation());
        assert!(!Command::Push(ValueIndex::new(0)).is_check());
    }

    /// the stack effect of each command matches the command table
    #[test]
    fn test_effects() {
        let zero = ValueIndex::new(0);
        let table = [
            (Command::Push(zero), (0usize, 1usize)),
            (Command::Pop, (1, 0)),
            (Command::Dup, (1, 2)),
            (Command::Over, (2, 3)),
            (Command::Swap, (2, 2)),
            (Command::Absorb, (2, 0)),
            (Command::Squeeze, (2, 1)),
            (Command::Hash, (2, 1)),
            (Command::Sign, (2, 1)),
            (Command::Encapsulate, (2, 1)),
            (Command::CheckDecapsulate, (3, 1)),
            (Command::CheckDecapsulateVerify, (3, 0)),
            (Command::CheckCombinedSignature, (3, 1)),
            (Command::CheckCombinedSignatureVerify, (3, 0)),
            (Command::CheckDetachedSignature, (3, 1)),
            (Command::CheckDetachedSignatureVerify, (3, 0)),
            (Command::CheckPreimage, (2, 1)),
            (Command::CheckPreimageVerify, (2, 0)),
            (Command::CheckMpcith, (4, 1)),
            (Command::CheckMpcithVerify, (4, 0)),
        ];
        for (command, effect) in table {
            assert_eq!(command.effect(), effect);
        }
    }
}
