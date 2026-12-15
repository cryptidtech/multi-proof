// SPDX-License-Identifier: Apache-2.0

//! The transcript: the ordered command list of a Multiproof, its caps, and
//! its static stack-shape check.
//!
//! A transcript carries one role and one command list. The decoder applies
//! the role rules and the static stack-shape check, so a transcript that
//! underflows, exceeds a cap, carries a command outside its role set, or,
//! for a prover, does not end with exactly one proof data value cannot
//! exist. The shape is static: a plain check pushes one value whether it
//! passes or fails, and a pass stops the run, so the depth after each
//! command is known at decode time.

use crate::command::{Command, ValueIndex};
use crate::error::Error;
use crate::role::TranscriptRole;
use crate::wire;
use multi_trait::EncodeInto;

/// The maximum number of commands one transcript carries.
pub const MAX_COMMANDS: usize = 256;

/// The maximum depth of the run stack.
pub const MAX_STACK_DEPTH: usize = 256;

/// The maximum out-length of one challenge squeeze.
pub const MAX_SQUEEZE_LEN: usize = 1024;

/// The maximum length of a value a command pushes or pops: one mebibyte.
///
/// The cap is a run-time property of the stack values. The structural
/// transcript caps are [`MAX_COMMANDS`] and [`MAX_STACK_DEPTH`].
pub const MAX_VALUE_LEN: usize = 1_048_576;

/// Value cap check for the values a run pushes, pops, or consumes.
///
/// # Errors
///
/// Returns [`Error::ValueTooLarge`] for a length above [`MAX_VALUE_LEN`].
pub fn check_value_len(len: usize) -> Result<(), Error> {
    if len > MAX_VALUE_LEN {
        return Err(Error::ValueTooLarge {
            len,
            max: MAX_VALUE_LEN,
        });
    }
    Ok(())
}

/// The ordered command list of one Multiproof under one role.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Transcript {
    role: TranscriptRole,
    commands: Vec<Command>,
}

impl Transcript {
    /// Build a transcript and apply the role rules and the stack-shape
    /// check.
    ///
    /// # Errors
    ///
    /// Returns every rejection of [`Transcript::validate`].
    pub fn new(role: TranscriptRole, commands: Vec<Command>) -> Result<Self, Error> {
        Self::validate(role, &commands)?;
        Ok(Self { role, commands })
    }

    /// The role of the transcript.
    #[must_use]
    pub const fn role(&self) -> TranscriptRole {
        self.role
    }

    /// The commands of the transcript, in run order.
    #[must_use]
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// Encode the transcript wire: the command count and one tagged
    /// command, plus the `push` immediate, per command.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.commands.len() * 4);
        out.extend((self.commands.len() as u64).encode_into());
        for command in &self.commands {
            out.extend(command.tag().encode_into());
            if let Command::Push(index) = *command {
                out.extend(index.get().encode_into());
            }
        }
        out
    }

    /// Decode the transcript wire under one role. Returns the transcript
    /// and the slice after it, so the enclosing Multiproof decoder checks
    /// its own trailing-octet rule.
    ///
    /// # Errors
    ///
    /// Returns every rejection of the transcript wire and of
    /// [`Transcript::validate`].
    pub fn decode(bytes: &[u8], role: TranscriptRole) -> Result<(Self, &[u8]), Error> {
        let (count, mut rest) = wire::decode_varusize(bytes)?;
        if count > MAX_COMMANDS {
            return Err(Error::TooManyCommands {
                count,
                max: MAX_COMMANDS,
            });
        }
        let mut commands = Vec::with_capacity(count);
        for _ in 0..count {
            let (tag, after) = wire::decode_varu64(rest)?;
            let (command, after) = match tag {
                0 => {
                    let (index, after) = wire::decode_varu64(after)?;
                    let index =
                        u32::try_from(index).map_err(|_| Error::ValueIndexTooLarge { index })?;
                    (Command::Push(ValueIndex::new(index)), after)
                }
                1 => (Command::Pop, after),
                2 => (Command::Dup, after),
                3 => (Command::Over, after),
                4 => (Command::Swap, after),
                5 => (Command::Absorb, after),
                6 => (Command::Squeeze, after),
                7 => (Command::Hash, after),
                8 => (Command::Sign, after),
                9 => (Command::Encapsulate, after),
                10 => (Command::CheckDecapsulate, after),
                11 => (Command::CheckDecapsulateVerify, after),
                12 => (Command::CheckCombinedSignature, after),
                13 => (Command::CheckCombinedSignatureVerify, after),
                14 => (Command::CheckDetachedSignature, after),
                15 => (Command::CheckDetachedSignatureVerify, after),
                16 => (Command::CheckPreimage, after),
                17 => (Command::CheckPreimageVerify, after),
                18 => (Command::CheckMpcith, after),
                19 => (Command::CheckMpcithVerify, after),
                _ => return Err(Error::UnknownCommand(tag)),
            };
            commands.push(command);
            rest = after;
        }
        let transcript = Self::new(role, commands)?;
        Ok((transcript, rest))
    }

    /// Apply the role rules and the static stack-shape check to one
    /// command list.
    ///
    /// The role rules: every command is inside the command set of the
    /// role, a prover carries at least one generation command, and a
    /// verifier carries at least one check command. The stack-shape check
    /// rejects an underflow, rejects a depth above the stack cap, and
    /// rejects a prover that does not end with exactly one value on the
    /// stack.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RoleMismatch`, `ProverWithoutGeneration`,
    /// `VerifierWithoutCheck`, `StackUnderflow`, `StackDepthCap`, or
    /// `ProverEndDepth`] for the first violated rule.
    pub fn validate(role: TranscriptRole, commands: &[Command]) -> Result<(), Error> {
        let mut depth: usize = 0;
        for command in commands {
            if !role.allows(*command) {
                return Err(Error::RoleMismatch {
                    role,
                    command: command.tag(),
                });
            }
            let (pops, pushes) = command.effect();
            if pops > depth {
                return Err(Error::StackUnderflow {
                    command: command.tag(),
                });
            }
            depth = depth - pops + pushes;
            if depth > MAX_STACK_DEPTH {
                return Err(Error::StackDepthCap {
                    depth,
                    max: MAX_STACK_DEPTH,
                });
            }
        }
        match role {
            TranscriptRole::Prover if !commands.iter().any(|c| c.is_generation()) => {
                Err(Error::ProverWithoutGeneration)
            }
            TranscriptRole::Verifier if !commands.iter().any(|c| c.is_check()) => {
                Err(Error::VerifierWithoutCheck)
            }
            TranscriptRole::Prover if depth != 1 => Err(Error::ProverEndDepth { depth }),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Transcript, TranscriptRole};
    use crate::command::{Command, ValueIndex};
    use crate::error::Error;
    use multi_trait::EncodeInto;

    fn push(commands: &mut Vec<Command>, indexes: &[u64]) {
        for i in indexes.iter() {
            commands.push(Command::Push(ValueIndex::new(u32::try_from(*i).unwrap())));
        }
    }

    /// a detached-signature prover and its verifier round-trip through the
    /// wire and through both constructors
    #[test]
    fn test_prover_verifier_round_trip() {
        // push(0) push(1) absorb, push(2) push(3) squeeze, push(4) sign
        let mut prover = Vec::new();
        push(&mut prover, &[0, 1]);
        prover.push(Command::Absorb);
        push(&mut prover, &[2, 3]);
        prover.push(Command::Squeeze);
        push(&mut prover, &[4]);
        prover.push(Command::Sign);
        let prover = Transcript::new(TranscriptRole::Prover, prover).unwrap();
        let bytes = prover.encode();
        let (decoded, rest) = Transcript::decode(&bytes, TranscriptRole::Prover).unwrap();
        assert_eq!(decoded, prover);
        assert_eq!(rest.len(), 0);

        // push(0), push(1) push(2) absorb, push(3) push(4) squeeze,
        // push(5) check_detached_signature
        let mut verifier = Vec::new();
        push(&mut verifier, &[0]);
        push(&mut verifier, &[1, 2]);
        verifier.push(Command::Absorb);
        push(&mut verifier, &[3, 4]);
        verifier.push(Command::Squeeze);
        push(&mut verifier, &[5]);
        verifier.push(Command::CheckDetachedSignature);
        let verifier = Transcript::new(TranscriptRole::Verifier, verifier).unwrap();
        let bytes = verifier.encode();
        let (decoded, rest) = Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, verifier);
        assert_eq!(rest.len(), 0);
    }

    /// an unknown tag rejects at decode
    #[test]
    fn test_unknown_tag() {
        let mut bytes = 1u64.encode_into();
        bytes.extend(20u64.encode_into());
        let err = Transcript::decode(&bytes, TranscriptRole::Prover).unwrap_err();
        assert!(matches!(err, Error::UnknownCommand(20)));
        assert_eq!(err.kind(), "UnknownCommand");
    }

    /// a non-minimal varuint rejects at decode
    #[test]
    fn test_non_minimal_varuint() {
        // an overlong two-octet encoding of zero inside one command
        let bytes = [1u8, 0x80, 0x00];
        let err = Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::NonCanonicalVarint));
    }

    /// a command outside the command set of the role rejects
    #[test]
    fn test_role_mismatch() {
        // a prover cannot carry a check command
        let commands = vec![
            Command::Push(ValueIndex::new(0)),
            Command::CheckPreimageVerify,
        ];
        let err = Transcript::new(TranscriptRole::Prover, commands).unwrap_err();
        assert!(matches!(
            err,
            Error::RoleMismatch {
                role: TranscriptRole::Prover,
                command: 17
            }
        ));
        // a verifier cannot carry a generation command
        let commands = vec![Command::Push(ValueIndex::new(0)), Command::Sign];
        let err = Transcript::new(TranscriptRole::Verifier, commands).unwrap_err();
        assert!(matches!(
            err,
            Error::RoleMismatch {
                role: TranscriptRole::Verifier,
                command: 8
            }
        ));
    }

    /// a prover without a generation command rejects
    #[test]
    fn test_prover_without_generation() {
        let commands = vec![Command::Push(ValueIndex::new(0)), Command::Pop];
        let err = Transcript::new(TranscriptRole::Prover, commands).unwrap_err();
        assert!(matches!(err, Error::ProverWithoutGeneration));
        assert_eq!(err.kind(), "ProverWithoutGeneration");
    }

    /// a verifier without a check command rejects
    #[test]
    fn test_verifier_without_check() {
        let commands = vec![Command::Push(ValueIndex::new(0)), Command::Dup];
        let err = Transcript::new(TranscriptRole::Verifier, commands).unwrap_err();
        assert!(matches!(err, Error::VerifierWithoutCheck));
        assert_eq!(err.kind(), "VerifierWithoutCheck");
    }

    /// a pop on an empty stack rejects
    #[test]
    fn test_underflow_from_empty_stack() {
        let commands = vec![Command::Pop];
        let err = Transcript::new(TranscriptRole::Prover, commands).unwrap_err();
        assert!(matches!(err, Error::StackUnderflow { command: 1 }));
    }

    /// a prover that ends with zero values rejects, and so does one that
    /// ends with two values
    #[test]
    fn test_prover_end_depth() {
        // ends with zero values: push push sign pop
        let commands = vec![
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::Sign,
            Command::Pop,
        ];
        let err = Transcript::new(TranscriptRole::Prover, commands).unwrap_err();
        assert!(matches!(err, Error::ProverEndDepth { depth: 0 }));
        // ends with two values: push push sign dup
        let commands = vec![
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::Sign,
            Command::Dup,
        ];
        let err = Transcript::new(TranscriptRole::Prover, commands).unwrap_err();
        assert!(matches!(err, Error::ProverEndDepth { depth: 2 }));
    }

    /// a command count over the cap rejects at decode
    #[test]
    fn test_too_many_commands() {
        let mut bytes = 257u64.encode_into();
        for _ in 0..257 {
            bytes.extend(1u64.encode_into());
        }
        let err = Transcript::decode(&bytes, TranscriptRole::Prover).unwrap_err();
        assert!(matches!(err, Error::TooManyCommands { max: 256, .. }));
    }

    /// a `push` index that does not fit the index type rejects
    #[test]
    fn test_value_index_too_large() {
        let mut bytes = 1u64.encode_into();
        bytes.extend(0u64.encode_into());
        bytes.extend((u64::from(u32::MAX) + 1).encode_into());
        let err = Transcript::decode(&bytes, TranscriptRole::Prover).unwrap_err();
        assert!(matches!(err, Error::ValueIndexTooLarge { .. }));
        assert_eq!(err.kind(), "ValueIndexTooLarge");
    }

    /// truncated framing rejects at decode
    #[test]
    fn test_truncated() {
        let err = Transcript::decode(&[], TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::Truncated));
        let mut bytes = 2u64.encode_into();
        bytes.extend(1u64.encode_into());
        let err = Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::Truncated));
    }

    /// a command count over the stack cap rejects through the command
    /// cap: each command gains at most one value, so the command cap of
    /// [`super::MAX_COMMANDS`] implies the stack cap of
    /// [`super::MAX_STACK_DEPTH`], and the shape check carries the depth
    /// guard for the run-time stack of the Context that uses the crate
    #[test]
    fn test_command_cap_binds_depth_cap() {
        // 256 commands stay inside the command cap: 129 pushes, one
        // absorb, 125 pops, and one sign end at depth one
        let mut commands: Vec<Command> = Vec::with_capacity(256);
        for _ in 0..129 {
            commands.push(Command::Push(ValueIndex::new(0)));
        }
        commands.push(Command::Absorb);
        for _ in 0..125 {
            commands.push(Command::Pop);
        }
        commands.push(Command::Sign);
        let transcript = Transcript::new(TranscriptRole::Prover, commands).unwrap();
        assert_eq!(transcript.commands().len(), 256);
        // 257 commands reject: the depth cap of 256 binds inside the
        // shape check
        let err = Transcript::new(
            TranscriptRole::Prover,
            (0u32..257)
                .map(|i| Command::Push(ValueIndex::new(i)))
                .collect(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::StackDepthCap { .. }));
    }

    /// a transcript decoded alone leaves its trailing bytes in the rest
    /// slice, and the enclosing container enforces its own rule
    #[test]
    fn test_trailing_octets_returned_in_rest() {
        let commands = vec![
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::CheckPreimage,
        ];
        let transcript = Transcript::new(TranscriptRole::Verifier, commands).unwrap();
        let mut bytes = transcript.encode();
        bytes.extend([0xff, 0xff]);
        let (decoded, rest) = Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, transcript);
        assert_eq!(rest, [0xff, 0xff]);
    }

    /// a `push` immediate encodes after its tag and every other command
    /// encodes as a bare tag
    #[test]
    fn test_push_immediate_framing() {
        // push(0) push(1) push(2) push(3) absorb check_preimage
        let commands = vec![
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::Push(ValueIndex::new(2)),
            Command::Push(ValueIndex::new(3)),
            Command::Absorb,
            Command::CheckPreimage,
        ];
        let transcript = Transcript::new(TranscriptRole::Verifier, commands).unwrap();
        let bytes = transcript.encode();
        assert_eq!(bytes, [6, 0, 0, 0, 1, 0, 2, 0, 3, 5, 16]);
    }

    /// a verify form pops deeply: a check operand count of four at a
    /// depth of three rejects
    #[test]
    fn test_verify_form_underflow() {
        // check_mpcith_verify pops four values at a depth of three
        let commands = vec![
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::Push(ValueIndex::new(2)),
            Command::Push(ValueIndex::new(3)),
            Command::Pop,
            Command::Swap,
            Command::CheckMpcithVerify,
        ];
        let err = Transcript::new(TranscriptRole::Verifier, commands).unwrap_err();
        assert!(matches!(err, Error::StackUnderflow { command: 19 }));
    }
}
