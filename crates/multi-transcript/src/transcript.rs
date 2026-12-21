// SPDX-License-Identifier: Apache-2.0

//! The transcript: the ordered instruction list of a Multiproof, its caps,
//! and its static stack-shape check.
//!
//! A transcript carries one role and one instruction list of one
//! [`InstructionSet`]. The constructor and the decoder convert each
//! instruction of the full table through the set, apply the role rules and
//! the static stack-shape check, and reject a transcript that underflows,
//! exceeds a cap, carries an instruction outside its role set or its
//! instruction set, or, for a prover, does not end with its proof data
//! inside the proof-value limit. The shape is static: a plain check pushes
//! one value whether it passes or fails, and a pass stops the run, so the
//! depth after each instruction is known at decode time.

use crate::error::Error;
use crate::instruction::{Instruction, InstructionSet};
#[cfg(feature = "multiformats")]
use crate::instruction::{ThresholdMinimum, ValueIndex};
use crate::role::TranscriptRole;
#[cfg(feature = "multiformats")]
use crate::wire;
#[cfg(feature = "multiformats")]
use multi_trait::EncodeInto;

/// The maximum number of instructions one transcript carries.
pub const MAX_INSTRUCTIONS: usize = 256;

/// The maximum depth of the run stack.
pub const MAX_STACK_DEPTH: usize = 256;

/// The maximum length of a value an instruction pushes or pops: one
/// mebibyte.
///
/// The cap is a run-time property of the stack values. The structural
/// transcript caps are [`MAX_INSTRUCTIONS`] and [`MAX_STACK_DEPTH`].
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

/// The ordered instruction list of one Multiproof under one role, for one
/// instruction set.
///
/// The default set is the full table [`Instruction`]. A set of a smaller
/// engine selects its instructions through [`InstructionSet`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Transcript<S: InstructionSet = Instruction> {
    role: TranscriptRole,
    instructions: Vec<S>,
}

impl<S: InstructionSet> Transcript<S> {
    /// Build a transcript and apply the role rules and the stack-shape
    /// check, with the default proof-value limit of one.
    ///
    /// The instructions carry the set type of the transcript, and the
    /// validation reads them through [`InstructionSet::to_instruction`].
    ///
    /// # Errors
    ///
    /// Returns every rejection of [`Transcript::validate`].
    pub fn new(role: TranscriptRole, instructions: Vec<S>) -> Result<Self, Error> {
        Self::with_proof_values(role, instructions, 1)
    }

    /// Build a transcript with the maximum final depth of a prover run.
    ///
    /// The prover validation accepts a final stack depth inside
    /// `1..=max_proof_values`. The engine of the run selects the maximum
    /// through its engine type; [`Transcript::new`]
    /// uses the limit of one.
    ///
    /// # Errors
    ///
    /// Returns every rejection of [`Transcript::validate`] and
    /// [`Error::InstructionNotInSet`].
    /// Build a transcript with the maximum final depth of a prover run.
    ///
    /// The validation runs on the instructions of `S`: each one converts
    /// to the full table through [`InstructionSet::to_instruction`], and
    /// the role rules and the stack-shape check read the full table. The
    /// prover validation accepts a final stack depth inside
    /// `1..=max_proof_values`. The engine of the run selects the maximum
    /// through its engine type; [`Transcript::new`]
    /// uses the limit of one.
    ///
    /// # Errors
    ///
    /// Returns every rejection of [`Transcript::validate`].
    pub fn with_proof_values(
        role: TranscriptRole,
        instructions: Vec<S>,
        max_proof_values: usize,
    ) -> Result<Self, Error> {
        let table = instructions
            .iter()
            .map(|instruction| instruction.to_instruction())
            .collect::<Vec<Instruction>>();
        Self::validate(role, &table, max_proof_values)?;
        Ok(Self { role, instructions })
    }

    /// The role of the transcript.
    #[must_use]
    pub const fn role(&self) -> TranscriptRole {
        self.role
    }

    /// The instructions of the transcript, in run order, each one of the
    /// transcript's instruction set.
    #[must_use]
    pub fn instructions(&self) -> &[S] {
        &self.instructions
    }

    /// Encode the multiformats wire of the transcript: the instruction
    /// count and one tagged instruction, plus the immediate operands,
    /// per instruction.
    #[cfg(feature = "multiformats")]
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.instructions.len() * 4);
        out.extend((self.instructions.len() as u64).encode_into());
        for stored in &self.instructions {
            let instruction = stored.to_instruction();
            out.extend(instruction.tag().encode_into());
            if let Instruction::Push(index) = instruction {
                out.extend(index.get().encode_into());
            }
            if let Instruction::CheckThreshold(minimum, signers)
            | Instruction::CheckThresholdVerify(minimum, signers) = instruction
            {
                out.extend(u64::from(minimum.get()).encode_into());
                out.extend(u64::from(signers.get()).encode_into());
            }
        }
        out
    }

    /// Decode the transcript wire under one role. Returns the transcript
    /// and the slice after it, so the enclosing Multiproof decoder checks
    /// its own trailing-octet rule. The proof-value limit is one.
    ///
    /// Each instruction decodes from the full table and converts through
    /// [`InstructionSet::from_instruction`], so an instruction outside the
    /// set rejects with [`Error::InstructionNotInSet`].
    ///
    /// # Errors
    ///
    /// Returns every rejection of the transcript wire, of
    /// [`Transcript::validate`], and of [`Error::InstructionNotInSet`].
    #[cfg(feature = "multiformats")]
    pub fn decode(bytes: &[u8], role: TranscriptRole) -> Result<(Self, &[u8]), Error> {
        Self::decode_with_proof_values(bytes, role, 1)
    }

    /// Decode the transcript wire under one role with the maximum final
    /// depth of the prover run. The decoder of a container passes the
    /// maximum of its engine, so a prover transcript whose run ends with
    /// more values than the engine allows rejects at decode.
    ///
    /// Returns the transcript and the slice after it, so the enclosing
    /// Multiproof decoder checks its own trailing-octet rule. The limit
    /// is a property of the prover rule; for the verifier role the limit
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// Returns every rejection of [`Transcript::decode`], with the prover
    /// final depth checked against `max_proof_values` instead of one.
    #[cfg(feature = "multiformats")]
    pub fn decode_with_proof_values(
        bytes: &[u8],
        role: TranscriptRole,
        max_proof_values: usize,
    ) -> Result<(Self, &[u8]), Error> {
        let (count, mut rest) = wire::decode_varusize(bytes)?;
        if count > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count,
                max: MAX_INSTRUCTIONS,
            });
        }
        let mut instructions = Vec::with_capacity(count);
        for _ in 0..count {
            let (tag, after) = wire::decode_varu64(rest)?;
            let (instruction, after) = match tag {
                0 => {
                    let (index, after) = wire::decode_varu64(after)?;
                    let index =
                        u32::try_from(index).map_err(|_| Error::ValueIndexTooLarge { index })?;
                    (Instruction::Push(ValueIndex::new(index)), after)
                }
                1 => (Instruction::Pop, after),
                2 => (Instruction::Dup, after),
                3 => (Instruction::Over, after),
                4 => (Instruction::Swap, after),
                5 => (Instruction::Absorb, after),
                6 => (Instruction::Squeeze, after),
                7 => (Instruction::Hash, after),
                8 => (Instruction::Sign, after),
                9 => (Instruction::Encapsulate, after),
                10 => (Instruction::CheckDecapsulate, after),
                11 => (Instruction::CheckDecapsulateVerify, after),
                12 => (Instruction::CheckCombinedSignature, after),
                13 => (Instruction::CheckCombinedSignatureVerify, after),
                14 => (Instruction::CheckDetachedSignature, after),
                15 => (Instruction::CheckDetachedSignatureVerify, after),
                16 => (Instruction::CheckPreimage, after),
                17 => (Instruction::CheckPreimageVerify, after),
                18 => (Instruction::CheckMpcith, after),
                19 => (Instruction::CheckMpcithVerify, after),
                20 => (Instruction::CheckEqVerify, after),
                21 => (Instruction::CheckNeVerify, after),
                22 => (Instruction::CheckRangeVerify, after),
                23 => (Instruction::CheckPrefixVerify, after),
                24 => (Instruction::CheckInSetVerify, after),
                25 => (Instruction::CheckMemberVerify, after),
                26 | 27 => {
                    let (minimum, after) = wire::decode_varu64(after)?;
                    let (signers, after) = wire::decode_varu64(after)?;
                    let (minimum, signers) = ThresholdMinimum::pair(minimum, signers)?;
                    let instruction = if tag == 26 {
                        Instruction::CheckThreshold(minimum, signers)
                    } else {
                        Instruction::CheckThresholdVerify(minimum, signers)
                    };
                    (instruction, after)
                }
                28 => (Instruction::CheckGroupThresholdVerify, after),
                29 => (Instruction::ProvePossession, after),
                30 => (Instruction::CheckPossessionVerify, after),
                _ => return Err(Error::UnknownInstruction(tag)),
            };
            instructions.push(instruction);
            rest = after;
        }
        let transcript = Self::from_table(role, instructions, max_proof_values)?;
        Ok((transcript, rest))
    }

    /// Build a transcript from the instruction list of the full table:
    /// the stack-shape check of the role, and then each instruction
    /// through [`InstructionSet::from_instruction`].
    ///
    /// The constructor the decoders share: the multiformats decoder and
    /// the VBARE conversion build their instruction lists into the full
    /// table first, and this constructor applies the remaining rules, so
    /// both read one body of rules. The check of
    /// [`MAX_INSTRUCTIONS`] runs first, so an instruction list above the
    /// cap rejects before any operand rule reads it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyInstructions`], every rejection of
    /// [`Transcript::validate`], and [`Error::InstructionNotInSet`] for
    /// the first instruction outside the instruction set.
    pub fn from_table(
        role: TranscriptRole,
        instructions: Vec<Instruction>,
        max_proof_values: usize,
    ) -> Result<Self, Error> {
        if instructions.len() > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count: instructions.len(),
                max: MAX_INSTRUCTIONS,
            });
        }
        Self::validate(role, &instructions, max_proof_values)?;
        let owned = instructions
            .into_iter()
            .map(|instruction| {
                S::from_instruction(instruction).ok_or(Error::InstructionNotInSet {
                    tag: instruction.tag(),
                })
            })
            .collect::<Result<Vec<S>, Error>>()?;
        Ok(Self {
            role,
            instructions: owned,
        })
    }

    /// Apply the role rules and the static stack-shape check to one
    /// instruction list of the full table.
    ///
    /// The role rules: every instruction is inside the instruction set of
    /// the role, a prover carries at least one generation instruction, and
    /// a verifier carries at least one check instruction. The stack-shape
    /// check rejects an underflow, rejects a depth above the stack cap,
    /// and rejects a prover whose final stack depth is outside
    /// `1..=max_proof_values`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RoleMismatch`, `ProverWithoutGeneration`,
    /// `VerifierWithoutCheck`, `StackUnderflow`, `StackDepthCap`, or
    /// `ProverEndDepth`] for the first violated rule.
    pub fn validate(
        role: TranscriptRole,
        instructions: &[Instruction],
        max_proof_values: usize,
    ) -> Result<(), Error> {
        let mut depth: usize = 0;
        for instruction in instructions {
            if !role.allows(*instruction) {
                return Err(Error::RoleMismatch {
                    role,
                    instruction: instruction.tag(),
                });
            }
            let (pops, pushes) = instruction.effect();
            if pops > depth {
                return Err(Error::StackUnderflow {
                    instruction: instruction.tag(),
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
            TranscriptRole::Prover if !instructions.iter().any(|c| c.is_generation()) => {
                Err(Error::ProverWithoutGeneration)
            }
            TranscriptRole::Verifier if !instructions.iter().any(|c| c.is_check()) => {
                Err(Error::VerifierWithoutCheck)
            }
            TranscriptRole::Prover if depth == 0 || depth > max_proof_values => {
                Err(Error::ProverEndDepth {
                    depth,
                    max: max_proof_values,
                })
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Transcript, TranscriptRole};
    use crate::instruction::{Instruction, ValueIndex};
    #[cfg(feature = "multiformats")]
    use crate::instruction::{InstructionSet, ThresholdMinimum};
    #[cfg(feature = "multiformats")]
    use multi_trait::EncodeInto;

    #[cfg(feature = "multiformats")]
    fn push(instructions: &mut Vec<Instruction>, indexes: &[u64]) {
        for i in indexes.iter() {
            instructions.push(Instruction::Push(ValueIndex::new(
                u32::try_from(*i).unwrap(),
            )));
        }
    }

    /// a test instruction set of three instructions, for the set
    /// conversions of the constructor and the decoder
    #[cfg(feature = "multiformats")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PlainSet(Instruction);

    #[cfg(feature = "multiformats")]
    impl InstructionSet for PlainSet {
        fn from_instruction(instruction: Instruction) -> Option<Self> {
            match instruction {
                Instruction::Push(_) | Instruction::Pop | Instruction::CheckPreimage => {
                    Some(Self(instruction))
                }
                _ => None,
            }
        }

        fn to_instruction(self) -> Instruction {
            self.0
        }
    }

    /// a detached-signature prover and its verifier round-trip through the
    /// wire and through both constructors
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_prover_verifier_round_trip() {
        // push(0) push(1) absorb, push(2) squeeze, push(3) sign
        let mut prover = Vec::new();
        push(&mut prover, &[0, 1]);
        prover.push(Instruction::Absorb);
        push(&mut prover, &[2]);
        prover.push(Instruction::Squeeze);
        push(&mut prover, &[3]);
        prover.push(Instruction::Sign);
        let prover = Transcript::<Instruction>::new(TranscriptRole::Prover, prover).unwrap();
        let bytes = prover.encode();
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Prover).unwrap();
        assert_eq!(decoded, prover);
        assert_eq!(rest.len(), 0);

        // push(0), push(1) push(2) absorb, push(3) squeeze,
        // push(4) check_detached_signature
        let mut verifier = Vec::new();
        push(&mut verifier, &[0]);
        push(&mut verifier, &[1, 2]);
        verifier.push(Instruction::Absorb);
        push(&mut verifier, &[3]);
        verifier.push(Instruction::Squeeze);
        push(&mut verifier, &[4]);
        verifier.push(Instruction::CheckDetachedSignature);
        let verifier = Transcript::<Instruction>::new(TranscriptRole::Verifier, verifier).unwrap();
        let bytes = verifier.encode();
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, verifier);
        assert_eq!(rest.len(), 0);
    }

    /// an unknown tag rejects at decode: the tags 31 and up are outside
    /// the defined tag set
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_unknown_tag() {
        let mut bytes = 1u64.encode_into();
        bytes.extend(31u64.encode_into());
        let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Prover).unwrap_err();
        assert!(matches!(err, Error::UnknownInstruction(31)));
        assert_eq!(err.kind(), "UnknownInstruction");
    }

    /// a non-minimal varuint rejects at decode
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_non_minimal_varuint() {
        // an overlong two-octet encoding of zero inside one instruction
        let bytes = [1u8, 0x80, 0x00];
        let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::NonCanonicalVarint));
    }

    /// a threshold operand pair outside the operand rule rejects at decode
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_threshold_operands_reject() {
        for (minimum, signers) in [
            (0u64, 2u64), // an empty minimum
            (3, 2),       // minimum above signers
            (1, 33),      // signers above the cap
        ] {
            let mut bytes = 1u64.encode_into();
            bytes.extend(26u64.encode_into());
            bytes.extend(minimum.encode_into());
            bytes.extend(signers.encode_into());
            let err =
                Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
            assert!(matches!(err, Error::InvalidThreshold { .. }));
            assert_eq!(err.kind(), "InvalidThreshold");
        }
    }

    /// the two threshold instructions round-trip with their immediate
    /// operand pair, and their pops bind the shape check
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_threshold_round_trip_and_shape() {
        let (minimum, signers) = ThresholdMinimum::pair(2, 3).unwrap();
        // push the message and the three signature key pairs: 1 + 2n
        let mut verifier = Vec::new();
        push(&mut verifier, &[0, 1, 2, 3, 4, 5, 6]);
        verifier.push(Instruction::CheckThreshold(minimum, signers));
        let transcript =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, verifier).unwrap();
        let bytes = transcript.encode();
        // the wire is the count, then each push tag and immediate, then
        // the threshold tag and its canonical varuint operand pair
        assert_eq!(
            bytes,
            [8, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 26, 2, 3]
        );
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, transcript);
        assert_eq!(rest.len(), 0);

        // too few operands: one value short of 1 + 2n
        let mut six = Vec::new();
        push(&mut six, &[0, 1, 2, 3, 4, 5]);
        six.push(Instruction::CheckThresholdVerify(minimum, signers));
        let err = Transcript::<Instruction>::new(TranscriptRole::Verifier, six).unwrap_err();
        assert!(matches!(err, Error::StackUnderflow { instruction: 27 }));
    }

    /// an instruction outside the instruction set rejects in the decoder,
    /// and a decoder of the full table accepts the same wire
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_instruction_not_in_set() {
        // a wire of push(0), dup, and check_preimage under the full
        // table: dup is outside PlainSet
        let mut bytes = 3u64.encode_into();
        bytes.extend(0u64.encode_into());
        bytes.extend(0u64.encode_into());
        bytes.extend(2u64.encode_into());
        bytes.extend(16u64.encode_into());
        let err = Transcript::<PlainSet>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::InstructionNotInSet { tag: 2 }));
        assert_eq!(err.kind(), "InstructionNotInSet");
        // a wire that the full table accepts as a verifier transcript:
        // push(0) push(1) check_preimage_verify
        let mut bytes = 3u64.encode_into();
        bytes.extend(0u64.encode_into());
        bytes.extend(0u64.encode_into());
        bytes.extend(0u64.encode_into());
        bytes.extend(1u64.encode_into());
        bytes.extend(17u64.encode_into());
        let err = Transcript::<PlainSet>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::InstructionNotInSet { tag: 17 }));
        assert_eq!(err.kind(), "InstructionNotInSet");
        // a decoder of the full table decodes the same wire
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded.instructions().len(), 3);
        assert_eq!(rest.len(), 0);
    }

    /// a transcript of the full table and a transcript of a smaller set
    /// give the same bytes for the same instructions
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_set_transparent_bytes() {
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Pop,
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::CheckPreimage,
        ];
        let full =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions.clone()).unwrap();
        let small = Transcript::<PlainSet>::new(
            TranscriptRole::Verifier,
            instructions
                .iter()
                .filter_map(|i| PlainSet::from_instruction(*i))
                .collect(),
        )
        .unwrap();
        assert_eq!(full.encode(), small.encode());
    }

    /// a prover instruction outside the role set rejects, and so does a
    /// verifier with a generation instruction
    #[test]
    fn test_role_mismatch() {
        // a prover cannot carry a check instruction
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::CheckPreimageVerify,
        ];
        let err = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap_err();
        assert!(matches!(
            err,
            Error::RoleMismatch {
                role: TranscriptRole::Prover,
                instruction: 17
            }
        ));
        // a verifier cannot carry a generation instruction
        let instructions = vec![Instruction::Push(ValueIndex::new(0)), Instruction::Sign];
        let err =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap_err();
        assert!(matches!(
            err,
            Error::RoleMismatch {
                role: TranscriptRole::Verifier,
                instruction: 8
            }
        ));
        // a verifier cannot carry prove_possession
        let instructions = vec![Instruction::ProvePossession];
        let err =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap_err();
        assert!(matches!(
            err,
            Error::RoleMismatch {
                role: TranscriptRole::Verifier,
                instruction: 29
            }
        ));
        // a prover cannot carry a verify form below tag 20
        let instructions = vec![Instruction::CheckEqVerify];
        let err = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap_err();
        assert!(matches!(
            err,
            Error::RoleMismatch {
                role: TranscriptRole::Prover,
                instruction: 20
            }
        ));
    }

    /// a prover without a generation instruction rejects
    #[test]
    fn test_prover_without_generation() {
        let instructions = vec![Instruction::Push(ValueIndex::new(0)), Instruction::Pop];
        let err = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap_err();
        assert!(matches!(err, Error::ProverWithoutGeneration));
        assert_eq!(err.kind(), "ProverWithoutGeneration");
    }

    /// a verifier without a check instruction rejects
    #[test]
    fn test_verifier_without_check() {
        let instructions = vec![Instruction::Push(ValueIndex::new(0)), Instruction::Dup];
        let err =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap_err();
        assert!(matches!(err, Error::VerifierWithoutCheck));
        assert_eq!(err.kind(), "VerifierWithoutCheck");
    }

    /// a pop on an empty stack rejects
    #[test]
    fn test_underflow_from_empty_stack() {
        let instructions = vec![Instruction::Pop];
        let err = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap_err();
        assert!(matches!(err, Error::StackUnderflow { instruction: 1 }));
    }

    /// a prover that ends with zero values rejects, and so does one that
    /// ends with two values
    #[test]
    fn test_prover_end_depth() {
        // ends with zero values: push push sign pop
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Sign,
            Instruction::Pop,
        ];
        let err = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap_err();
        assert!(matches!(err, Error::ProverEndDepth { depth: 0, max: 1 }));
        // ends with two values: push push sign dup
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Sign,
            Instruction::Dup,
        ];
        let err = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap_err();
        assert!(matches!(err, Error::ProverEndDepth { depth: 2, max: 1 }));
        // the same two-value prover under the limit of two is a
        // transcript
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Sign,
            Instruction::Dup,
        ];
        let transcript =
            Transcript::<Instruction>::with_proof_values(TranscriptRole::Prover, instructions, 2)
                .unwrap();
        assert_eq!(transcript.instructions().len(), 4);
    }

    /// the decode with the proof-value limit validates the prover final
    /// depth against the passed limit instead of one
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_decode_with_proof_values() {
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Sign,
            Instruction::Dup,
        ];
        let transcript =
            Transcript::<Instruction>::with_proof_values(TranscriptRole::Prover, instructions, 2)
                .unwrap();
        let bytes = transcript.encode();
        // the limit of one rejects the two-value prover run
        let err =
            Transcript::<Instruction>::decode_with_proof_values(&bytes, TranscriptRole::Prover, 1)
                .unwrap_err();
        assert!(matches!(err, Error::ProverEndDepth { depth: 2, max: 1 }));
        // the limit of two accepts
        let (decoded, rest) =
            Transcript::<Instruction>::decode_with_proof_values(&bytes, TranscriptRole::Prover, 2)
                .unwrap();
        assert_eq!(decoded, transcript);
        assert_eq!(rest, [0u8; 0]);
    }

    /// an instruction count over the cap rejects at decode
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_too_many_instructions() {
        let mut bytes = 257u64.encode_into();
        for _ in 0..257 {
            bytes.extend(1u64.encode_into());
        }
        let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Prover).unwrap_err();
        assert!(matches!(err, Error::TooManyInstructions { max: 256, .. }));
    }

    /// a `push` index that does not fit the index type rejects
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_value_index_too_large() {
        let mut bytes = 1u64.encode_into();
        bytes.extend(0u64.encode_into());
        bytes.extend((u64::from(u32::MAX) + 1).encode_into());
        let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Prover).unwrap_err();
        assert!(matches!(err, Error::ValueIndexTooLarge { .. }));
        assert_eq!(err.kind(), "ValueIndexTooLarge");
    }

    /// truncated framing rejects at decode
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_truncated() {
        let err = Transcript::<Instruction>::decode(&[], TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::Truncated));
        let mut bytes = 2u64.encode_into();
        bytes.extend(1u64.encode_into());
        let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::Truncated));
        // a threshold tag without its operand pair truncates
        let mut bytes = 1u64.encode_into();
        bytes.extend(26u64.encode_into());
        bytes.extend(1u64.encode_into());
        let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
        assert!(matches!(err, Error::Truncated));
    }

    /// an instruction count over the stack cap rejects through the
    /// instruction cap: each instruction pushes at most one value, so the
    /// instruction cap of [`MAX_INSTRUCTIONS`] implies the stack cap of
    /// [`MAX_STACK_DEPTH`], and the shape check carries the depth guard
    /// for the run-time stack of the Context that uses the crate
    #[test]
    fn test_instruction_cap_binds_depth_cap() {
        // 256 instructions stay inside the instruction cap: 129 pushes,
        // one absorb, 125 pops, and one sign end at depth one
        let mut instructions: Vec<Instruction> = Vec::with_capacity(256);
        for _ in 0..129 {
            instructions.push(Instruction::Push(ValueIndex::new(0)));
        }
        instructions.push(Instruction::Absorb);
        for _ in 0..125 {
            instructions.push(Instruction::Pop);
        }
        instructions.push(Instruction::Sign);
        let transcript =
            Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap();
        assert_eq!(transcript.instructions().len(), 256);
        // 257 instructions reject: the depth cap of 256 binds inside the
        // shape check
        let err = Transcript::<Instruction>::new(
            TranscriptRole::Prover,
            (0u32..257)
                .map(|i| Instruction::Push(ValueIndex::new(i)))
                .collect(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::StackDepthCap { .. }));
    }

    /// a transcript decoded alone leaves its trailing bytes in the rest
    /// slice, and the enclosing container enforces its own rule
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_trailing_octets_returned_in_rest() {
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::CheckPreimage,
        ];
        let transcript =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap();
        let mut bytes = transcript.encode();
        bytes.extend([0xff, 0xff]);
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, transcript);
        assert_eq!(rest, [0xff, 0xff]);
    }

    /// a `push` immediate encodes after its tag, the threshold operands
    /// encode after their tag, and every other instruction encodes as a
    /// bare tag
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_immediate_framing() {
        // push(0) push(1) push(2) push(3) absorb check_preimage
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::Push(ValueIndex::new(3)),
            Instruction::Absorb,
            Instruction::CheckPreimage,
        ];
        let transcript =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap();
        let bytes = transcript.encode();
        assert_eq!(bytes, [6, 0, 0, 0, 1, 0, 2, 0, 3, 5, 16]);
    }

    /// a verify form pops deeply: a check operand count of four at a
    /// depth of three rejects
    #[test]
    fn test_verify_form_underflow() {
        // check_mpcith_verify pops four values at a depth of three
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Push(ValueIndex::new(2)),
            Instruction::Push(ValueIndex::new(3)),
            Instruction::Pop,
            Instruction::Swap,
            Instruction::CheckMpcithVerify,
        ];
        let err =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap_err();
        assert!(matches!(err, Error::StackUnderflow { instruction: 19 }));
    }
}
