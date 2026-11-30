// SPDX-License-Identifier: Apache-2.0

//! The program container: the role enumeration, the sigils, the caps, and
//! the canonical encode and decode of the instruction list.
//!
//! A program is one sigil, one role, one instruction list, and, for a
//! verifier program, an optional public-input block. The role and the sigil
//! are two spellings of one side of the two-stage run: the prover-role
//! container carries the prover sigil, the verifier-role container carries
//! the verifier sigil, and a container whose role disagrees with its sigil
//! rejects at decode.

use crate::error::Error;
use crate::instruction::Instruction;
use crate::wire;

/// The prover-program sigil, pending its multicodec table row.
pub const PROVER_PROGRAM_SIGIL: u64 = 0xd0_4010;

/// The verifier-program sigil, pending its multicodec table row.
pub const VERIFIER_PROGRAM_SIGIL: u64 = 0xd0_4011;

/// The maximum number of instructions one container carries.
pub const MAX_INSTRUCTIONS: usize = 256;

/// The maximum length of a data id, a key-value path, and a key id, per
/// the caps table.
pub const MAX_ID_LEN: usize = 256;

/// The maximum length of an instruction label.
pub const MAX_LABEL_LEN: usize = 128;

/// The maximum out-length of one challenge squeeze.
pub const MAX_CHALLENGE_LEN: usize = 1024;

/// The maximum number of public-input values one verifier container
/// carries in its public-input block.
pub const MAX_PUBLIC_INPUTS: usize = 256;

/// The maximum length of a value an instruction absorbs or pushes: one
/// mebibyte. The cap is a run-time property of the absorbed and pushed
/// values; the structural container caps are the other four constants.
pub const MAX_VALUE_LEN: usize = 1_048_576;

/// Value cap check for the values an instruction absorbs or pushes.
///
/// The 1 mebibyte cap binds the values of the run's own data ids; the
/// proof-free framings the canonical absorb list absorbs are bounded by
/// their container's own caps and escape this cap.
///
/// # Errors
///
/// Returns [`Error::ValueTooLarge`] for a length above the value cap.
pub fn check_value_len(len: usize) -> Result<(), Error> {
    if len > MAX_VALUE_LEN {
        return Err(Error::ValueTooLarge {
            len,
            max: MAX_VALUE_LEN,
        });
    }
    Ok(())
}

/// The side of the two-stage run a program form executes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProgramRole {
    /// The verifier side: opens the deposit table its paired prover run
    /// deposited, absorbs — its absorb list starts with the three context
    /// values — squeezes the challenges, and runs the checks.
    Verifier,
    /// The prover side: resolves its `push` data ids and records the
    /// deposit table the verifier run loads.
    Prover,
}

impl ProgramRole {
    /// The wire id of the role: verifier `0`, prover `1`.
    #[must_use]
    pub const fn id(self) -> u64 {
        match self {
            Self::Verifier => 0,
            Self::Prover => 1,
        }
    }

    /// The program sigil of the role.
    #[must_use]
    pub const fn sigil(self) -> u64 {
        match self {
            Self::Verifier => VERIFIER_PROGRAM_SIGIL,
            Self::Prover => PROVER_PROGRAM_SIGIL,
        }
    }

    /// The role of a wire id.
    #[must_use]
    pub const fn from_id(id: u64) -> Option<Self> {
        match id {
            0 => Some(Self::Verifier),
            1 => Some(Self::Prover),
            _ => None,
        }
    }
}

impl core::fmt::Display for ProgramRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Verifier => "verifier",
            Self::Prover => "prover",
        })
    }
}

/// The reserved data-id form of a public input: the UTF-8 octets of
/// `public:<n>`, with the zero-based position `n` in canonical decimal.
const PUBLIC_ID_HEAD: &[u8] = b"public:<";

/// The tags of the check instructions an `and` or `or` verdict may
/// reference.
const CHECK_TAGS: [u64; 6] = [4, 5, 6, 7, 15, 16];

/// The canonical id octets of the public input at `position`.
#[must_use]
pub fn public_input_id(position: usize) -> Vec<u8> {
    let mut id = PUBLIC_ID_HEAD.to_vec();
    id.extend_from_slice(position.to_string().as_bytes());
    id.push(b'>');
    id
}

/// Parse the reserved public-input form of a data id. `Some(position)`
/// names the reserved form, `None` an unreserved opaque id. A reserved
/// form whose decimal is non-canonical or does not fit `u64` saturates to
/// the largest position, which fails every block-range check.
fn parse_public_id(id: &[u8]) -> Option<u64> {
    let tail = id.strip_prefix(PUBLIC_ID_HEAD)?;
    let digits = tail.strip_suffix(b">")?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Some(u64::MAX);
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return Some(u64::MAX);
    }
    let text = core::str::from_utf8(digits).ok()?;
    text.parse::<u64>().ok().or(Some(u64::MAX))
}

/// A program container: one sigil, one role, one instruction list, and,
/// for a verifier program, an optional public-input block.
///
/// construction validates the caps, the side rules, and the public-input
/// rules, and [`Program::decode`] enforces them again on the wire, so
/// every `Program` value that leaves this crate satisfies both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    role: ProgramRole,
    instructions: Vec<Instruction>,
    public_inputs: Vec<Vec<u8>>,
}

impl Program {
    /// Build a program from its role and its instruction list. The program
    /// carries no public-input block.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyInstructions`] above the instruction cap,
    /// [`Error::SideMismatch`] for an instruction outside its side's set,
    /// [`Error::PublicInputWithoutBlock`] and
    /// [`Error::KeyOperandNotPublicInput`] for a program that references
    /// public-input ids it cannot resolve, and the cap errors of the
    /// instruction argument fields.
    pub fn new(role: ProgramRole, instructions: Vec<Instruction>) -> Result<Self, Error> {
        Self::validate(role, &instructions, &[])?;
        Ok(Self {
            role,
            instructions,
            public_inputs: Vec::new(),
        })
    }

    /// Build a verifier program that carries a public-input block. Its
    /// values ride the container bytes and the digest, and its data id
    /// form `public:<n>` resolves from the block.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooManyPublicInputs`] above the block cap,
    /// [`Error::PublicInputsOnProver`] for a prover role, and every error
    /// of [`Program::new`], where a public-input reference additionally
    /// validates against the block.
    pub fn new_with_public_inputs(
        role: ProgramRole,
        instructions: Vec<Instruction>,
        public_inputs: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        if public_inputs.len() > MAX_PUBLIC_INPUTS {
            return Err(Error::TooManyPublicInputs {
                count: public_inputs.len(),
                max: MAX_PUBLIC_INPUTS,
            });
        }
        Self::validate(role, &instructions, &public_inputs)?;
        Ok(Self {
            role,
            instructions,
            public_inputs,
        })
    }

    /// The role of the program.
    #[must_use]
    pub const fn role(&self) -> ProgramRole {
        self.role
    }

    /// The instruction list of the program.
    #[must_use]
    pub fn instructions(&self) -> &[Instruction] {
        &self.instructions
    }

    /// The public-input block of the program. Empty for a prover program
    /// and for a verifier program that carries no block. The block values
    /// are run-time material: the 1 MiB value cap ([`check_value_len`])
    /// binds a value when the run absorbs or pushes it, not at decode.
    #[must_use]
    pub fn public_inputs(&self) -> &[Vec<u8>] {
        &self.public_inputs
    }

    /// Consume the program into its instruction list.
    #[must_use]
    pub fn into_instructions(self) -> Vec<Instruction> {
        self.instructions
    }

    /// The canonical wire bytes of the program. A non-empty public-input
    /// block follows the instruction list as one varuint count and one
    /// varbytes-framed value per position.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        wire::encode_varuint_into(&mut out, self.role.sigil());
        wire::encode_varuint_into(&mut out, self.role.id());
        wire::encode_varuint_into(&mut out, self.instructions.len());
        for instruction in &self.instructions {
            wire::encode_varuint_into(&mut out, instruction.tag());
            wire::encode_varbytes_into(&mut out, &instruction.encode_args());
        }
        if !self.public_inputs.is_empty() {
            wire::encode_varuint_into(&mut out, self.public_inputs.len());
            for value in &self.public_inputs {
                wire::encode_varbytes_into(&mut out, value);
            }
        }
        out
    }

    /// Canonical decode of a whole container input; trailing octets a
    /// verifier block does not frame reject, and a prover container
    /// rejects every trailing octet.
    ///
    /// # Errors
    ///
    /// Returns the error of every rule the canonical decoder enforces: the
    /// sigil, role, count, tag, side, cap, framing, public-input, and
    /// trailing-octet rules of the container.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (sigil, rest) = wire::decode_varu64(bytes)?;
        let role = match sigil {
            PROVER_PROGRAM_SIGIL => ProgramRole::Prover,
            VERIFIER_PROGRAM_SIGIL => ProgramRole::Verifier,
            _ => return Err(Error::UnknownSigil(sigil)),
        };
        let (role_id, rest) = wire::decode_varu64(rest)?;
        if role_id != role.id() {
            return Err(Error::SigilRoleMismatch {
                sigil: role.id(),
                role: role_id,
            });
        }
        let (count, mut rest) = wire::decode_varusize(rest)?;
        if count > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count,
                max: MAX_INSTRUCTIONS,
            });
        }
        let mut instructions = Vec::with_capacity(count);
        for _ in 0..count {
            let (tag, next) = wire::decode_varu64(rest)?;
            let (args, next) = wire::decode_varbytes(next)?;
            instructions.push(Instruction::decode(tag, args)?);
            rest = next;
        }
        let mut public_inputs = Vec::new();
        if !rest.is_empty() {
            if role != ProgramRole::Verifier {
                return Err(Error::TrailingBytes);
            }
            let (value_count, next) = wire::decode_varusize(rest)?;
            if value_count == 0 {
                return Err(Error::TrailingBytes);
            }
            if value_count > MAX_PUBLIC_INPUTS {
                return Err(Error::TooManyPublicInputs {
                    count: value_count,
                    max: MAX_PUBLIC_INPUTS,
                });
            }
            let mut values = Vec::with_capacity(value_count);
            rest = next;
            for _ in 0..value_count {
                let (value, next) = wire::decode_varbytes(rest)?;
                values.push(value.to_vec());
                rest = next;
            }
            if !rest.is_empty() {
                return Err(Error::TrailingBytes);
            }
            public_inputs = values;
        }
        Self::validate(role, &instructions, &public_inputs)?;
        Ok(Self {
            role,
            instructions,
            public_inputs,
        })
    }

    /// Validate a program's rules that span its instruction list: the side
    /// rules, the caps, the open-first rule, the `and` and `or` verdict
    /// references, the context-prefix rule, and the public-input rules.
    fn validate(
        role: ProgramRole,
        instructions: &[Instruction],
        public_inputs: &[Vec<u8>],
    ) -> Result<(), Error> {
        if instructions.len() > MAX_INSTRUCTIONS {
            return Err(Error::TooManyInstructions {
                count: instructions.len(),
                max: MAX_INSTRUCTIONS,
            });
        }
        if role == ProgramRole::Prover && !public_inputs.is_empty() {
            return Err(Error::PublicInputsOnProver);
        }
        for instruction in instructions {
            if !instruction.allowed_on(role) {
                return Err(Error::SideMismatch {
                    role,
                    tag: instruction.tag(),
                });
            }
            instruction.check_caps()?;
        }
        if let Some(position) = instructions
            .iter()
            .position(|instruction| matches!(instruction, Instruction::Open))
            && position != 0
        {
            return Err(Error::OpenNotFirst { position });
        }
        for (position, instruction) in instructions.iter().enumerate() {
            let references: [usize; 2] = match instruction {
                Instruction::And { first, second } | Instruction::Or { first, second } => {
                    [*first, *second]
                }
                _ => continue,
            };
            for reference in references {
                let valid =
                    reference < position && CHECK_TAGS.contains(&instructions[reference].tag());
                if !valid {
                    return Err(Error::InvalidAndReference {
                        tag: instruction.tag(),
                        reference: reference as u64,
                    });
                }
            }
        }
        if role == ProgramRole::Verifier {
            let expected: [Vec<u8>; 3] =
                [public_input_id(0), public_input_id(1), public_input_id(2)];
            let mut absorbs = instructions
                .iter()
                .filter_map(|instruction| match instruction {
                    Instruction::Absorb { data_id } => Some(data_id.as_slice()),
                    _ => None,
                });
            for want in &expected {
                let Some(data_id) = absorbs.next() else {
                    return Err(Error::AbsorbPrefixMismatch);
                };
                if !public_inputs.is_empty() && data_id != want.as_slice() {
                    return Err(Error::AbsorbPrefixMismatch);
                }
            }
        }
        for instruction in instructions {
            let tag = instruction.tag();
            match instruction {
                Instruction::CheckCombinedSignature { key_id }
                | Instruction::CheckDetachedSignature { key_id } => {
                    let Some(position) = parse_public_id(key_id) else {
                        return Err(Error::KeyOperandNotPublicInput { tag });
                    };
                    check_public_range(tag, position, public_inputs)?;
                }
                Instruction::Absorb { data_id } | Instruction::Push { data_id } => {
                    if let Some(position) = parse_public_id(data_id) {
                        check_public_range(tag, position, public_inputs)?;
                    }
                }
                Instruction::CheckSignature { key_id, .. } => {
                    if let Some(position) = parse_public_id(key_id) {
                        check_public_range(tag, position, public_inputs)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The digest over the canonical wire bytes: blake3-256 by default and
    /// SHA2-256 under the `fips` feature.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        crate::descriptor::program_digest(&self.encode())
    }
}

/// Range check for an instruction's public-input reference: the reference
/// resolves from the container's public-input block, and a container with
/// no block and a position at or above the block's count reject.
///
/// # Errors
///
/// Returns [`Error::PublicInputWithoutBlock`] for a container with no
/// block and [`Error::PublicInputOutOfRange`] for a position at or above
/// the block's value count.
fn check_public_range(tag: u64, position: u64, public_inputs: &[Vec<u8>]) -> Result<(), Error> {
    if public_inputs.is_empty() {
        return Err(Error::PublicInputWithoutBlock { tag });
    }
    let count = public_inputs.len() as u64;
    if position >= count {
        return Err(Error::PublicInputOutOfRange {
            tag,
            position,
            count: public_inputs.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context_values() -> Vec<Vec<u8>> {
        vec![b"cryptid".to_vec(), b"2".to_vec(), b"0".to_vec()]
    }

    fn block_program() -> Program {
        Program::new_with_public_inputs(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: public_input_id(0),
                },
                Instruction::Absorb {
                    data_id: public_input_id(1),
                },
                Instruction::Absorb {
                    data_id: public_input_id(2),
                },
                Instruction::Challenge {
                    label: b"genesis".to_vec(),
                    out_len: 32,
                },
                Instruction::CheckFreshness,
                Instruction::CheckKey,
                Instruction::And {
                    first: 5,
                    second: 6,
                },
            ],
            context_values(),
        )
        .expect("the block program satisfies every rule")
    }

    fn error_of(build: impl FnOnce() -> Result<Program, Error>) -> Error {
        build().expect_err("each rule violation below rejects")
    }

    #[test]
    fn public_input_ids_carry_the_reserved_form() {
        assert_eq!(public_input_id(0), b"public:<0>".to_vec());
        assert_eq!(public_input_id(255), b"public:<255>".to_vec());
    }

    #[test]
    fn verifier_block_program_round_trips() {
        let program = block_program();
        assert_eq!(Program::decode(&program.encode()).expect("decode"), program);
        assert_eq!(program.public_inputs(), context_values().as_slice());
    }

    #[test]
    fn digest_covers_the_public_input_block() {
        let program = block_program();
        let other = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            program.instructions().to_vec(),
            vec![b"cryptid".to_vec(), b"3".to_vec(), b"0".to_vec()],
        )
        .expect("the alternative block program satisfies every rule");
        assert_ne!(program.digest(), other.digest());
        assert_ne!(program.encode(), other.encode());
        assert!(
            crate::descriptor::ProgramDescriptor::new(program.clone())
                .check()
                .is_ok()
        );
        let tampered = crate::descriptor::ProgramDescriptor {
            digest: [0u8; 32],
            program: program.clone(),
        };
        assert!(matches!(
            tampered
                .check()
                .expect_err("a tampered block digest rejects"),
            Error::DigestMismatch
        ));
        let error = Program::new(program.role(), program.instructions().to_vec())
            .expect_err("block references without a block reject");
        assert!(matches!(error, Error::PublicInputWithoutBlock { tag: 0 }));
    }

    #[test]
    fn prover_containers_reject_blocks_and_non_push_instructions() {
        let error = error_of(|| {
            Program::new_with_public_inputs(ProgramRole::Prover, Vec::new(), context_values())
        });
        assert!(matches!(error, Error::PublicInputsOnProver));
        let error = error_of(|| {
            Program::new(
                ProgramRole::Prover,
                vec![Instruction::Absorb {
                    data_id: b"statement".to_vec(),
                }],
            )
        });
        assert!(matches!(
            error,
            Error::SideMismatch {
                role: ProgramRole::Prover,
                tag: 0
            }
        ));
        let error = error_of(|| {
            Program::new(
                ProgramRole::Verifier,
                vec![Instruction::Push {
                    data_id: b"proofs/entry".to_vec(),
                }],
            )
        });
        assert!(matches!(
            error,
            Error::SideMismatch {
                role: ProgramRole::Verifier,
                tag: 10
            }
        ));
        // a prover container's trailing octets are never a block
        let prover = Program::new(
            ProgramRole::Prover,
            vec![Instruction::Push {
                data_id: b"proofs/entry".to_vec(),
            }],
        )
        .expect("push-only program");
        let mut block_octets = prover.encode();
        block_octets.extend_from_slice(&[1, 3, b'y']);
        assert!(matches!(
            Program::decode(&block_octets).expect_err("prover trailing octets reject"),
            Error::TrailingBytes
        ));
    }

    #[test]
    fn removed_and_unknown_tags_reject_the_container() {
        let mut bytes = Vec::new();
        wire::encode_varuint_into(&mut bytes, PROVER_PROGRAM_SIGIL);
        wire::encode_varuint_into(&mut bytes, ProgramRole::Prover.id());
        wire::encode_varuint_into(&mut bytes, 1u64);
        wire::encode_varuint_into(&mut bytes, 2u64);
        wire::encode_varbytes_into(&mut bytes, &[]);
        assert!(matches!(
            Program::decode(&bytes).expect_err("the removed tag 2 rejects"),
            Error::UnknownInstruction(2)
        ));
        let mut bytes = Vec::new();
        wire::encode_varuint_into(&mut bytes, PROVER_PROGRAM_SIGIL);
        wire::encode_varuint_into(&mut bytes, ProgramRole::Prover.id());
        wire::encode_varuint_into(&mut bytes, 1u64);
        wire::encode_varuint_into(&mut bytes, 99u64);
        wire::encode_varbytes_into(&mut bytes, &[]);
        assert!(matches!(
            Program::decode(&bytes).expect_err("an unknown tag rejects"),
            Error::UnknownInstruction(99)
        ));
    }

    #[test]
    fn the_prefix_rule_fails_closed() {
        let wrong_prefix = |first: Vec<u8>| {
            Program::new_with_public_inputs(
                ProgramRole::Verifier,
                vec![
                    Instruction::Open,
                    Instruction::Absorb { data_id: first },
                    Instruction::Absorb {
                        data_id: public_input_id(1),
                    },
                    Instruction::Absorb {
                        data_id: public_input_id(2),
                    },
                ],
                context_values(),
            )
            .expect_err("a non-prefix absorb list rejects")
        };
        assert!(matches!(
            wrong_prefix(b"protocol".to_vec()),
            Error::AbsorbPrefixMismatch
        ));
        assert!(matches!(
            wrong_prefix(public_input_id(1)),
            Error::AbsorbPrefixMismatch
        ));
        // a verifier program with no block still carries at least the
        // three context absorps
        let error = error_of(|| {
            Program::new(
                ProgramRole::Verifier,
                vec![Instruction::Open, Instruction::CheckFreshness],
            )
        });
        assert!(matches!(error, Error::AbsorbPrefixMismatch));
        // without a block the three absorps are the structural rule
        Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Absorb {
                    data_id: b"protocol".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"sponge-mode".to_vec(),
                },
            ],
        )
        .expect("the canonical-style program meets the rule");
    }

    #[test]
    fn public_input_references_reject_out_of_range_or_unbacked_ids() {
        let two_values = vec![b"cryptid".to_vec(), b"2".to_vec()];
        let error = error_of(|| {
            Program::new_with_public_inputs(
                ProgramRole::Verifier,
                vec![
                    Instruction::Absorb {
                        data_id: public_input_id(0),
                    },
                    Instruction::Absorb {
                        data_id: public_input_id(1),
                    },
                    Instruction::Absorb {
                        data_id: public_input_id(2),
                    },
                ],
                two_values.clone(),
            )
        });
        assert!(matches!(
            error,
            Error::PublicInputOutOfRange {
                position: 2,
                count: 2,
                ..
            }
        ));
        let error = error_of(|| {
            Program::new(
                ProgramRole::Verifier,
                vec![
                    Instruction::Absorb {
                        data_id: b"protocol".to_vec(),
                    },
                    Instruction::Absorb {
                        data_id: b"version".to_vec(),
                    },
                    Instruction::Absorb {
                        data_id: b"sponge-mode".to_vec(),
                    },
                    Instruction::Challenge {
                        label: b"genesis".to_vec(),
                        out_len: 32,
                    },
                    Instruction::CheckDetachedSignature {
                        key_id: public_input_id(0),
                    },
                ],
            )
        });
        assert!(matches!(error, Error::PublicInputWithoutBlock { tag: 16 }));
        let error = error_of(|| {
            Program::new_with_public_inputs(
                ProgramRole::Verifier,
                vec![
                    Instruction::Open,
                    Instruction::Absorb {
                        data_id: public_input_id(0),
                    },
                    Instruction::Absorb {
                        data_id: public_input_id(1),
                    },
                    Instruction::Absorb {
                        data_id: public_input_id(2),
                    },
                    Instruction::Challenge {
                        label: b"genesis".to_vec(),
                        out_len: 32,
                    },
                    Instruction::CheckCombinedSignature {
                        key_id: b"keys/primary".to_vec(),
                    },
                ],
                context_values(),
            )
        });
        assert!(matches!(error, Error::KeyOperandNotPublicInput { tag: 15 }));
        // a prover push of a public-form id faces the same reservation
        let error = error_of(|| {
            Program::new(
                ProgramRole::Prover,
                vec![Instruction::Push {
                    data_id: public_input_id(0),
                }],
            )
        });
        assert!(matches!(error, Error::PublicInputWithoutBlock { tag: 10 }));
    }

    #[test]
    fn verdict_references_stay_backward_and_check_only() {
        let instructions = |tail: Vec<Instruction>| {
            let mut steps = vec![
                Instruction::Absorb {
                    data_id: b"protocol".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"sponge-mode".to_vec(),
                },
                Instruction::CheckFreshness,
                Instruction::CheckKey,
            ];
            steps.extend(tail);
            Program::new(ProgramRole::Verifier, steps)
        };
        for verdict_tag in [11u64, 17] {
            let forward = error_of(|| {
                instructions(vec![match verdict_tag {
                    11 => Instruction::And {
                        first: 6,
                        second: 3,
                    },
                    _ => Instruction::Or {
                        first: 6,
                        second: 3,
                    },
                }])
            });
            assert!(matches!(
                forward,
                Error::InvalidAndReference {
                    tag: 11 | 17,
                    reference: 6
                }
            ));
        }
        let self_reference = error_of(|| {
            instructions(vec![Instruction::And {
                first: 5,
                second: 5,
            }])
        });
        assert!(matches!(
            self_reference,
            Error::InvalidAndReference {
                tag: 11,
                reference: 5
            }
        ));
        let self_reference = error_of(|| {
            instructions(vec![Instruction::Or {
                first: 5,
                second: 5,
            }])
        });
        assert!(matches!(
            self_reference,
            Error::InvalidAndReference {
                tag: 17,
                reference: 5
            }
        ));
        let not_a_check = error_of(|| {
            instructions(vec![Instruction::And {
                first: 0,
                second: 3,
            }])
        });
        assert!(matches!(
            not_a_check,
            Error::InvalidAndReference {
                tag: 11,
                reference: 0
            }
        ));
        let not_a_check = error_of(|| {
            instructions(vec![Instruction::Or {
                first: 2,
                second: 4,
            }])
        });
        assert!(matches!(
            not_a_check,
            Error::InvalidAndReference {
                tag: 17,
                reference: 2
            }
        ));
        instructions(vec![Instruction::And {
            first: 3,
            second: 4,
        }])
        .expect("a backward reference onto two checks composes");
        instructions(vec![Instruction::Or {
            first: 3,
            second: 4,
        }])
        .expect("an `or` verdict composes over two backward checks");
    }

    #[test]
    fn open_is_the_first_instruction_when_carried() {
        let error = error_of(|| {
            Program::new(
                ProgramRole::Verifier,
                vec![
                    Instruction::Absorb {
                        data_id: b"protocol".to_vec(),
                    },
                    Instruction::Open,
                ],
            )
        });
        assert!(matches!(error, Error::OpenNotFirst { position: 1 }));
    }

    #[test]
    fn the_block_cap_rejects() {
        let values: Vec<Vec<u8>> = (0..=MAX_PUBLIC_INPUTS)
            .map(|position| vec![b'v'; position % 13 + 1])
            .collect();
        let error = error_of(|| {
            Program::new_with_public_inputs(ProgramRole::Verifier, vec![Instruction::Open], values)
        });
        assert!(matches!(
            error,
            Error::TooManyPublicInputs {
                count: 257,
                max: 256
            }
        ));
    }
}
