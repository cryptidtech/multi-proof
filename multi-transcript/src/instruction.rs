// SPDX-License-Identifier: Apache-2.0

//! The instruction set of the program container.
//!
//! One instruction is one tag followed by one varbytes argument blob: the
//! tag names the instruction, and the blob frames the argument fields the
//! instruction table states. An instruction with no argument fields carries
//! the empty blob. This version defines the tags 0, 1, and 3 through 17
//! apart from the removed tag 8; the tags 2 and 8 are removed, and every
//! unknown, reserved, and removed tag rejects at decode, and so does every
//! octet beyond the stated argument fields.
//! The prover side carries `push` only; every other defined instruction is
//! verifier side, and `absorb` is verifier only.

use crate::error::Error;
use crate::program::{MAX_CHALLENGE_LEN, MAX_ID_LEN, MAX_LABEL_LEN, ProgramRole};
use crate::wire;

/// One instruction of a program container: one tag and its argument fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Instruction {
    /// Absorb the value the executor resolves for the data id, under the id
    /// as its label. Verifier side; the producer builder traces the same
    /// absorb list against the producing context.
    Absorb {
        /// the opaque identifier the executor resolves
        data_id: Vec<u8>,
    },
    /// Re-absorb the label framing, squeeze the out-length of challenge,
    /// and record the squeeze under the label. Verifier side.
    Challenge {
        /// the label the squeeze records under
        label: Vec<u8>,
        /// the number of challenge octets to squeeze
        out_len: usize,
    },
    /// Open the deposit table the paired prover run deposited; no argument
    /// fields. Verifier side, and its first instruction. An open that
    /// finds no deposit table, or a malformed one, fails closed.
    Open,
    /// Check the statement's freshness against the position-derived
    /// digest; no argument fields. Verifier side.
    CheckFreshness,
    /// Bind the statement to the key path; no argument fields. Verifier
    /// side.
    CheckPath,
    /// Bind the statement to the published key; no argument fields.
    /// Verifier side.
    CheckKey,
    /// Verify the recorded challenge of the label under the resolved key.
    /// Verifier side.
    CheckSignature {
        /// the identifier of the key the check resolves
        key_id: Vec<u8>,
        /// the label of the recorded challenge to verify
        label: Vec<u8>,
    },
    /// Dispatch the family proof verification over the material ids.
    /// Verifier side.
    VerifyFamily {
        /// the proof family id the verification dispatches on
        family_id: u64,
        /// the identifiers of the key material the verification consumes
        material_ids: Vec<u8>,
    },
    /// Deposit a resolved or container-carried value into the deposit
    /// table a later stage consumes. Prover side, and the prover side's
    /// only instruction.
    Push {
        /// the opaque identifier of the deposited value
        data_id: Vec<u8>,
    },
    /// The verdict connective of the zoo checks: the instruction succeeds
    /// only when both referenced checks succeeded in this run. Verifier
    /// side.
    And {
        /// the zero-based position of one referenced check instruction
        first: usize,
        /// the zero-based position of the other referenced check
        second: usize,
    },
    /// The verdict connective of the zoo checks: the instruction succeeds
    /// when either referenced check succeeded in this run. Verifier
    /// side.
    Or {
        /// the zero-based position of one referenced check instruction
        first: usize,
        /// the zero-based position of the other referenced check
        second: usize,
    },
    /// Push the value bound to the key-value path of the run context into
    /// the run's data. Verifier side.
    PushData {
        /// the key-value path whose bound value the run pushes
        path: Vec<u8>,
    },
    /// Push the proof payload the path resolves, bound to the expected
    /// type it names; a payload that does not carry the expected type
    /// fails the instruction closed. Verifier side.
    PushProof {
        /// the key-value path whose proof payload the run resolves
        path: Vec<u8>,
        /// the expected type the payload must carry
        expected_type: Vec<u8>,
    },
    /// Push the VLAD's own combined signature: the container-internal
    /// identity commit the executing container's own bytes bind. No
    /// argument fields. Verifier side.
    PushVladSignature,
    /// Verify the pushed combined signature under the key the key id
    /// resolves to: its embedded message is non-empty and equals the
    /// executing container's canonical verifier-container bytes. The key
    /// id is a public-input id. Verifier side.
    CheckCombinedSignature {
        /// the public-input id of the key the check verifies under
        key_id: Vec<u8>,
    },
    /// Verify the pushed detached signature under the key the key id
    /// resolves to: its embedded message is empty, and the expected
    /// message is the run's own re-derived squeeze. The key id is a
    /// public-input id. Verifier side.
    CheckDetachedSignature {
        /// the public-input id of the key the check verifies under
        key_id: Vec<u8>,
    },
}

impl Instruction {
    /// The tag of the instruction: the defined values 0, 1, and 3 through
    /// 17 of this version apart from the removed tag 8.
    #[must_use]
    pub const fn tag(&self) -> u64 {
        match self {
            Self::Absorb { .. } => 0,
            Self::Challenge { .. } => 1,
            Self::Open => 3,
            Self::CheckFreshness => 4,
            Self::CheckPath => 5,
            Self::CheckKey => 6,
            Self::CheckSignature { .. } => 7,
            Self::VerifyFamily { .. } => 9,
            Self::Push { .. } => 10,
            Self::And { .. } => 11,
            Self::Or { .. } => 17,
            Self::PushData { .. } => 12,
            Self::PushProof { .. } => 13,
            Self::PushVladSignature => 14,
            Self::CheckCombinedSignature { .. } => 15,
            Self::CheckDetachedSignature { .. } => 16,
        }
    }

    /// Whether the instruction belongs to the instruction set of the
    /// program side. The prover side carries `push` only.
    #[must_use]
    pub const fn allowed_on(&self, role: ProgramRole) -> bool {
        match self.tag() {
            10 => matches!(role, ProgramRole::Prover),
            _ => matches!(role, ProgramRole::Verifier),
        }
    }

    /// Validate the argument caps of the instruction.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IdTooLarge`], [`Error::LabelTooLarge`], and
    /// [`Error::ChallengeTooLarge`] for every argument field above its cap.
    pub fn check_caps(&self) -> Result<(), Error> {
        match self {
            Self::Challenge { label, out_len } => {
                cap_label(label.len())?;
                cap_challenge(*out_len)?;
            }
            Self::CheckSignature { key_id, label } => {
                cap_id(key_id.len())?;
                cap_label(label.len())?;
            }
            Self::PushData { path } => cap_id(path.len())?,
            Self::PushProof {
                path,
                expected_type,
            } => {
                cap_id(path.len())?;
                cap_label(expected_type.len())?;
            }
            Self::CheckCombinedSignature { key_id } | Self::CheckDetachedSignature { key_id } => {
                cap_id(key_id.len())?;
            }
            Self::Absorb { data_id } | Self::Push { data_id } => {
                cap_id(data_id.len())?;
            }
            Self::Open
            | Self::CheckFreshness
            | Self::CheckPath
            | Self::CheckKey
            | Self::PushVladSignature
            | Self::And { .. }
            | Self::Or { .. }
            | Self::VerifyFamily { .. } => {}
        }
        Ok(())
    }

    /// The varbytes argument blob of the instruction: the argument fields
    /// of the instruction table, framed in the order the table states.
    #[must_use]
    pub fn encode_args(&self) -> Vec<u8> {
        let mut args = Vec::new();
        match self {
            Self::Absorb { data_id } | Self::Push { data_id } => {
                wire::encode_varbytes_into(&mut args, data_id);
            }
            Self::Challenge { label, out_len } => {
                wire::encode_varbytes_into(&mut args, label);
                wire::encode_varuint_into(&mut args, *out_len);
            }
            Self::CheckSignature { key_id, label } => {
                wire::encode_varbytes_into(&mut args, key_id);
                wire::encode_varbytes_into(&mut args, label);
            }
            Self::VerifyFamily {
                family_id,
                material_ids,
            } => {
                wire::encode_varuint_into(&mut args, *family_id);
                wire::encode_varbytes_into(&mut args, material_ids);
            }
            Self::And { first, second } | Self::Or { first, second } => {
                wire::encode_varuint_into(&mut args, *first);
                wire::encode_varuint_into(&mut args, *second);
            }
            Self::PushData { path } | Self::CheckCombinedSignature { key_id: path } => {
                wire::encode_varbytes_into(&mut args, path);
            }
            Self::PushProof {
                path,
                expected_type,
            } => {
                wire::encode_varbytes_into(&mut args, path);
                wire::encode_varbytes_into(&mut args, expected_type);
            }
            Self::CheckDetachedSignature { key_id } => {
                wire::encode_varbytes_into(&mut args, key_id);
            }
            Self::Open
            | Self::CheckFreshness
            | Self::CheckPath
            | Self::CheckKey
            | Self::PushVladSignature => {}
        }
        args
    }

    /// Decode one instruction from its tag and its argument blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInstruction`] for a tag outside the defined
    /// set — the removed tags 2 and 8 included — the cap errors of the
    /// argument fields, and [`Error::MalformedArguments`] when the blob
    /// does not carry exactly the fields the instruction table states.
    pub(crate) fn decode(tag: u64, args: &[u8]) -> Result<Self, Error> {
        let (instruction, rest): (Self, &[u8]) = match tag {
            0 => {
                let (data_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(data_id.len())?;
                (
                    Self::Absorb {
                        data_id: data_id.to_vec(),
                    },
                    rest,
                )
            }
            1 => {
                let (label, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_label(label.len())?;
                let (out_len, rest) = wire::decode_varusize(rest).map_err(|e| e.malformed(tag))?;
                cap_challenge(out_len)?;
                (
                    Self::Challenge {
                        label: label.to_vec(),
                        out_len,
                    },
                    rest,
                )
            }
            3 => (Self::Open, args),
            4 => (Self::CheckFreshness, args),
            5 => (Self::CheckPath, args),
            6 => (Self::CheckKey, args),
            7 => {
                let (key_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(key_id.len())?;
                let (label, rest) = wire::decode_varbytes(rest).map_err(|e| e.malformed(tag))?;
                cap_label(label.len())?;
                (
                    Self::CheckSignature {
                        key_id: key_id.to_vec(),
                        label: label.to_vec(),
                    },
                    rest,
                )
            }
            9 => {
                let (family_id, rest) = wire::decode_varu64(args).map_err(|e| e.malformed(tag))?;
                let (material_ids, rest) =
                    wire::decode_varbytes(rest).map_err(|e| e.malformed(tag))?;
                (
                    Self::VerifyFamily {
                        family_id,
                        material_ids: material_ids.to_vec(),
                    },
                    rest,
                )
            }
            10 => {
                let (data_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(data_id.len())?;
                (
                    Self::Push {
                        data_id: data_id.to_vec(),
                    },
                    rest,
                )
            }
            11 => {
                let (first, rest) = wire::decode_varusize(args).map_err(|e| e.malformed(tag))?;
                let (second, rest) = wire::decode_varusize(rest).map_err(|e| e.malformed(tag))?;
                (Self::And { first, second }, rest)
            }
            17 => {
                let (first, rest) = wire::decode_varusize(args).map_err(|e| e.malformed(tag))?;
                let (second, rest) = wire::decode_varusize(rest).map_err(|e| e.malformed(tag))?;
                (Self::Or { first, second }, rest)
            }
            12 => {
                let (path, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(path.len())?;
                (
                    Self::PushData {
                        path: path.to_vec(),
                    },
                    rest,
                )
            }
            13 => {
                let (path, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(path.len())?;
                let (expected_type, rest) =
                    wire::decode_varbytes(rest).map_err(|e| e.malformed(tag))?;
                cap_label(expected_type.len())?;
                (
                    Self::PushProof {
                        path: path.to_vec(),
                        expected_type: expected_type.to_vec(),
                    },
                    rest,
                )
            }
            14 => (Self::PushVladSignature, args),
            15 => {
                let (key_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(key_id.len())?;
                (
                    Self::CheckCombinedSignature {
                        key_id: key_id.to_vec(),
                    },
                    rest,
                )
            }
            16 => {
                let (key_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(key_id.len())?;
                (
                    Self::CheckDetachedSignature {
                        key_id: key_id.to_vec(),
                    },
                    rest,
                )
            }
            _ => return Err(Error::UnknownInstruction(tag)),
        };
        if !rest.is_empty() {
            return Err(Error::MalformedArguments { tag });
        }
        Ok(instruction)
    }
}

/// The identifier cap of the data ids, key ids, and paths.
const fn cap_id(len: usize) -> Result<(), Error> {
    if len > MAX_ID_LEN {
        return Err(Error::IdTooLarge {
            len,
            max: MAX_ID_LEN,
        });
    }
    Ok(())
}

/// The label cap of the instruction labels and expected types.
const fn cap_label(len: usize) -> Result<(), Error> {
    if len > MAX_LABEL_LEN {
        return Err(Error::LabelTooLarge {
            len,
            max: MAX_LABEL_LEN,
        });
    }
    Ok(())
}

/// The squeeze cap of the challenge out-lengths.
const fn cap_challenge(len: usize) -> Result<(), Error> {
    if len > MAX_CHALLENGE_LEN {
        return Err(Error::ChallengeTooLarge {
            len,
            max: MAX_CHALLENGE_LEN,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_ok(tag: u64, args: &[u8]) -> Instruction {
        Instruction::decode(tag, args).expect("framed arguments decode")
    }

    fn expected_type(len: usize) -> Vec<u8> {
        vec![b't'; len]
    }

    #[test]
    fn every_defined_tag_round_trips_through_its_arguments() {
        let instructions = vec![
            Instruction::Absorb {
                data_id: b"protocol".to_vec(),
            },
            Instruction::Challenge {
                label: b"sign-message".to_vec(),
                out_len: 32,
            },
            Instruction::Open,
            Instruction::CheckFreshness,
            Instruction::CheckPath,
            Instruction::CheckKey,
            Instruction::CheckSignature {
                key_id: b"keys/primary".to_vec(),
                label: b"sign-message".to_vec(),
            },
            Instruction::And {
                first: 4,
                second: 6,
            },
            Instruction::Or {
                first: 4,
                second: 6,
            },
            Instruction::VerifyFamily {
                family_id: 7,
                material_ids: b"material".to_vec(),
            },
            Instruction::Push {
                data_id: b"proofs/entry".to_vec(),
            },
            Instruction::PushData {
                path: b"/entry/vlad".to_vec(),
            },
            Instruction::PushProof {
                path: b"/proofs/entry".to_vec(),
                expected_type: b"multisig".to_vec(),
            },
            Instruction::PushVladSignature,
            Instruction::CheckCombinedSignature {
                key_id: b"public:<0>".to_vec(),
            },
            Instruction::CheckDetachedSignature {
                key_id: b"public:<0>".to_vec(),
            },
        ];
        let tags: [u64; 16] = [0, 1, 3, 4, 5, 6, 7, 11, 17, 9, 10, 12, 13, 14, 15, 16];
        for (instruction, want) in instructions.iter().zip(tags) {
            assert_eq!(instruction.tag(), want);
            assert!(instruction.check_caps().is_ok());
            let args = instruction.encode_args();
            assert_eq!(
                decode_ok(want, &args),
                *instruction,
                "tag {want} must round-trip its argument blob"
            );
        }
    }

    #[test]
    fn removed_and_unknown_tags_reject() {
        for tag in [2u64, 8, 18, 255] {
            let error = Instruction::decode(tag, &[]).expect_err("undefined tags reject");
            assert!(matches!(error, Error::UnknownInstruction(rejected) if rejected == tag));
        }
    }

    #[test]
    fn argument_framing_rejects_trailing_octets() {
        let mut args = Instruction::Open.encode_args();
        args.push(0);
        let error = Instruction::decode(3, &args).expect_err("octets beyond the fields reject");
        assert!(matches!(error, Error::MalformedArguments { tag: 3 }));
    }

    #[test]
    fn zoo_argument_caps_reject() {
        let long_path = vec![b'p'; MAX_ID_LEN + 1];
        let error = Instruction::PushData {
            path: long_path.clone(),
        }
        .check_caps()
        .expect_err("a path above the identifier cap rejects");
        assert!(matches!(error, Error::IdTooLarge { .. }));
        let error = Instruction::PushProof {
            path: b"/entry".to_vec(),
            expected_type: expected_type(MAX_LABEL_LEN + 1),
        }
        .check_caps()
        .expect_err("an expected type above the label cap rejects");
        assert!(matches!(error, Error::LabelTooLarge { .. }));
        let error = Instruction::CheckCombinedSignature { key_id: long_path }
            .check_caps()
            .expect_err("a key id above the identifier cap rejects");
        assert!(matches!(error, Error::IdTooLarge { .. }));
    }
}
