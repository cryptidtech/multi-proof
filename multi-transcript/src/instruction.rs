// SPDX-License-Identifier: Apache-2.0

//! The instruction set of the program container.
//!
//! One instruction is one tag followed by one varbytes argument blob: the
//! tag names the instruction, and the blob frames the argument fields the
//! instruction table states. An instruction with no argument fields carries
//! the empty blob. The tags of this version are the fixed values 0 through
//! 9 and the defined value 10; every other tag is unknown and rejects at
//! decode, and so does every octet beyond the stated argument fields.

use crate::error::Error;
use crate::program::{MAX_CHALLENGE_LEN, MAX_ID_LEN, MAX_LABEL_LEN, ProgramRole};
use crate::wire;

/// One instruction of a program container: one tag and its argument fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Instruction {
    /// Absorb the value the executor resolves for the data id, under the id
    /// as its label. Both sides carry it.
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
    /// Seal the prover run state for handoff; no argument fields.
    Seal,
    /// Open the sealed run state a prover run sealed under the seal id.
    /// Verifier side.
    Open {
        /// the seal id of the sealed run state to open
        seal_id: Vec<u8>,
    },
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
    /// Verify the evidence of one declared slot of the multi-check
    /// declaration. Verifier side.
    CheckEvidence {
        /// the slot id of the declared slot
        slot_id: Vec<u8>,
    },
    /// Dispatch the family proof verification over the material ids.
    /// Verifier side.
    VerifyFamily {
        /// the proof family id the verification dispatches on
        family_id: u64,
        /// the identifiers of the key material the verification consumes
        material_ids: Vec<u8>,
    },
    /// Deposit a resolved or container-carried value into the run state a
    /// later stage consumes. Prover side.
    Push {
        /// the opaque identifier of the deposited value
        data_id: Vec<u8>,
    },
}

impl Instruction {
    /// The tag of the instruction: the fixed values 0 through 9 and the
    /// defined value 10.
    #[must_use]
    pub const fn tag(&self) -> u64 {
        match self {
            Self::Absorb { .. } => 0,
            Self::Challenge { .. } => 1,
            Self::Seal => 2,
            Self::Open { .. } => 3,
            Self::CheckFreshness => 4,
            Self::CheckPath => 5,
            Self::CheckKey => 6,
            Self::CheckSignature { .. } => 7,
            Self::CheckEvidence { .. } => 8,
            Self::VerifyFamily { .. } => 9,
            Self::Push { .. } => 10,
        }
    }

    /// Whether the instruction belongs to the instruction set of the
    /// program side. `absorb` is the one instruction both sides carry.
    #[must_use]
    pub const fn allowed_on(&self, role: ProgramRole) -> bool {
        match self.tag() {
            0 => true,
            2 | 10 => matches!(role, ProgramRole::Prover),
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
            Self::Open { seal_id } | Self::Push { data_id: seal_id } => {
                cap_id(seal_id.len())?;
            }
            Self::Absorb { data_id } | Self::CheckEvidence { slot_id: data_id } => {
                cap_id(data_id.len())?;
            }
            Self::Seal
            | Self::CheckFreshness
            | Self::CheckPath
            | Self::CheckKey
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
            Self::Open { seal_id } => {
                wire::encode_varbytes_into(&mut args, seal_id);
            }
            Self::CheckSignature { key_id, label } => {
                wire::encode_varbytes_into(&mut args, key_id);
                wire::encode_varbytes_into(&mut args, label);
            }
            Self::CheckEvidence { slot_id } => {
                wire::encode_varbytes_into(&mut args, slot_id);
            }
            Self::VerifyFamily {
                family_id,
                material_ids,
            } => {
                wire::encode_varuint_into(&mut args, *family_id);
                wire::encode_varbytes_into(&mut args, material_ids);
            }
            Self::Seal | Self::CheckFreshness | Self::CheckPath | Self::CheckKey => {}
        }
        args
    }

    /// Decode one instruction from its tag and its argument blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInstruction`] for a tag outside the defined
    /// set, the cap errors of the argument fields, and
    /// [`Error::MalformedArguments`] when the blob does not carry exactly
    /// the fields the instruction table states.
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
            2 => (Self::Seal, args),
            3 => {
                let (seal_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(seal_id.len())?;
                (
                    Self::Open {
                        seal_id: seal_id.to_vec(),
                    },
                    rest,
                )
            }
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
            8 => {
                let (slot_id, rest) = wire::decode_varbytes(args).map_err(|e| e.malformed(tag))?;
                cap_id(slot_id.len())?;
                (
                    Self::CheckEvidence {
                        slot_id: slot_id.to_vec(),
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
            _ => return Err(Error::UnknownInstruction(tag)),
        };
        if !rest.is_empty() {
            return Err(Error::MalformedArguments { tag });
        }
        Ok(instruction)
    }
}

/// The identifier cap of the data ids, seal ids, slot ids, and key ids.
const fn cap_id(len: usize) -> Result<(), Error> {
    if len > MAX_ID_LEN {
        return Err(Error::IdTooLarge {
            len,
            max: MAX_ID_LEN,
        });
    }
    Ok(())
}

/// The label cap of the instruction labels.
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
