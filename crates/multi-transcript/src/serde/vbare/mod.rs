// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of the transcript: the versioned BARE
//! schema of the shared instruction table, one union member per
//! instruction.
//!
//! Present only with the `vbare` feature. The schema source lives in the
//! crate's `schemas/vbare/transcript` directory, which the build script
//! compiles into the `generated` module of `OUT_DIR`. One sealed
//! message is the schema version as a little-endian `u16` of two bytes,
//! and then the BARE body. The [`Versioned`](::vbare::Versioned) envelope of
//! [`TranscriptVersioned`](crate::serde::vbare::TranscriptVersioned) gives
//! the framing, so a consumer opens its own
//! sealed inputs through that envelope, and converts the body under its
//! role. The envelope rejects a truncated input, trailing bytes, a
//! varuint that is not in its shortest form, a varuint above 64 bits, and
//! an unsupported version, so one sealed byte string carries one value.
//!
//! The conversion to the wire type is total: every instruction of the
//! full table names one union member. The conversion from the wire type
//! applies each rule of the multiformats decoder through
//! [`Transcript::from_table`](crate::Transcript::from_table): the
//! instruction cap, the operand rules of `push` and the threshold
//! instructions, the role rules and the static stack-shape check, the
//! proof-value limit, and the conversion through the instruction set.
//!
//! The VBARE form carries no container sigil frame and no container
//! version, so the bytes of the two forms differ.

/// The schema modules the build script writes into `OUT_DIR`, one module
/// per schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents and clippy flags parts of it,
/// so the allow list is scoped to it.
#[allow(missing_docs, unsafe_code, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `transcript` folder: the Multiproof
/// transcript
pub use generated::transcript_v1;

/// The versioned envelopes, one per top-level schema type
pub mod versioned;
pub use versioned::TranscriptVersioned;

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on [`TranscriptVersioned`] come from it
pub use ::vbare::Versioned;

/// The error of the sealed VBARE form
pub mod error;
pub use error::Error;

/// The schema version of the sealed form: the `v1.bare` schema of the
/// `transcript` folder
///
/// [`Transcript::seal`](crate::Transcript::seal) writes this version behind
/// the two-byte header.
pub const SCHEMA_VERSION: u16 = TranscriptVersioned::LATEST;

/// The wire instruction of one instruction of the full table.
fn wire_instruction(instruction: crate::Instruction) -> transcript_v1::Instruction {
    match instruction {
        crate::Instruction::Push(index) => transcript_v1::Instruction::Push(transcript_v1::Push {
            index: u64::from(index.get()),
        }),
        crate::Instruction::Pop => transcript_v1::Instruction::Pop,
        crate::Instruction::Dup => transcript_v1::Instruction::Dup,
        crate::Instruction::Over => transcript_v1::Instruction::Over,
        crate::Instruction::Swap => transcript_v1::Instruction::Swap,
        crate::Instruction::Absorb => transcript_v1::Instruction::Absorb,
        crate::Instruction::Squeeze => transcript_v1::Instruction::Squeeze,
        crate::Instruction::Hash => transcript_v1::Instruction::Hash,
        crate::Instruction::Sign => transcript_v1::Instruction::Sign,
        crate::Instruction::Encapsulate => transcript_v1::Instruction::Encapsulate,
        crate::Instruction::CheckDecapsulate => transcript_v1::Instruction::CheckDecapsulate,
        crate::Instruction::CheckDecapsulateVerify => {
            transcript_v1::Instruction::CheckDecapsulateVerify
        }
        crate::Instruction::CheckCombinedSignature => {
            transcript_v1::Instruction::CheckCombinedSignature
        }
        crate::Instruction::CheckCombinedSignatureVerify => {
            transcript_v1::Instruction::CheckCombinedSignatureVerify
        }
        crate::Instruction::CheckDetachedSignature => {
            transcript_v1::Instruction::CheckDetachedSignature
        }
        crate::Instruction::CheckDetachedSignatureVerify => {
            transcript_v1::Instruction::CheckDetachedSignatureVerify
        }
        crate::Instruction::CheckPreimage => transcript_v1::Instruction::CheckPreimage,
        crate::Instruction::CheckPreimageVerify => transcript_v1::Instruction::CheckPreimageVerify,
        crate::Instruction::CheckMpcith => transcript_v1::Instruction::CheckMpcith,
        crate::Instruction::CheckMpcithVerify => transcript_v1::Instruction::CheckMpcithVerify,
        crate::Instruction::CheckEqVerify => transcript_v1::Instruction::CheckEqVerify,
        crate::Instruction::CheckNeVerify => transcript_v1::Instruction::CheckNeVerify,
        crate::Instruction::CheckRangeVerify => transcript_v1::Instruction::CheckRangeVerify,
        crate::Instruction::CheckPrefixVerify => transcript_v1::Instruction::CheckPrefixVerify,
        crate::Instruction::CheckInSetVerify => transcript_v1::Instruction::CheckInSetVerify,
        crate::Instruction::CheckMemberVerify => transcript_v1::Instruction::CheckMemberVerify,
        crate::Instruction::CheckThreshold(minimum, signers) => {
            transcript_v1::Instruction::CheckThreshold(transcript_v1::CheckThreshold {
                minimum: u64::from(minimum.get()),
                signers: u64::from(signers.get()),
            })
        }
        crate::Instruction::CheckThresholdVerify(minimum, signers) => {
            transcript_v1::Instruction::CheckThresholdVerify(transcript_v1::CheckThresholdVerify {
                minimum: u64::from(minimum.get()),
                signers: u64::from(signers.get()),
            })
        }
        crate::Instruction::CheckGroupThresholdVerify => {
            transcript_v1::Instruction::CheckGroupThresholdVerify
        }
        crate::Instruction::ProvePossession => transcript_v1::Instruction::ProvePossession,
        crate::Instruction::CheckPossessionVerify => {
            transcript_v1::Instruction::CheckPossessionVerify
        }
    }
}

/// The instruction of the full table of one wire instruction.
///
/// # Errors
///
/// Returns [`crate::Error::ValueIndexTooLarge`] for a `push` operand
/// outside the index type, and [`crate::Error::InvalidThreshold`] for an
/// operand pair outside the threshold operand rule. No other wire
/// instruction rejects.
fn table_instruction(
    wire: &transcript_v1::Instruction,
) -> Result<crate::Instruction, crate::Error> {
    match wire {
        transcript_v1::Instruction::Push(push) => {
            let index = u32::try_from(push.index)
                .map_err(|_| crate::Error::ValueIndexTooLarge { index: push.index })?;
            Ok(crate::Instruction::Push(crate::ValueIndex::new(index)))
        }
        transcript_v1::Instruction::Pop => Ok(crate::Instruction::Pop),
        transcript_v1::Instruction::Dup => Ok(crate::Instruction::Dup),
        transcript_v1::Instruction::Over => Ok(crate::Instruction::Over),
        transcript_v1::Instruction::Swap => Ok(crate::Instruction::Swap),
        transcript_v1::Instruction::Absorb => Ok(crate::Instruction::Absorb),
        transcript_v1::Instruction::Squeeze => Ok(crate::Instruction::Squeeze),
        transcript_v1::Instruction::Hash => Ok(crate::Instruction::Hash),
        transcript_v1::Instruction::Sign => Ok(crate::Instruction::Sign),
        transcript_v1::Instruction::Encapsulate => Ok(crate::Instruction::Encapsulate),
        transcript_v1::Instruction::CheckDecapsulate => Ok(crate::Instruction::CheckDecapsulate),
        transcript_v1::Instruction::CheckDecapsulateVerify => {
            Ok(crate::Instruction::CheckDecapsulateVerify)
        }
        transcript_v1::Instruction::CheckCombinedSignature => {
            Ok(crate::Instruction::CheckCombinedSignature)
        }
        transcript_v1::Instruction::CheckCombinedSignatureVerify => {
            Ok(crate::Instruction::CheckCombinedSignatureVerify)
        }
        transcript_v1::Instruction::CheckDetachedSignature => {
            Ok(crate::Instruction::CheckDetachedSignature)
        }
        transcript_v1::Instruction::CheckDetachedSignatureVerify => {
            Ok(crate::Instruction::CheckDetachedSignatureVerify)
        }
        transcript_v1::Instruction::CheckPreimage => Ok(crate::Instruction::CheckPreimage),
        transcript_v1::Instruction::CheckPreimageVerify => {
            Ok(crate::Instruction::CheckPreimageVerify)
        }
        transcript_v1::Instruction::CheckMpcith => Ok(crate::Instruction::CheckMpcith),
        transcript_v1::Instruction::CheckMpcithVerify => Ok(crate::Instruction::CheckMpcithVerify),
        transcript_v1::Instruction::CheckEqVerify => Ok(crate::Instruction::CheckEqVerify),
        transcript_v1::Instruction::CheckNeVerify => Ok(crate::Instruction::CheckNeVerify),
        transcript_v1::Instruction::CheckRangeVerify => Ok(crate::Instruction::CheckRangeVerify),
        transcript_v1::Instruction::CheckPrefixVerify => Ok(crate::Instruction::CheckPrefixVerify),
        transcript_v1::Instruction::CheckInSetVerify => Ok(crate::Instruction::CheckInSetVerify),
        transcript_v1::Instruction::CheckMemberVerify => Ok(crate::Instruction::CheckMemberVerify),
        transcript_v1::Instruction::CheckThreshold(pair) => {
            let (minimum, signers) = crate::ThresholdMinimum::pair(pair.minimum, pair.signers)?;
            Ok(crate::Instruction::CheckThreshold(minimum, signers))
        }
        transcript_v1::Instruction::CheckThresholdVerify(pair) => {
            let (minimum, signers) = crate::ThresholdMinimum::pair(pair.minimum, pair.signers)?;
            Ok(crate::Instruction::CheckThresholdVerify(minimum, signers))
        }
        transcript_v1::Instruction::CheckGroupThresholdVerify => {
            Ok(crate::Instruction::CheckGroupThresholdVerify)
        }
        transcript_v1::Instruction::ProvePossession => Ok(crate::Instruction::ProvePossession),
        transcript_v1::Instruction::CheckPossessionVerify => {
            Ok(crate::Instruction::CheckPossessionVerify)
        }
    }
}

impl<S: crate::InstructionSet> From<&crate::Transcript<S>> for transcript_v1::Transcript {
    fn from(transcript: &crate::Transcript<S>) -> Self {
        let instructions = transcript
            .instructions()
            .iter()
            .map(|stored| wire_instruction(stored.to_instruction()))
            .collect();
        transcript_v1::Transcript { instructions }
    }
}

impl<S: crate::InstructionSet> TryFrom<(transcript_v1::Transcript, crate::role::TranscriptRole)>
    for crate::Transcript<S>
{
    type Error = crate::Error;

    fn try_from(
        (wire, role): (transcript_v1::Transcript, crate::role::TranscriptRole),
    ) -> Result<Self, crate::Error> {
        Self::try_from((wire, role, 1))
    }
}

impl<S: crate::InstructionSet>
    TryFrom<(
        transcript_v1::Transcript,
        crate::role::TranscriptRole,
        usize,
    )> for crate::Transcript<S>
{
    type Error = crate::Error;

    /// Convert the wire instruction list of one VBARE message, under one
    /// role, with the maximum final depth of a prover run. The proof
    /// value limit is a property of the prover rule; for a verifier role
    /// transcript the limit changes nothing.
    ///
    /// The conversion applies the same rules as the multiformats decoder,
    /// through [`Transcript::from_table`](crate::Transcript::from_table).
    ///
    /// # Errors
    ///
    /// Returns the operand rejections of `table_instruction` and every
    /// rejection of [`Transcript::from_table`](crate::Transcript::from_table).
    fn try_from(
        (wire, role, max_proof_values): (
            transcript_v1::Transcript,
            crate::role::TranscriptRole,
            usize,
        ),
    ) -> Result<Self, crate::Error> {
        let count = wire.instructions.len();
        if count > crate::MAX_INSTRUCTIONS {
            return Err(crate::Error::TooManyInstructions {
                count,
                max: crate::MAX_INSTRUCTIONS,
            });
        }
        let table = wire
            .instructions
            .iter()
            .map(table_instruction)
            .collect::<Result<Vec<crate::Instruction>, crate::Error>>()?;
        Self::from_table(role, table, max_proof_values)
    }
}

impl<S: crate::InstructionSet> crate::Transcript<S> {
    /// The sealed VBARE bytes of the transcript.
    ///
    /// The bytes are the schema version as a little-endian `u16` of two
    /// bytes, and then the BARE body of the `transcript` schema, exactly
    /// the bytes [`TranscriptVersioned::seal_to_vec`] writes at
    /// [`SCHEMA_VERSION`]. This is the form wire of the binary serde form
    /// with the `vbare` feature; the multiformats form carries its own
    /// bytes.
    #[must_use]
    pub fn seal(&self) -> Vec<u8> {
        let wire = transcript_v1::Transcript::from(self);
        let mut sealed = Vec::with_capacity(TranscriptVersioned::sealed_len(&wire));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        // The encoding of the body writes into the growing sink of the
        // runtime, and the newest schema version needs no conversion, so
        // the seal at the newest schema version cannot fail.
        <transcript_v1::TranscriptWire as ::vbare::Wire>::encode(&wire, &mut sealed);
        sealed
    }
}
