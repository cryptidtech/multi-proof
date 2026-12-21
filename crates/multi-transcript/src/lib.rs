// SPDX-License-Identifier: Apache-2.0

//! # multi-transcript
//!
//! The stack instruction set of the Multiproof transcript. A
//! [`Transcript`] is the ordered instruction list of one Multiproof, under
//! one of two roles: a prover generates proof data and ends with its proof
//! data on the stack, and a verifier pushes the proof data and the public
//! keys through references and runs the check instructions.
//!
//! ## Wire
//!
//! [`Transcript::encode`] frames the instruction count and one tagged
//! instruction per entry. The `push` instruction carries the immediate
//! operand of a [`ValueIndex`], and the two threshold instructions carry
//! the immediate operand pair of their minimum and signer count. The
//! encoding is canonical: every varuint is minimal-length, and
//! [`Transcript::decode`] rejects every deviation from the rules — a
//! non-canonical varuint, an unknown instruction tag, an instruction
//! outside its role's set or its instruction set, a violated cap, a static
//! stack-shape violation, and framing that runs past the end of the input
//! all reject before any instruction runs. The role rules reject a prover
//! without a generation instruction and a verifier without a check
//! instruction, and the static stack-shape check rejects a prover whose
//! final stack depth is outside its proof-value limit.
//!
//! The crate is the wire layer only: it carries no domain meaning, no
//! host assumptions, and it executes nothing. It pins the shared wire,
//! the caps, the role instruction sets, and the static stack-shape check;
//! the [`Transcript::validate`] rules are the exact rules a `Context` run
//! enforces again at execution time.
//!
//! ## Caps
//!
//! One transcript carries at most [`MAX_INSTRUCTIONS`] instructions, a run
//! stack holds at most [`MAX_STACK_DEPTH`] values, one squeeze returns 64
//! octets, one digest, and one stack value holds at most
//! [`MAX_VALUE_LEN`] octets. Each instruction pushes at most one value, so
//! the instruction cap implies the stack cap at decode time, and the depth
//! guard of [`Transcript::validate`] protects the run-time stack.
//!
//! ## Instruction table
//!
//! [`Instruction`] defines the tags 0 to 30. Each check instruction
//! exists in a plain form that pushes its result, and a verify form that
//! pushes nothing on success and stops the run with an error on failure.
//! The equality, difference, range, prefix, set, membership, and
//! possession checks exist as verify forms only. The table below names
//! the stack effect of every instruction, with the top of the stack on
//! the right.
//!
//! | Instruction | Stack effect | Allowed in |
//! |-------------|--------------|------------|
//! | `push(i)` | `-- v` | both |
//! | `pop` | `v --` | both |
//! | `dup` | `v -- v v` | both |
//! | `over` | `a b -- a b a` | both |
//! | `swap` | `a b -- b a` | both |
//! | `absorb` | `label data --` | both |
//! | `squeeze` | `label -- challenge` | both |
//! | `hash` | `data codec -- digest` | both |
//! | `sign` | `challenge key-handle -- signature` | prover |
//! | `encapsulate` | `plaintext public-key -- sealed` | prover |
//! | `check_decapsulate[_verify]` | `sealed expected key-handle -- result` | verifier |
//! | `check_combined_signature[_verify]` | `signature expected-msg public-key -- result` | verifier |
//! | `check_detached_signature[_verify]` | `signature msg public-key -- result` | verifier |
//! | `check_preimage[_verify]` | `preimage digest -- result` | verifier |
//! | `check_mpcith[_verify]` | `proof seed public-key circuit-steps -- result` | verifier |
//! | `check_eq_verify` | `a b --` | verifier |
//! | `check_ne_verify` | `a b --` | verifier |
//! | `check_range_verify` | `value low high --` | verifier |
//! | `check_prefix_verify` | `list prefix --` | verifier |
//! | `check_in_set_verify` | `value set --` | verifier |
//! | `check_member_verify` | `member group --` | verifier |
//! | `check_threshold(k, n)` | `message sig_1 key_1 ... sig_n key_n -- result` | verifier |
//! | `check_threshold_verify(k, n)` | same, result form dropped | verifier |
//! | `check_group_threshold_verify` | `signatures message group key-name minimum --` | verifier |
//! | `prove_possession` | `challenge key-handle -- proof` | prover |
//! | `check_possession_verify` | `message proof public-key --` | verifier |
//!
//! ## Instruction sets
//!
//! One table of instructions exists, and [`InstructionSet`] is the
//! selection of one engine. A [`Transcript`] is generic over the set, and
//! its constructor and decoder convert each instruction of the full table
//! through the set, so a transcript of one engine cannot hold an
//! instruction outside the engine's set. An instruction inside the role
//! set but outside the conversion rejects with
//! [`Error::InstructionNotInSet`].
//!
//! ```
//! use multi_transcript::{Instruction, Transcript, TranscriptRole, ValueIndex};
//!
//! let instructions = vec![
//!     Instruction::Push(ValueIndex::new(0)),
//!     Instruction::Push(ValueIndex::new(1)),
//!     Instruction::Sign,
//!     Instruction::Pop,
//!     Instruction::Push(ValueIndex::new(2)),
//! ];
//! let transcript = Transcript::<Instruction>::new(TranscriptRole::Prover, instructions).unwrap();
//! # #[cfg(feature = "multiformats")] {
//! assert_eq!(transcript, Transcript::<Instruction>::decode(&transcript.encode(), TranscriptRole::Prover).unwrap().0);
//! # }
//! ```

#![allow(
    clippy::doc_markdown,
    clippy::elidable_lifetime_names,
    clippy::use_self,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    clippy::semicolon_if_nothing_returned,
    clippy::or_fun_call,
    clippy::missing_const_for_fn,
    clippy::multiple_crate_versions,
    clippy::too_many_lines,
    clippy::option_if_let_else,
    clippy::single_match_else,
    clippy::uninlined_format_args,
    clippy::cast_possible_truncation,
    clippy::redundant_pub_crate,
    clippy::redundant_clone,
    clippy::items_after_statements,
    clippy::if_not_else,
    clippy::explicit_iter_loop,
    clippy::enum_glob_use,
    clippy::branches_sharing_code,
    clippy::too_long_first_doc_paragraph,
    clippy::useless_let_if_seq,
    clippy::large_stack_frames,
    clippy::match_same_arms,
    clippy::similar_names,
    clippy::single_char_pattern,
    clippy::needless_pass_by_value
)]

#[cfg(feature = "conformance")]
pub use conformance::{
    Binding, ErrorKind, ExpectedOutcome, MemberKeys, ScriptedCheck, ScriptedMembership,
    ScriptedPossession, Vector, VectorValue, vectors,
};
pub use error::Error;
pub use instruction::{
    Instruction, InstructionSet, MAX_THRESHOLD_SIGNERS, ThresholdMinimum, ThresholdSigners,
    ValueIndex,
};
pub use role::TranscriptRole;
pub use transcript::{
    MAX_INSTRUCTIONS, MAX_STACK_DEPTH, MAX_VALUE_LEN, Transcript, check_value_len,
};

#[cfg(feature = "conformance")]
mod conformance;

mod error;

mod instruction;

mod role;

mod transcript;

/// shared varuint wire helpers of the multiformats transcript wire
#[cfg(feature = "multiformats")]
mod wire;

#[cfg(feature = "serde")]
pub mod serde;

/// the VBARE form of the transcript: the versioned BARE schema of the
/// shared instruction table, one union member per instruction
#[cfg(feature = "vbare")]
pub mod vbare;
