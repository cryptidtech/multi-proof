// SPDX-License-Identifier: Apache-2.0

//! # multi-transcript
//!
//! The program container of the statement sponge: the instruction encoding
//! a Multi-Proof verifier executes. Two forms share one wire shape, the
//! prover program and the verifier program, and they pair into one
//! two-stage run: a prover run absorbs its absorb steps, deposits pushed
//! values, and seals its run state for handoff, and a verifier run opens
//! the sealed run state, re-traces the same absorb history, squeezes the
//! challenges, and runs the check instructions.
//!
//! ## Wire
//!
//! [`Program`] encodes as the program sigil ([`PROVER_PROGRAM_SIGIL`] or
//! [`VERIFIER_PROGRAM_SIGIL`]), the role, the instruction count, and one
//! tagged, varbytes-framed argument blob per [`Instruction`]. The encoding
//! is canonical: every varuint is minimal-length, and [`Program::decode`]
//! rejects every deviation from the rules — an unknown sigil, a role that
//! disagrees with its sigil, a non-canonical varuint, an unknown or removed
//! instruction tag, an instruction outside its side's set, a violated cap,
//! and trailing octets all reject before any instruction executes.
//!
//! The crate is the wire layer only: it carries no domain strings and no
//! host assumptions, and it executes nothing. The executor, the derivation
//! of prover programs, and the run context that resolves data ids live
//! with the Multi-Proof implementation; this crate pins their shared wire,
//! the caps, and the policy pinning surface.
//!
//! ## Digests and descriptors
//!
//! [`program_digest`] is blake3-256 by default and SHA2-256 under the
//! `fips` feature. A [`ProgramDescriptor`] carries a program and its
//! digest; the pin check ([`ProgramDescriptor::check`]) recomputes the
//! digest over the descriptor's program bytes and rejects a mismatch
//! before execution.
//!
//! ```
//! use multi_transcript::{Instruction, Program, ProgramDescriptor, ProgramRole};
//!
//! let program = Program::new(
//!     ProgramRole::Prover,
//!     vec![Instruction::Absorb { data_id: b"statement".to_vec() }, Instruction::Seal],
//! )
//! .unwrap();
//! let descriptor = ProgramDescriptor::new(program.clone());
//! assert!(descriptor.check().is_ok());
//! assert_eq!(Program::decode(&program.encode()).unwrap(), program);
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

pub use descriptor::{ProgramDescriptor, program_digest};
pub use error::Error;
pub use instruction::Instruction;
pub use program::{
    MAX_CHALLENGE_LEN, MAX_ID_LEN, MAX_INSTRUCTIONS, MAX_LABEL_LEN, MAX_VALUE_LEN,
    PROVER_PROGRAM_SIGIL, Program, ProgramRole, VERIFIER_PROGRAM_SIGIL, check_value_len,
};

mod descriptor;

mod error;

mod instruction;

mod program;

/// shared varuint and varbytes wire helpers of the container types
mod wire;
