// SPDX-License-Identifier: Apache-2.0

//! # multi-transcript
//!
//! The program container of the statement sponge: the instruction encoding
//! a Multi-Proof verifier executes. Two forms share one wire shape, the
//! prover program and the verifier program, and they pair into one
//! two-stage run: a prover run resolves its `push` data ids and records
//! the deposit table its paired verifier run consumes, and a verifier run
//! opens that deposit table, re-traces the same absorb history, squeezes
//! the challenges, and runs the check instructions.
//!
//! ## Wire
//!
//! [`Program`] encodes as the program sigil ([`PROVER_PROGRAM_SIGIL`] or
//! [`VERIFIER_PROGRAM_SIGIL`]), the role, the instruction count, and one
//! tagged, varbytes-framed argument blob per [`Instruction`]; a verifier
//! program may carry one public-input block after its last instruction,
//! one varbytes-framed value per block position, and a prover program
//! carries none. The encoding is canonical: every varuint is
//! minimal-length, and [`Program::decode`] rejects every deviation from
//! the rules — an unknown sigil, a role that disagrees with its sigil, a
//! non-canonical varuint, an unknown or removed instruction tag, an
//! instruction outside its side's set, a violated cap, a public-input
//! violation, and trailing octets all reject before any instruction
//! executes.
//!
//! The side rules bound the two forms: the prover form carries [`Instruction::Push`]
//! only, and `absorb` is verifier only. A verifier program that carries a
//! public-input block names its three context values first, as the data
//! ids [`public_input_id`] returns for positions 0 through 2, and an
//! instruction that references such a data id resolves it from the block.
//!
//! The crate is the wire layer only: it carries no domain strings and no
//! host assumptions, and it executes nothing. The executor, the prover
//! bytes builder that traces a verifier program's absorb list, and the
//! run context that resolves data ids live with the Multi-Proof
//! implementation; this crate pins their shared wire, the caps, and the
//! policy pinning surface.
//!
//! ## Digests and descriptors
//!
//! [`program_digest`] is blake3-256 by default and SHA2-256 under the
//! `fips` feature. A [`ProgramDescriptor`] carries a program and its
//! digest; the pin check ([`ProgramDescriptor::check`]) recomputes the
//! digest over the descriptor's program bytes — the public-input block
//! rides them — and rejects a mismatch before execution.
//!
//! ```
//! use multi_transcript::{Instruction, Program, ProgramDescriptor, ProgramRole};
//!
//! let program = Program::new(
//!     ProgramRole::Prover,
//!     vec![Instruction::Push {
//!         data_id: b"statement".to_vec(),
//!     }],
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
    MAX_CHALLENGE_LEN, MAX_ID_LEN, MAX_INSTRUCTIONS, MAX_LABEL_LEN, MAX_PUBLIC_INPUTS,
    MAX_VALUE_LEN, PROVER_PROGRAM_SIGIL, Program, ProgramRole, VERIFIER_PROGRAM_SIGIL,
    check_value_len, public_input_id,
};

mod descriptor;

mod error;

mod instruction;

mod program;

/// shared varuint and varbytes wire helpers of the container types
mod wire;
