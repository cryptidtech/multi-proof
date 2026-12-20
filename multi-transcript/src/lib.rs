// SPDX-License-Identifier: Apache-2.0

//! # multi-transcript
//!
//! The stack command set of the Multiproof transcript. A
//! [`Transcript`] is the ordered command list of one Multiproof, under one
//! of two roles: a prover generates proof data and ends with exactly one
//! value on the stack, and a verifier pushes the proof data and the public
//! keys through references and runs the check commands.
//!
//! ## Wire
//!
//! [`Transcript::encode`] frames the command count and one tagged command
//! per entry, and the `push` command alone carries the immediate operand
//! of a [`ValueIndex`]. The encoding is canonical: every varuint is
//! minimal-length, and [`Transcript::decode`] rejects every deviation from
//! the rules — a non-canonical varuint, an unknown command tag, a command
//! outside its role's set, a violated cap, a static stack-shape
//! violation, and framing that runs past the end of the input all reject
//! before any command runs. The role rules reject a prover without a
//! generation command and a verifier without a check command, and the
//! static stack-shape check rejects a prover that does not end with
//! exactly one value on the stack.
//!
//! The crate is the wire layer only: it carries no domain meaning, no
//! host assumptions, and it executes nothing. It pins the shared wire,
//! the caps, the role command sets, and the static stack-shape check; the
//! [`Transcript::validate`] rules are the exact rules a `Context` run
//! enforces again at execution time.
//!
//! ## Caps
//!
//! One transcript carries at most [`MAX_COMMANDS`] commands, a run stack
//! holds at most [`MAX_STACK_DEPTH`] values, one squeeze returns at most
//! [`MAX_SQUEEZE_LEN`] octets, and one stack value holds at most
//! [`MAX_VALUE_LEN`] octets. Each command gains at most one value, so the
//! command cap implies the stack cap at decode time, and the depth guard
//! of [`Transcript::validate`] protects the run-time stack.
//!
//! ## Command table
//!
//! [`Command`] defines the tags 0 to 19. Each check command exists in a
//! plain form that pushes its result, and a verify form that pushes
//! nothing on success and stops the run with an error on failure. The
//! table below names the stack effect of every command, with the top of
//! the stack on the right.
//!
//! | Command | Stack effect | Allowed in |
//! |---------|--------------|------------|
//! | `push(i)` | `-- v` | both |
//! | `pop` | `v --` | both |
//! | `dup` | `v -- v v` | both |
//! | `over` | `a b -- a b a` | both |
//! | `swap` | `a b -- b a` | both |
//! | `absorb` | `label data --` | both |
//! | `squeeze` | `label len -- challenge` | both |
//! | `hash` | `data codec -- digest` | both |
//! | `sign` | `challenge key-handle -- signature` | prover |
//! | `encapsulate` | `plaintext public-key -- sealed` | prover |
//! | `check_decapsulate[_verify]` | `sealed expected key-handle -- result` | verifier |
//! | `check_combined_signature[_verify]` | `signature expected-msg public-key -- result` | verifier |
//! | `check_detached_signature[_verify]` | `signature msg public-key -- result` | verifier |
//! | `check_preimage[_verify]` | `preimage digest -- result` | verifier |
//! | `check_mpcith[_verify]` | `proof seed public-key circuit-steps -- result` | verifier |
//!
//! ```
//! use multi_transcript::{Command, Transcript, TranscriptRole, ValueIndex};
//!
//! let commands = vec![
//!     Command::Push(ValueIndex::new(0)),
//!     Command::Push(ValueIndex::new(1)),
//!     Command::Sign,
//!     Command::Pop,
//!     Command::Push(ValueIndex::new(2)),
//! ];
//! let transcript = Transcript::new(TranscriptRole::Prover, commands).unwrap();
//! assert_eq!(transcript, Transcript::decode(&transcript.encode(), TranscriptRole::Prover).unwrap().0);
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

pub use command::{Command, ValueIndex};
#[cfg(feature = "conformance")]
pub use conformance::{
    Binding, ErrorKind, ExpectedOutcome, ScriptedCheck, Vector, VectorValue, vectors,
};
pub use error::Error;
pub use role::TranscriptRole;
pub use transcript::{
    MAX_COMMANDS, MAX_SQUEEZE_LEN, MAX_STACK_DEPTH, MAX_VALUE_LEN, Transcript, check_value_len,
};

mod command;

#[cfg(feature = "conformance")]
mod conformance;

mod error;

mod role;

mod transcript;

/// shared varuint wire helpers of the transcript
mod wire;

#[cfg(feature = "serde")]
pub mod serde;
