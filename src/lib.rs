// SPDX-License-Identifier: Apache-2.0

//! # multi-proof
//!
//! The generic two-role stack-transcript Multiproof: a self-describing
//! proof object that carries a sigil, a container version, a role, a
//! generic purpose, a generic proof family, an ordered list of public
//! values, and exactly one [`Transcript`](multi_transcript::Transcript).
//!
//! ## The two roles
//!
//! A [`Role::Prover`] container generates proof data: its run ends with
//! exactly one value on the stack, and that value is the proof data. The
//! producer stores the proof data where its verifier can reach it. A
//! [`Role::Verifier`] container checks proof data: its transcript pushes
//! the proof data and the public keys through references, and then it
//! runs the check instructions. A prover and its verifier repeat the same
//! absorb and squeeze steps, so both derive the same challenge; the
//! prover signs the challenge, and the verifier checks the signature over
//! the challenge that it derives itself.
//!
//! The container gives no meaning to a purpose, a family, or a reference
//! name. A user of the container defines those meanings through its own
//! [`Context`] and [`CryptoProvider`]; the `provenance-log` crate is the
//! reference implementation.
//!
//! ## Wire
//!
//! [`Multiproof::encode`] frames the canonical wire: the sigil
//! `0xd04001`, the container version `65`, the role, the purpose, the
//! family, the public-value count, one tagged public value per entry, and
//! the transcript. The encoding is canonical: [`Multiproof::try_decode_from`]
//! rejects every deviation from the rules — a non-canonical varuint, a
//! removed or missing sigil, an unknown container version, a reserved
//! role id, a violated cap, an invalid UTF-8 reference, an unknown public
//! value tag, a transcript that does not decode under the role of the
//! container, and trailing octets.
//!
//! ## Caps
//!
//! One container carries at most 256 public values, one public value
//! carries at most 1 MiB, one reference at most 256 octets. The
//! transcript caps — 256 instructions, a stack depth of 256, a squeeze length
//! of 1024 — are those of the multi-transcript crate. The decoder also
//! caps the total decoded size of a container at
//! [`MAX_DECODED_SIZE`].
//!
//! ## The evaluation model
//!
//! The [`Context`] trait resolves references and runs the instructions of one
//! transcript. The [`CryptoProvider`] supplies the hash, sign,
//! encapsulate, and check operations, and the [`Verdict`] trait carries
//! the pass or fail property of one check result. The stack instructions work
//! on [`Stack`], a bounded value stack that rejects an underflow and a
//! push above the depth cap.
//!
//! ```
//! use multi_proof::{Builder, Multiproof, PublicValue, Role};
//! use multi_transcript::{Instruction, ValueIndex};
//!
//! let multiproof = Builder::new(0u8, 0u8)
//!     .role(Role::Prover)
//!     .public_values(vec![
//!         PublicValue::Bytes(b"sign-message".to_vec()),
//!         PublicValue::Bytes(b"0x40".to_vec()),
//!         PublicValue::Bytes(b"handle".to_vec()),
//!     ])
//!     .transcript(vec![
//!         Instruction::Push(ValueIndex::new(0)),
//!         Instruction::Push(ValueIndex::new(1)),
//!         Instruction::Squeeze,
//!         Instruction::Push(ValueIndex::new(2)),
//!         Instruction::Sign,
//!     ])
//!     .try_build()
//!     .unwrap();
//! let bytes = multiproof.encode();
//! assert_eq!(Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap().0, multiproof);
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

pub use error::Error;
pub use multiproof::{
    EncodedMultiproof, MAX_DECODED_SIZE, MAX_PUBLIC_VALUE_LEN, MAX_PUBLIC_VALUES, Multiproof, SIGIL,
};
pub use public_value::{MAX_REFERENCE_LEN, PublicValue, Reference};
pub use role::Role;

/// the step-by-step constructor of a Multiproof
pub mod builder;

pub use builder::Builder;
pub use context::Context;
pub use provider::{CryptoProvider, MpcithInputs, Verdict};
pub use stack::{Stack, StackError};

/// errors created by this library
mod error;

/// the Multiproof container and its canonical wire
pub mod multiproof;

/// the public values of a Multiproof
pub mod public_value;

/// the container roles
pub mod role;

/// the bounded value stack of a run
pub mod stack;

/// the abstract evaluation model: the `Context` and the provider traits
pub mod context;

/// the supplier of the cryptographic operations
pub mod provider;

/// serde forms for the Multiproof
pub mod serde;

/// re-export of the transcript types a `Context` implementation needs
pub use multi_transcript;
