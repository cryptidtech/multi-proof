// SPDX-License-Identifier: Apache-2.0

//! # multi-proof
//!
//! The generic stack-transcript Multiproof: a self-describing proof
//! object that carries a sigil, a container version, a generic purpose, a
//! generic proof family, one table of public values, a verifier
//! transcript, and an optional prover transcript, under one engine.
//!
//! ## Two transcripts
//!
//! An [`Engine`] selects the instructions its containers carry, the
//! maximum final depth of its prover runs, and the run types. The
//! verifier transcript obeys the verifier rules: a minimum of one check.
//! The prover transcript is empty, or it obeys the prover rules and ends
//! with `1..=E::MAX_PROOF_VALUES` values. An empty prover transcript is
//! for an object that needs no proof data, also for proof data that a
//! hardware device or a different system makes. The two transcripts
//! share one table of public values, and each `push` immediate of either
//! transcript names one position of that table.
//!
//! The engine parameter is not on the wire: two containers with the same
//! bytes and different engines encode to the same bytes and carry the
//! same content address. The default engine [`FullSet`] carries the full
//! instruction table, a maximum of 16 proof values, and no interpreter.
//!
//! ## Public value 0
//!
//! Public value 0 is a canonical varuint, and it is the sigil of a
//! function with the `multihash` tag in the multi-codec table. A
//! container with no public value 0, or with a different value 0, does
//! not decode. [Builder] sets public value 0 to the sigil of SHA2-512,
//! `0x13`, when the caller names no function, and every other function
//! of the multihash set is accepted.
//!
//! ## Wire
//!
//! `Multiproof::encode()` frames the canonical wire: the sigil
//! `0xd04001`, the container version `66`, the purpose, the family, the
//! public-value count, one tagged public value per entry, the verifier
//! transcript, and the prover transcript, which carries the instruction
//! count `0` for an empty prover transcript. The encoding is canonical:
//! `Multiproof::try_decode_from()` rejects every deviation from the
//! rules — a non-canonical varuint, a removed or missing sigil, an
//! unknown container version, a violated cap, an invalid UTF-8
//! reference, an unknown public value tag, a public value 0 of the
//! wrong form, a transcript that does not decode under the rules of the
//! engine, and trailing octets.
//!
//! ## Caps
//!
//! One container carries at most 256 public values, one public value
//! carries at most 1 MiB, one reference at most 256 octets, and the
//! total decoded size at most [`MAX_DECODED_SIZE`]. The transcript caps
//! — 256 instructions and a stack depth of 256 — are those of the
//! multi-transcript crate.
//!
//! ## The evaluation model
//!
//! The [`Context`] trait resolves references and runs the instructions
//! of the transcripts of the engine. The [`CryptoProvider`] supplies the
//! hash, sign, encapsulate, check, and possession operations, [Verdict]
//! carries the pass or fail property of one check result, and
//! [`Generators`] holds the generators of a proof of possession. The
//! stack instructions work on [`Stack`], a bounded value stack that
//! rejects an underflow and a push above the depth cap.
//!
//! The container gives no meaning to a purpose, a family, or a reference
//! name. A user of the container defines those meanings through its own
//! [`Context`] and [`CryptoProvider`]; the `provenance-log` crate is the
//! reference implementation.
//!
//! ```
//! use multi_proof::{Builder, Multiproof, PublicValue};
//! use multi_transcript::{Instruction, ValueIndex};
//! use multi_util::Varbytes;
//!
//! let purpose = Varbytes::try_new(vec![1]).unwrap();
//! let family = Varbytes::try_new(vec![0]).unwrap();
//! let multiproof = Builder::new(purpose, family)
//!     .public_values(vec![
//!         PublicValue::Bytes(b"sign-message".to_vec()),
//!         PublicValue::Bytes(b"handle".to_vec()),
//!     ])
//!     .verifier(vec![
//!         Instruction::Push(ValueIndex::new(1)),
//!         Instruction::Squeeze,
//!         Instruction::Push(ValueIndex::new(2)),
//!         Instruction::CheckPreimage,
//!     ])
//!     .prover(vec![
//!         Instruction::Push(ValueIndex::new(1)),
//!         Instruction::Squeeze,
//!         Instruction::Push(ValueIndex::new(2)),
//!         Instruction::Sign,
//!     ])
//!     .try_build()
//!     .unwrap();
//! # #[cfg(feature = "multiformats")] {
//! let bytes = multiproof.encode();
//! assert_eq!(
//!     Multiproof::<Varbytes, Varbytes>::try_decode_from(&bytes).unwrap().0,
//!     multiproof
//! );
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
#![cfg_attr(not(feature = "vbare"), forbid(unsafe_code))]

pub use error::Error;
#[cfg(feature = "multiformats")]
pub use multiproof::EncodedMultiproof;
pub use multiproof::{
    MAX_DECODED_SIZE, MAX_PUBLIC_VALUE_LEN, MAX_PUBLIC_VALUES, Multiproof, SIGIL,
};
pub use public_value::{MAX_REFERENCE_LEN, PublicValue, Reference};

/// the engine of one Multiproof: the instruction set, the proof-value
/// cap, and the run types
pub mod engine;

pub use engine::{Engine, FullSet};

/// the step-by-step constructor of a Multiproof
pub mod builder;

pub use builder::Builder;
pub use context::Context;

/// the generators of a proof of possession
pub mod possession;

#[cfg(feature = "mock-possession")]
pub use possession::MockGenerator;
pub use possession::{Generators, MAX_CONTEXT_LEN, PossessionError, PossessionGenerator};
pub use provider::{CryptoProvider, MpcithInputs, Verdict};
pub use stack::{Stack, StackError};

/// errors created by this library
mod error;

/// the Multiproof container and its canonical wire
pub mod multiproof;

/// the public values of a Multiproof
pub mod public_value;

/// the bounded value stack of a run
pub mod stack;

/// the abstract evaluation model: the `Context` trait
pub mod context;

/// the supplier of the cryptographic operations
pub mod provider;

/// The serde forms of the Multiproof container: the wire forms carry
/// their own modules, and the `serde` feature gates the serde impls. It
/// needs exactly one wire form: `serde` with neither or both of
/// `multiformats` and `vbare` does not compile.
pub mod serde;

/// re-export of the VBARE module under the short root path
#[cfg(feature = "vbare")]
pub use serde::vbare;

/// re-export of the transcript types a `Context` implementation needs
pub use multi_transcript;
