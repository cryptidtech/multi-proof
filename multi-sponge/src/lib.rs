// SPDX-License-Identifier: Apache-2.0
#![no_std]
//! # multi-sponge
//!
//! A digest transcript for proof protocols. One state of 64 bytes holds
//! the absorb history of one protocol run, one `absorb` adds labeled
//! statement data under its label, and every challenge is derived by the
//! verifying party: the API accepts no prover-supplied challenge input.
//!
//! The construction has three operations, each operation one complete
//! computation of the digest function, except the squeeze, which is two:
//!
//! ```text
//! INITIALIZE(domain):  S = H(0x00 || BE64(len(domain)) || domain)
//! ABSORB(label, data): S = H(0x01 || S || BE64(len(label)) || label
//!                                  || BE64(len(data)) || data)
//! SQUEEZE(label):      Z = H(0x02 || S || BE64(len(label)) || label)
//!                      S = H(0x03 || S || Z)
//! ```
//!
//! The construction is not byte-compatible with the retired duplex of
//! version 0.4.0: the same absorb history derives different challenges
//! under the two constructions.
//!
//! ## Hash functions and sigils
//!
//! [`AnyTranscript`] selects a [`DigestTranscript`] from a multicodec
//! sigil. The default function is SHA2-512, the type behind the
//! [`Sha512Transcript`] alias. A build compiles SHA3-512 behind the
//! `sha3` feature and BLAKE2b-512 behind the `blake2` feature; both are
//! default features. Each other sigil, including the sigils of
//! functions with an output other than 64 bytes, gives
//! [`UnsupportedHash`].
//!
//! ## Caps
//!
//! The state and one challenge are one digest of 64 bytes. No function
//! returns a part of a digest, and no public function takes an output
//! length. The framing of each operand carries its own big-endian
//! 64-bit length, so an operand of any length is valid.

mod transcript;

pub use transcript::{
    AnyTranscript, BLAKE2B_512_SIGIL, DigestTranscript, SHA2_512_SIGIL, SHA3_512_SIGIL,
    Sha512Transcript,
};

/// The hash function sigil names a function this build does not
/// compile with, or a function whose output is not 64 bytes.
///
/// The error of [`AnyTranscript::from_sigil`]. It carries no data: the
/// caller knows the sigil it passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnsupportedHash;

impl core::fmt::Display for UnsupportedHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the hash function sigil names an unsupported function")
    }
}

impl core::error::Error for UnsupportedHash {}
