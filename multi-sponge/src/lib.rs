// SPDX-License-Identifier: Apache-2.0
//! # multi-sponge
//!
//! A Merlin-style absorb-challenge transcript for proof protocols. Statement
//! data is absorbed under domain-separated labels, and every challenge is
//! derived by the verifying party: the API accepts no prover-supplied
//! challenge input.
//!
//! The transcript is not byte-compatible with `merlin::Transcript`. The
//! shared property is the API discipline: domain-separated initialization,
//! labeled absorption, and verifier-derived challenges.
//!
//! ## Sponge modes
//!
//! The default mode runs a Keccak-f1600 duplex, and the `fips` feature runs
//! a SHAKE256 duplex, the FIPS 202 approved extendable-output function. A
//! proof built in one mode verifies only in that mode:
//! [`SpongeMode::ACTIVE`] names the mode of the running build, and the
//! same absorb history derives different challenge bytes under each mode.
//! [`SpongeMode::Keccak`] is not a FIPS approved primitive; [`SpongeMode::Shake256`] is.
//!
//! ## Duplex framing
//!
//! The transcript is a duplex over the Keccak-f1600
//! permutation with a `136-byte` rate. Every call is one padded step:
//! absorbed bytes are XOR-combined into the rate region with a permutation at each
//! rate boundary, the call boundary is padded with the mode's domain
//! separation byte, and challenge bytes drain from the permuted state.
//!
//! Calls carry fixed-width framing:
//!
//! - [`Multisponge::new`] absorbs `u64le(domain.len()) || domain`.
//! - [`Multisponge::append_label`] absorbs
//!   `u64le(label.len()) || label || u64le(data.len()) || data`.
//! - [`Multisponge::challenge_bytes`] absorbs
//!   `u64le(label.len()) || label || u64le(0)` and drains the challenge.
//!
//! Duplicate labels are data, not errors: the length framing and per-call
//! padding distinguish the byte streams. An empty domain is a valid,
//! deterministic transcript. A zero-length challenge is valid and still
//! advances the state, as does any challenge. A challenge and an
//! `append_label` with empty data absorb the same byte stream: the challenge
//! is that stream plus an output drain, which is why protocol absorb orders
//! fix where each call belongs in the sequence.
//!
//! ## Scope
//!
//! No serde, no feature, and no wire format for the transcript itself: the
//! mode identifier travels as transcribed protocol data, not as a new
//! multicodec row, because the multicodec table has no legacy-Keccak codec
//! and the duplex is crate-internal under both modes.

mod error;
mod mode;
mod sponge;

pub use error::Error;
pub use mode::SpongeMode;

use sponge::Sponge;

/// maximum challenge output of one call, in bytes
///
/// Protocol challenges are 32 or 64 bytes. The cap rejects a misdirected
/// call before it drives the sponge over a huge drain, without limiting any
/// protocol use.
pub const MAX_CHALLENGE_BYTES: usize = 4096;

/// fixed-width little-endian frame length for a call stream
const fn frame_len(len: usize) -> [u8; 8] {
    (len as u64).to_le_bytes()
}

/// an absorb-challenge transcript
///
/// One transcript per protocol run. Absorb statement data under labels
/// while proving; derive every challenge through the same object while
/// verifying. The sponge mode is [`SpongeMode::ACTIVE`], fixed by the
/// `fips` feature of the build.
///
/// The transcript is a single-owner object and is not `Clone`: two
/// transcribers running from one mid-protocol copy would derive identical
/// challenge streams, which is challenge reuse.
///
/// # Examples
///
/// ```
/// use multi_sponge::Multisponge;
///
/// let domain = b"multiproof-example";
/// let mut transcript = Multisponge::new(domain);
/// transcript.append_label(b"protocol", b"multiproof-example");
/// let mut seed = [0u8; 32];
/// transcript.challenge_bytes(b"mpcith-seed", &mut seed).unwrap();
/// ```
#[derive(Debug)]
pub struct Multisponge {
    sponge: Sponge,
}

impl Multisponge {
    /// a transcript for the protocol domain
    ///
    /// The domain separates one protocol from another: proofs replay
    /// transcripts built over the same domain. An empty domain is valid.
    #[must_use]
    pub fn new(domain: &[u8]) -> Self {
        let mut sponge = Sponge::new(SpongeMode::ACTIVE.delim());
        let len = frame_len(domain.len());
        sponge.duplex(&[&len, domain], &mut []);
        Self { sponge }
    }

    /// absorb labeled statement data
    ///
    /// The label separates the data streams of a statement from each
    /// other; reuse of a label with different data is ordinary sequence
    /// flow, not an error.
    pub fn append_label(&mut self, label: &[u8], data: &[u8]) {
        let label_len = frame_len(label.len());
        let data_len = frame_len(data.len());
        self.sponge
            .duplex(&[&label_len, label, &data_len, data], &mut []);
    }

    /// derive challenge bytes under a label
    ///
    /// Re-absorbs the label framing before the squeeze, so the challenge
    /// binds to its derivation role. The caller writes into `out`; the
    /// maximum is [`MAX_CHALLENGE_BYTES`]. Zero-length challenges are valid
    /// and advance the state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ChallengeTooLarge`] when `out.len()` exceeds
    /// [`MAX_CHALLENGE_BYTES`].
    pub fn challenge_bytes(&mut self, label: &[u8], out: &mut [u8]) -> Result<(), Error> {
        if out.len() > MAX_CHALLENGE_BYTES {
            return Err(Error::ChallengeTooLarge {
                requested: out.len(),
                max: MAX_CHALLENGE_BYTES,
            });
        }
        let label_len = frame_len(label.len());
        let data_len = frame_len(0);
        self.sponge.duplex(&[&label_len, label, &data_len], out);
        Ok(())
    }
}
